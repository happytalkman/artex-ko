// Package remediation turns a flat list of findings into a ranked list of fixes.
//
// The risk model (confidence × likelihood × impact × reach, a tier that is part
// of the score, and "at least one member is exploited" for a group) and the idea
// of grouping by what the fix is follow the CypherFix triage of RedAmon
// (https://github.com/samugit83/redamon, MIT, © 2026 Samuele Giampieri). This is
// a reimplementation reduced to the signals ARTEX records; see
// THIRD_PARTY_NOTICES.md. It is pure: no I/O, no clock, no model call.
package remediation

import (
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// Tiers, most urgent first.
const (
	TierNow   = "T1"
	TierSoon  = "T2"
	TierPlan  = "T3"
	TierTrack = "T4"
)

var tierLevel = map[string]float64{TierNow: 3, TierSoon: 2, TierPlan: 1, TierTrack: 0}

// Factors are the four estimates behind a risk, each between 0 and 1.
type Factors struct {
	Confidence float64 `json:"confidence"`
	Likelihood float64 `json:"likelihood"`
	Impact     float64 `json:"impact"`
	Reach      float64 `json:"reach"`
}

// Member is one finding inside a group.
type Member struct {
	ID           int64   `json:"id"`
	TaskID       *int64  `json:"task_id"`
	Name         string  `json:"name"`
	Severity     string  `json:"severity"`
	Status       string  `json:"status"`
	Retest       string  `json:"retest"`       // latest completed verdict, "" when none
	Verification string  `json:"verification"` // verdict of the finding verifier
	Open         bool    `json:"open"`
	Risk         float64 `json:"risk"`
	Factors      Factors `json:"factors"`
	Created      string  `json:"created_at"` // RFC 3339
	KEV          bool    `json:"kev"`        // names a CVE that CISA lists as exploited
	tier         string
}

// Group is one problem with one fix.
type Group struct {
	Key       string   `json:"key"`
	Title     string   `json:"title"`
	VulnClass string   `json:"vulnclass"`
	Category  string   `json:"category"` // selects the fix guidance shown in the UI
	Target    string   `json:"target"`
	Severity  string   `json:"severity"`
	Tier      string   `json:"tier"`
	Score     float64  `json:"score"` // 25×tier level + 25×risk, 0–100
	Risk      float64  `json:"risk"`
	Factors   Factors  `json:"factors"` // of the riskiest open member
	OpenCount int      `json:"open_count"`
	KEV       bool     `json:"kev"` // of any open member
	Members   []Member `json:"members"`
}

// IsOpen reports whether a finding in this triage state still needs a fix.
func IsOpen(status string) bool {
	switch status {
	case db.FindingResolved, db.FindingFixed, db.FindingFalsePositive,
		db.FindingIgnored, db.FindingDuplicate, db.FindingRiskAccepted:
		return false
	}
	return true
}

// IsVerified reports whether a person confirmed the finding, a retest
// reproduced it, or the finding verifier told it apart from a negative control.
// A retest that found it fixed outweighs the last two.
func IsVerified(f *db.DBFinding, retest string) bool {
	return retest == "reproduced" ||
		retest != "fixed" && (f.Status == db.FindingConfirmed || f.VerificationStatus == db.VerifyVerified)
}

// Intel is what the public exploit feeds say about one CVE.
type Intel struct {
	EPSS float64 // probability of exploitation in the next 30 days
	KEV  bool    // listed by CISA as exploited in the wild
}

// Build groups and ranks findings. retests maps a finding id to its latest
// completed verdict; intel maps an upper-case CVE id to its exploit signals.
func Build(findings []*db.DBFinding, retests map[int64]string, intel map[string]Intel) []Group {
	byKey := map[string]*Group{}
	best := map[string]float64{}
	for _, f := range findings {
		key, target := groupKey(f)
		m := score(f, target, retests[f.ID], intel)
		g := byKey[key]
		if g == nil {
			g = &Group{Key: key, Title: m.Name, VulnClass: f.VulnClass, Category: Category(f.VulnClass + " " + f.Name),
				Target: target, Tier: TierTrack, Factors: m.Factors}
			byKey[key] = g
			best[key] = -1
		}
		g.Members = append(g.Members, m)
		if severityImpact[m.Severity] > severityImpact[g.Severity] {
			g.Severity = m.Severity
		}
		if !m.Open {
			continue
		}
		g.OpenCount++
		g.KEV = g.KEV || m.KEV
		g.Risk = 1 - (1-g.Risk)*(1-m.Risk)
		if tierLevel[m.tier] > tierLevel[g.Tier] {
			g.Tier = m.tier
		}
		if m.Risk > best[key] {
			best[key], g.Factors, g.Title = m.Risk, m.Factors, m.Name
		}
	}
	out := make([]Group, 0, len(byKey))
	for _, g := range byKey {
		if g.OpenCount > 0 {
			g.Score = math.Round((25*tierLevel[g.Tier]+25*g.Risk)*10) / 10
		}
		sort.Slice(g.Members, func(i, j int) bool {
			a, b := g.Members[i], g.Members[j]
			if a.Risk != b.Risk {
				return a.Risk > b.Risk
			}
			return a.ID < b.ID
		})
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Key < out[j].Key
	})
	return out
}

var severityImpact = map[string]float64{
	db.SeverityCritical: 1, db.SeverityHigh: 0.75, db.SeverityMedium: 0.45, db.SeverityLow: 0.2,
}

func score(f *db.DBFinding, target, retest string, intel map[string]Intel) Member {
	vec := cvssMetrics(f.CvssVector)
	fac := Factors{
		Confidence: confidence(f, retest),
		Likelihood: likelihood(vec),
		Impact:     impact(vec, f.Severity),
		Reach:      reach(vec, target),
	}
	kev := false
	for _, id := range CVEs(f) {
		// The strongest signal counts, not the sum: they measure the same thing.
		in := intel[id]
		fac.Likelihood = max(fac.Likelihood, round3(in.EPSS))
		if in.KEV {
			kev, fac.Likelihood = true, max(fac.Likelihood, 0.95)
		}
	}
	m := Member{ID: f.ID, TaskID: f.TaskID, Name: strings.TrimSpace(f.Name), Severity: f.Severity,
		Status: f.Status, Retest: retest, Verification: f.VerificationStatus, Open: IsOpen(f.Status), Factors: fac, tier: TierTrack, KEV: kev, Created: f.CreatedAt.Format(time.RFC3339)}
	if m.Name == "" {
		m.Name = f.VulnClass
	}
	if m.Open {
		m.Risk = fac.Confidence * fac.Likelihood * fac.Impact * fac.Reach
		m.tier = tier(fac, IsVerified(f, retest), kev)
	}
	return m
}

func tier(f Factors, verified, kev bool) string {
	switch {
	// Exploited in the wild: urgent on a scanner's word alone (0.4), unless a
	// retest could no longer reproduce it (0.1).
	case kev && f.Confidence >= 0.4 && f.Reach >= 0.5:
		return TierNow
	case verified && f.Impact >= 0.7 && f.Reach >= 0.5:
		return TierNow
	case f.Confidence >= 0.75 && f.Likelihood >= 0.6 && f.Impact >= 0.45 && f.Reach >= 0.5:
		return TierSoon
	case f.Confidence >= 0.4 && f.Impact >= 0.2:
		return TierPlan
	}
	return TierTrack
}

func confidence(f *db.DBFinding, retest string) float64 {
	switch {
	case retest == "fixed": // still open, but the last retest could not reproduce it
		return 0.1
	case IsVerified(f, retest):
		return 0.98
	case f.VerificationStatus == db.VerifyFalsePositive: // refuted by the verifier, not yet triaged
		return 0.1
	case retest == "inconclusive":
		return 0.5
	case f.TrafficCount > 0:
		return 0.85
	case strings.TrimSpace(f.Evidence) != "":
		return 0.6
	}
	return 0.4
}

// cvssMetrics returns the metrics of a valid CVSS 3.x base vector, else nil.
func cvssMetrics(vector string) map[string]string {
	vector = strings.TrimSpace(vector)
	if vector == "" {
		return nil
	}
	if _, err := db.CalcCVSS31Score(vector); err != nil {
		return nil
	}
	out := map[string]string{}
	for _, part := range strings.Split(strings.ToUpper(vector), "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			out[k] = v
		}
	}
	return out
}

// likelihood is the exploitability half of CVSS scaled to its own maximum, so
// the impact half is not counted twice.
func likelihood(m map[string]string) float64 {
	if m == nil {
		return 0.5
	}
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	if m["S"] == "C" {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
	}
	return round3(ac * ui * pr / (0.77 * 0.85 * 0.85))
}

func impact(m map[string]string, severity string) float64 {
	if m == nil {
		if v, ok := severityImpact[severity]; ok {
			return v
		}
		return 0.45
	}
	w := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	const max = 1 - (1-0.56)*(1-0.56)*(1-0.56)
	return round3((1 - (1-w[m["C"]])*(1-w[m["I"]])*(1-w[m["A"]])) / max)
}

func reach(m map[string]string, target string) float64 {
	switch m["AV"] {
	case "P":
		return 0.2
	case "L":
		return 0.4
	case "A":
		return 0.6
	}
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	if host == "" {
		return 0.8
	}
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && (ip.IsLoopback() || ip.IsPrivate())) {
		return 0.6
	}
	return 1
}

func round3(v float64) float64 { return math.Round(math.Min(1, v)*1000) / 1000 }

var (
	urlRe = regexp.MustCompile("https?://[^\\s\"'`<>]+")
	cveRe = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)
	idRe  = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{16,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27})$`)
)

// groupKey names the fix a finding needs, and the host it was seen on. One CVE
// is one upgrade wherever it appears. Otherwise a fix is a weakness on a route
// of a host. A finding naming neither is its own group.
func groupKey(f *db.DBFinding) (key, target string) {
	text := f.Summary + " " + f.Evidence
	var path string
	if u, err := url.Parse(strings.TrimRight(urlRe.FindString(text), ".,;:!?)]}*'\"")); err == nil && u.Host != "" {
		target = strings.ToLower(u.Host)
		if u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" {
			target = "localhost"
			if p := u.Port(); p != "" {
				target += ":" + p
			}
		}
		path = routeTemplate(u.Path)
	}
	if ids := CVEs(f); len(ids) > 0 {
		return "cve:" + strings.ToLower(ids[0]), target
	}
	class := slug(f.VulnClass)
	if class == "" || target == "" {
		return "finding:" + strconv.FormatInt(f.ID, 10), target
	}
	return truncate("web:"+class+":"+target+path, 300), target
}

// CVEs returns the distinct CVE ids a finding names, upper-case and sorted.
func CVEs(f *db.DBFinding) []string {
	ids := cveRe.FindAllString(strings.ToUpper(f.VulnClass+" "+f.Name+" "+f.Summary+" "+f.Evidence), -1)
	sort.Strings(ids)
	return slices.Compact(ids)
}

func routeTemplate(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range parts {
		if idRe.MatchString(s) {
			parts[i] = "{id}"
		}
	}
	return "/" + strings.ToLower(strings.Join(parts, "/"))
}

func slug(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), "-")
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// categories are tried in order; the first keyword found decides.
var categories = []struct {
	name  string
	words []string
}{
	{"dependency", []string{"cve-", "outdated", "vulnerable component", "취약한 구성", "구버전"}},
	{"xss", []string{"xss", "cross-site scripting", "cross site scripting", "크로스 사이트 스크립", "跨站脚本"}},
	{"csrf", []string{"csrf", "request forgery (csrf", "요청 위조(csrf"}},
	{"ssrf", []string{"ssrf", "server-side request", "서버 측 요청"}},
	{"path", []string{"traversal", "lfi", "rfi", "file inclusion", "경로 탐색", "디렉터리 이동", "目录遍历"}},
	{"upload", []string{"upload", "업로드", "上传"}},
	{"injection", []string{"sqli", "sql", "injection", "ssti", "rce", "command exec", "인젝션", "주입", "注入"}},
	{"access", []string{"idor", "bola", "access control", "authoriz", "privilege", "권한", "접근 제어", "越权"}},
	{"crypto", []string{"crypto", "cipher", "tls", "ssl", "certificate", "weak hash", "암호화", "인증서", "加密"}},
	{"auth", []string{"auth", "password", "credential", "session", "jwt", "login", "인증", "비밀번호", "세션", "弱口令"}},
	{"disclosure", []string{"disclosure", "exposure", "leak", "노출", "유출", "泄露"}},
	{"config", []string{"misconfig", "header", "cors", "redirect", "설정", "헤더", "配置"}},
}

// Category maps a vulnerability class to the fix guidance that suits it.
func Category(class string) string {
	class = strings.ToLower(class)
	for _, c := range categories {
		for _, w := range c.words {
			if strings.Contains(class, w) {
				return c.name
			}
		}
	}
	return "other"
}
