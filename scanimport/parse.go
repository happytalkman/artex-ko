// Package scanimport reads the reports of other scanners into ARTEX findings.
//
// Collecting results from many tools in one place follows the report plugins of
// Faraday (https://github.com/infobyte/faraday, GPL-3.0). This is written from
// the public formats of SARIF 2.1.0, Nuclei and ZAP, not from Faraday's code.
package scanimport

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// MaxItems bounds one import, so a wrong file cannot flood the findings list.
const MaxItems = 5000

// ErrFormat reports a file that is none of the supported formats.
var ErrFormat = errors.New("unsupported report format")

// ErrTooMany reports a file with more than MaxItems results.
var ErrTooMany = errors.New("too many results")

// Item is one result, ready to become a finding.
type Item struct {
	VulnClass  string `json:"vulnclass"`
	Name       string `json:"name"`
	Severity   string `json:"severity"` // "" for an informational result
	Summary    string `json:"summary"`
	Evidence   string `json:"evidence"`
	CvssVector string `json:"-"`
}

// Parse detects the format of data and returns its results.
func Parse(data []byte) (tool string, items []Item, err error) {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	var probe struct {
		Runs []json.RawMessage `json:"runs"`
		Site json.RawMessage   `json:"site"`
	}
	single := json.Unmarshal(data, &probe) == nil
	switch {
	case single && probe.Runs != nil:
		tool = "sarif"
		items, err = parseSARIF(data)
	case single && probe.Site != nil:
		tool = "zap"
		items, err = parseZAP(data)
	default:
		tool = "nuclei"
		items, err = parseNuclei(data)
	}
	if err != nil {
		return "", nil, err
	}
	if len(items) > MaxItems {
		return "", nil, ErrTooMany
	}
	for i := range items {
		it := &items[i]
		it.Name, it.VulnClass = clip(it.Name, 200), clip(it.VulnClass, 100)
		it.Summary, it.Evidence = clip(it.Summary, 4000), clip(it.Evidence, 8000)
		if it.Name == "" {
			it.Name = it.VulnClass
		}
	}
	return tool, items, nil
}

func clip(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", ""))
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func severity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow:
		return s
	case "moderate":
		return db.SeverityMedium
	}
	return ""
}

func scoreSeverity(v float64) string {
	switch {
	case v >= 9:
		return db.SeverityCritical
	case v >= 7:
		return db.SeverityHigh
	case v >= 4:
		return db.SeverityMedium
	case v > 0:
		return db.SeverityLow
	}
	return ""
}

func parseSARIF(data []byte) ([]Item, error) {
	type text struct {
		Text string `json:"text"`
	}
	type props struct {
		Score json.RawMessage `json:"security-severity"`
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID     string `json:"id"`
						Name   string `json:"name"`
						Short  text   `json:"shortDescription"`
						Config struct {
							Level string `json:"level"`
						} `json:"defaultConfiguration"`
						Properties props `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID       string            `json:"ruleId"`
				RuleIndex    *int              `json:"ruleIndex"`
				Level        string            `json:"level"`
				Kind         string            `json:"kind"`
				Message      text              `json:"message"`
				Suppressions []json.RawMessage `json:"suppressions"`
				Properties   props             `json:"properties"`
				Locations    []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							Line int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, ErrFormat
	}
	var out []Item
	for _, run := range doc.Runs {
		rules := run.Tool.Driver.Rules
		byID := map[string]int{}
		for i, r := range rules {
			byID[r.ID] = i
		}
		for _, r := range run.Results {
			if len(r.Suppressions) > 0 || r.Kind == "pass" || r.Kind == "notApplicable" {
				continue
			}
			idx, ok := byID[r.RuleID]
			if !ok && r.RuleIndex != nil && *r.RuleIndex >= 0 && *r.RuleIndex < len(rules) {
				idx, ok = *r.RuleIndex, true
			}
			it := Item{VulnClass: r.RuleID, Summary: r.Message.Text}
			level, score := r.Level, number(r.Properties.Score)
			if ok {
				rule := rules[idx]
				if it.VulnClass == "" {
					it.VulnClass = rule.ID
				}
				it.Name = first(rule.Short.Text, rule.Name)
				level = first(level, rule.Config.Level)
				if score == 0 {
					score = number(rule.Properties.Score)
				}
			}
			if it.Severity = scoreSeverity(score); it.Severity == "" {
				it.Severity = map[string]string{"error": db.SeverityHigh, "warning": db.SeverityMedium, "": db.SeverityMedium, "note": db.SeverityLow}[level]
			}
			var where []string
			for _, l := range r.Locations {
				if uri := l.Physical.Artifact.URI; uri != "" {
					if l.Physical.Region.Line > 0 {
						uri += ":" + strconv.Itoa(l.Physical.Region.Line)
					}
					where = append(where, uri)
				}
			}
			it.Evidence = strings.Join(where, "\n")
			out = append(out, it)
		}
	}
	return out, nil
}

// number reads a JSON number that some tools write as a string.
func number(raw json.RawMessage) float64 {
	v, _ := strconv.ParseFloat(strings.Trim(string(raw), `" `), 64)
	return v
}

func first(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	MatchedAt  string `json:"matched-at"`
	Host       string `json:"host"`
	Matcher    string `json:"matcher-name"`
	Info       struct {
		Name        string `json:"name"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
		Class       struct {
			Vector string   `json:"cvss-metrics"`
			CVE    []string `json:"cve-id"`
		} `json:"classification"`
	} `json:"info"`
	Extracted []string `json:"extracted-results"`
}

func parseNuclei(data []byte) ([]Item, error) {
	var results []nucleiResult
	if len(data) > 0 && data[0] == '[' {
		if json.Unmarshal(data, &results) != nil {
			return nil, ErrFormat
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(nil, len(data)+1)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var r nucleiResult
			if json.Unmarshal(line, &r) != nil {
				return nil, ErrFormat
			}
			results = append(results, r)
		}
	}
	if len(results) == 0 {
		return nil, ErrFormat
	}
	out := make([]Item, 0, len(results))
	for _, r := range results {
		if r.TemplateID == "" {
			return nil, ErrFormat
		}
		at := first(r.MatchedAt, r.Host)
		it := Item{VulnClass: r.TemplateID, Name: r.Info.Name, Severity: severity(r.Info.Severity), CvssVector: r.Info.Class.Vector,
			Summary: strings.TrimSpace(at + "\n" + strings.Join(r.Info.Class.CVE, ", ") + "\n" + r.Info.Description)}
		if r.Matcher != "" {
			it.Evidence = "matcher: " + r.Matcher + "\n"
		}
		it.Evidence += strings.Join(r.Extracted, "\n")
		out = append(out, it)
	}
	return out, nil
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

func plain(s string) string {
	return strings.TrimSpace(html.UnescapeString(tagRe.ReplaceAllString(s, " ")))
}

func parseZAP(data []byte) ([]Item, error) {
	type alert struct {
		Name      string `json:"name"`
		Alert     string `json:"alert"`
		Risk      string `json:"riskcode"`
		Desc      string `json:"desc"`
		CWE       string `json:"cweid"`
		Instances []struct {
			URI      string `json:"uri"`
			Method   string `json:"method"`
			Param    string `json:"param"`
			Evidence string `json:"evidence"`
		} `json:"instances"`
	}
	var doc struct {
		Site []struct {
			Name   string  `json:"@name"`
			Alerts []alert `json:"alerts"`
		} `json:"site"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil, ErrFormat
	}
	var out []Item
	for _, site := range doc.Site {
		for _, a := range site.Alerts {
			name := first(a.Name, a.Alert)
			it := Item{VulnClass: name, Name: name, Severity: map[string]string{"3": db.SeverityHigh, "2": db.SeverityMedium, "1": db.SeverityLow}[a.Risk]}
			at := site.Name
			var ev []string
			for i, in := range a.Instances {
				if i == 0 {
					at = first(in.URI, at)
				}
				if i < 20 {
					ev = append(ev, strings.TrimSpace(fmt.Sprintf("%s %s %s %s", in.Method, in.URI, in.Param, in.Evidence)))
				}
			}
			it.Summary = at + "\n" + plain(a.Desc)
			if a.CWE != "" && a.CWE != "-1" && a.CWE != "0" {
				it.Summary += "\nCWE-" + a.CWE
			}
			it.Evidence = strings.Join(ev, "\n")
			out = append(out, it)
		}
	}
	return out, nil
}
