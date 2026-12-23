package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/scanimport"
)

const (
	maxImportBytes = 20 << 20
	maxFeedBytes   = 32 << 20
	maxCVELookup   = 1000
	slaSettingKey  = "extension.sla_days"

	errImportFormat   = "지원하지 않는 파일입니다. SARIF, Nuclei JSON/JSONL, ZAP JSON 파일을 올려 주세요"
	errImportSize     = "파일이 너무 큽니다 (최대 20MB, 결과 5000건)"
	errCVEFormat      = "CVE 번호 형식이 올바르지 않습니다 (최대 1000개)"
	errCVEFeed        = "EPSS 또는 CISA KEV 에서 정보를 가져오지 못했습니다"
	errCompareTasks   = "비교할 서로 다른 작업 두 개를 지정해 주세요"
	errSLADays        = "처리 기한은 1~3650일이어야 합니다"
	errGuidanceFields = "키워드(100자), 제목(200자), 내용(10000자)을 모두 입력해 주세요"
	errGuidanceGone   = "조치 안내를 찾을 수 없습니다"
)

// ---- importing other scanners' results ----

type importRequest struct {
	Task    string `json:"task"` // "" keeps the findings outside any task
	Content string `json:"content"`
	DryRun  bool   `json:"dry_run"`
}

// readImport decodes an upload and resolves its task. It has answered the
// request when ok is false.
func (s *Server) readImport(w http.ResponseWriter, r *http.Request) (req importRequest, taskID int64, ok bool) {
	// JSON escaping can double the size of the file inside the request.
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxImportBytes+1024)
	if err := decode(r, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, errImportSize)
		} else {
			writeErr(w, http.StatusBadRequest, authErrBadRequest)
		}
		return req, 0, false
	}
	if len(req.Content) > maxImportBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, errImportSize)
		return req, 0, false
	}
	if req.Task != "" {
		if !isTaskNumber(req.Task) || s.m.ResolveTask(req.Task) == nil {
			writeErr(w, http.StatusNotFound, errReportTaskNotFound)
			return req, 0, false
		}
		taskID, _ = strconv.ParseInt(req.Task, 10, 64)
	}
	return req, taskID, true
}

// importScan handles POST /api/extension/import.
func (s *Server) importScan(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	req, taskID, ok := s.readImport(w, r)
	if !ok {
		return
	}
	tool, items, err := scanimport.Parse([]byte(req.Content))
	if errors.Is(err, scanimport.ErrTooMany) {
		writeErr(w, http.StatusRequestEntityTooLarge, errImportSize)
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, errImportFormat)
		return
	}
	res, err := storeImport(pg, req, taskID, tool, items)
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type importResult struct {
	Tool      string            `json:"tool"`
	Added     int               `json:"added"`
	Duplicate int               `json:"duplicate"`
	Info      int               `json:"info"`
	Preview   []scanimport.Item `json:"preview"`
	Packages  int               `json:"packages"` // checked, for an SBOM
	Skipped   int               `json:"skipped"`  // without a version, for an SBOM
}

// storeImport adds items as findings, or only counts them in a dry run. A
// result ARTEX already holds for the same task (same fix, same name) is
// skipped, so a file can be sent twice.
func storeImport(pg *db.DB, req importRequest, taskID int64, tool string, items []scanimport.Item) (importResult, error) {
	res := importResult{Tool: tool}
	scope := req.Task
	if scope == "" {
		scope = db.FindingUnassignedTask
	}
	existing, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: scope}, nil)
	if err != nil {
		return res, err
	}
	id := func(f *db.DBFinding) string { return remediation.CompareKey(f) + "\x00" + strings.ToLower(f.Name) }
	seen := map[string]bool{}
	for _, f := range existing {
		seen[id(f)] = true
	}
	added := []scanimport.Item{}
	for _, it := range items {
		if it.Severity == "" {
			res.Info++
			continue
		}
		f := &db.DBFinding{VulnClass: it.VulnClass, Name: it.Name, Summary: it.Summary, Evidence: it.Evidence}
		if seen[id(f)] {
			res.Duplicate++
			continue
		}
		seen[id(f)] = true
		if !req.DryRun {
			score, err := db.CalcCVSS31Score(it.CvssVector)
			if err != nil {
				score, it.CvssVector = 0, ""
			}
			if _, err := pg.AddFinding(taskID, 0, it.VulnClass, it.Name, it.Severity, it.Summary, it.Evidence, "import:"+tool, nil, it.CvssVector, score); err != nil {
				log.Printf("[extension] import stopped after %d of %d", len(added), len(items))
				return res, err
			}
		}
		added = append(added, it)
	}
	res.Added, res.Preview = len(added), added[:min(len(added), 50)]
	return res, nil
}

// ---- CVE intelligence: EPSS and CISA KEV ----

// The two feeds and their use for ranking follow Dependency-Track
// (https://github.com/DependencyTrack/dependency-track, Apache-2.0).
// Variables so that tests can point them at a local server.
var (
	epssURL = "https://api.first.org/data/v1/epss"
	kevURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// fetchFeed sends a GET, or a POST when body is given, and decodes the answer.
func fetchFeed(ctx context.Context, target string, body, out any) error {
	method, payload := http.MethodGet, io.Reader(nil)
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		method, payload = http.MethodPost, bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, payload)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxFeedBytes)).Decode(out)
}

// fetchKEV downloads the whole CISA catalog.
func fetchKEV(ctx context.Context) ([]db.KEVEntry, error) {
	var feed struct {
		Items []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			Added      string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := fetchFeed(ctx, kevURL, nil, &feed); err != nil {
		return nil, err
	}
	if len(feed.Items) == 0 { // an empty catalog is a broken feed, not good news
		return nil, errors.New("KEV catalog is empty")
	}
	out := make([]db.KEVEntry, 0, len(feed.Items))
	for _, k := range feed.Items {
		out = append(out, db.KEVEntry{CVE: k.CVE, Vendor: k.Vendor, Product: k.Product, Name: k.Name, AddedOn: k.Added, Ransomware: k.Ransomware == "Known"})
	}
	return out, nil
}

// lookupCVEs asks both feeds. Only CVE ids leave the machine, and only to EPSS;
// the KEV catalogue is downloaded whole.
func lookupCVEs(ctx context.Context, ids []string) ([]db.CVEIntel, error) {
	byID := map[string]*db.CVEIntel{}
	for _, id := range ids {
		byID[id] = &db.CVEIntel{CVE: id}
	}
	for chunk := range slices.Chunk(ids, 100) {
		var page struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		if err := fetchFeed(ctx, epssURL+"?"+url.Values{"cve": {strings.Join(chunk, ",")}}.Encode(), nil, &page); err != nil {
			return nil, err
		}
		for _, row := range page.Data {
			if v, err := strconv.ParseFloat(row.EPSS, 64); err == nil && v >= 0 && v <= 1 && byID[row.CVE] != nil {
				byID[row.CVE].EPSS = &v
			}
		}
	}
	kev, err := fetchKEV(ctx)
	if err != nil {
		return nil, err
	}
	for _, k := range kev {
		if c := byID[k.CVE]; c != nil {
			c.KEV, c.KEVName, c.Ransomware = true, k.Name, k.Ransomware
		}
	}
	out := make([]db.CVEIntel, 0, len(ids))
	for _, id := range ids {
		out = append(out, *byID[id])
	}
	return out, nil
}

// cveRows lists every CVE named by an open finding or looked up before.
func cveRows(pg *db.DB) ([]map[string]any, []string, error) {
	findings, err := pg.ListFindingsForExport(db.FindingFilter{}, nil)
	if err != nil {
		return nil, nil, err
	}
	cache, err := pg.ListCVEIntel()
	if err != nil {
		return nil, nil, err
	}
	used := map[string][]int64{}
	for _, f := range findings {
		if remediation.IsOpen(f.Status) {
			for _, id := range remediation.CVEs(f) {
				used[id] = append(used[id], f.ID)
			}
		}
	}
	ids := []string{}
	for id := range used {
		ids = append(ids, id)
	}
	inFindings := slices.Clone(ids)
	for id := range cache {
		if used[id] == nil {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	rows := []map[string]any{}
	for _, id := range ids {
		row := map[string]any{"cve": id, "findings": append([]int64{}, used[id]...), "intel": nil}
		if c, ok := cache[id]; ok {
			row["intel"] = c
		}
		rows = append(rows, row)
	}
	return rows, inFindings, nil
}

func (s *Server) listCVEs(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, _, err := cveRows(pg)
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}

// refreshCVEs handles POST /api/extension/cves: the given ids, or with none
// every CVE an open finding names.
func (s *Server) refreshCVEs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		CVEs []string `json:"cves"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	ids := req.CVEs
	for i := range ids {
		ids[i] = strings.ToUpper(strings.TrimSpace(ids[i]))
		if !cveIDRe.MatchString(ids[i]) {
			writeErr(w, http.StatusBadRequest, errCVEFormat)
			return
		}
	}
	if len(ids) == 0 {
		var err error
		if _, ids, err = cveRows(pg); err != nil {
			extStoreError(w, err)
			return
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > maxCVELookup {
		writeErr(w, http.StatusBadRequest, errCVEFormat)
		return
	}
	if len(ids) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		items, err := lookupCVEs(ctx, ids)
		if err != nil {
			log.Printf("[extension] cve feeds: %v", err)
			writeErr(w, http.StatusBadGateway, errCVEFeed)
			return
		}
		if err := pg.SaveCVEIntel(items); err != nil {
			extStoreError(w, err)
			return
		}
	}
	s.listCVEs(w, r)
}

// remediationIntel is the CVE cache in the form the ranking takes.
func remediationIntel(pg *db.DB) (map[string]remediation.Intel, error) {
	cache, err := pg.ListCVEIntel()
	if err != nil {
		return nil, err
	}
	out := map[string]remediation.Intel{}
	for id, c := range cache {
		in := remediation.Intel{KEV: c.KEV}
		if c.EPSS != nil {
			in.EPSS = *c.EPSS
		}
		out[id] = in
	}
	return out, nil
}

// ---- standards and comparison ----

func (s *Server) standards(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	task := r.URL.Query().Get("task")
	if task != "" && !isTaskNumber(task) {
		writeErr(w, http.StatusBadRequest, errGateTask)
		return
	}
	findings, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: task}, nil)
	if err != nil {
		extStoreError(w, err)
		return
	}
	owasp, attack, unmapped := remediation.Standards(findings)
	name := "ARTEX"
	if task != "" {
		name += " task " + task
	}
	writeJSON(w, http.StatusOK, map[string]any{"owasp": owasp, "attack": attack, "unmapped": unmapped,
		"layer": remediation.NavigatorLayer(name, attack)})
}

func (s *Server) compareTasks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	base, head := r.URL.Query().Get("base"), r.URL.Query().Get("head")
	if !isTaskNumber(base) || !isTaskNumber(head) || base == head {
		writeErr(w, http.StatusBadRequest, errCompareTasks)
		return
	}
	status := map[string]string{}
	sides := make([][]*db.DBFinding, 0, 2)
	for _, id := range []string{base, head} {
		t := s.m.ResolveTask(id)
		if t == nil {
			writeErr(w, http.StatusNotFound, errReportTaskNotFound)
			return
		}
		status[id] = s.resolvedTaskStatus(t)
		findings, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
		if err != nil {
			extStoreError(w, err)
			return
		}
		sides = append(sides, findings)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": remediation.Compare(sides[0], sides[1]),
		"base_status": status[base], "head_status": status[head]})
}

// ---- deadlines ----

// slaDays is the number of days a finding may stay open. The idea and the
// first three defaults come from DefectDojo's SLA configuration
// (https://github.com/DefectDojo/django-DefectDojo, BSD-3-Clause).
type slaDays struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func (s *Server) getSLA(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	days := slaDays{7, 30, 90, 120}
	raw, ok, err := pg.GetSetting(slaSettingKey)
	if err == nil && ok {
		err = json.Unmarshal([]byte(raw), &days)
	}
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, days)
}

func (s *Server) putSLA(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var days slaDays
	if err := decode(r, &days); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	for _, d := range []int{days.Critical, days.High, days.Medium, days.Low} {
		if d < 1 || d > 3650 {
			writeErr(w, http.StatusBadRequest, errSLADays)
			return
		}
	}
	raw, _ := json.Marshal(days)
	if err := pg.SetSetting(slaSettingKey, string(raw)); err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, days)
}

// ---- guidance library ----

// A reusable library of vulnerability texts follows PwnDoc
// (https://github.com/pwndoc/pwndoc, MIT).

func (s *Server) listGuidance(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListGuidanceNotes()
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// saveGuidance handles POST /api/extension/guidance; an id in the body replaces that note.
func (s *Server) saveGuidance(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var n db.GuidanceNote
	if err := decode(r, &n); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	n.Keyword, n.Title, n.Body = strings.ToLower(strings.TrimSpace(n.Keyword)), strings.TrimSpace(n.Title), strings.TrimSpace(n.Body)
	for v, limit := range map[*string]int{&n.Keyword: 100, &n.Title: 200, &n.Body: 10000} {
		if *v == "" || utf8.RuneCountInString(*v) > limit {
			writeErr(w, http.StatusBadRequest, errGuidanceFields)
			return
		}
	}
	guidanceResult(w)(pg.SaveGuidanceNote(n))
}

func (s *Server) deleteGuidance(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	guidanceResult(w)(pg.DeleteGuidanceNote(id))
}

func guidanceResult(w http.ResponseWriter) func(bool, error) {
	return func(ok bool, err error) {
		switch {
		case err != nil:
			extStoreError(w, err)
		case !ok:
			writeErr(w, http.StatusNotFound, errGuidanceGone)
		default:
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		}
	}
}
