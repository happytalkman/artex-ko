package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sbom"
	"github.com/Autumn-27/artex/scanimport"
)

const (
	maxOSVVulns    = 2000
	kevWatchKey    = "extension.kev_watch"
	kevCheckedKey  = "extension.kev_checked_at"
	maxAssetRows   = 300
	osvBatchSize   = 1000
	osvParallelism = 10

	errSBOMFormat  = "지원하지 않는 파일입니다. CycloneDX JSON, SPDX JSON, package-lock.json 파일을 올려 주세요"
	errSBOMSize    = "패키지나 취약점이 너무 많습니다 (패키지 최대 5000개, 취약점 최대 2000종)"
	errOSVFeed     = "OSV 에서 정보를 가져오지 못했습니다"
	errKEVFeed     = "CISA KEV 에서 정보를 가져오지 못했습니다"
	errKEVKeywords = "제품은 각각 2~100자로 100개까지 적을 수 있습니다"
	errAssetDays   = "기간은 1~365일이어야 합니다"
	errWSTGInput   = "점검 항목이나 상태가 올바르지 않습니다 (메모는 2000자까지)"
)

// ---- SBOM against OSV ----

var osvURL = "https://api.osv.dev/v1" // a variable so that tests can replace it

var errTooManyVulns = errors.New("too many vulnerabilities")

type osvVuln struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Aliases   []string `json:"aliases"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Specific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// checkSBOM handles POST /api/extension/sbom. Only package URLs without private
// qualifiers leave the machine. A dry run and the import that follows look the
// file up again, so nothing the browser sends back is trusted.
func (s *Server) checkSBOM(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	req, taskID, ok := s.readImport(w, r)
	if !ok {
		return
	}
	format, purls, skipped, err := sbom.Parse([]byte(req.Content))
	if errors.Is(err, sbom.ErrTooMany) {
		writeErr(w, http.StatusRequestEntityTooLarge, errSBOMSize)
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, errSBOMFormat)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	items, err := lookupOSV(ctx, purls)
	if errors.Is(err, errTooManyVulns) {
		writeErr(w, http.StatusRequestEntityTooLarge, errSBOMSize)
		return
	}
	if err != nil {
		log.Printf("[extension] osv: %v", err)
		writeErr(w, http.StatusBadGateway, errOSVFeed)
		return
	}
	res, err := storeImport(pg, req, taskID, "sbom", items)
	if err != nil {
		extStoreError(w, err)
		return
	}
	res.Tool, res.Packages, res.Skipped = format, len(purls), skipped
	writeJSON(w, http.StatusOK, res)
}

type osvQuery struct {
	Package struct {
		PURL string `json:"purl"`
	} `json:"package"`
	PageToken string `json:"page_token,omitempty"`
}

// lookupOSV returns one item per package and vulnerability.
func lookupOSV(ctx context.Context, purls []string) ([]scanimport.Item, error) {
	hits := map[string][]string{} // vulnerability id -> package URLs
	queue := make([]osvQuery, len(purls))
	for i, p := range purls {
		queue[i].Package.PURL = p
	}
	for len(queue) > 0 {
		batch := queue[:min(len(queue), osvBatchSize)]
		queue = slices.Clone(queue[len(batch):])
		var page struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				Next string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := fetchFeed(ctx, osvURL+"/querybatch", map[string]any{"queries": batch}, &page); err != nil {
			return nil, err
		}
		if len(page.Results) != len(batch) {
			return nil, errors.New("OSV answered a different number of queries")
		}
		for i, res := range page.Results {
			for _, v := range res.Vulns {
				hits[v.ID] = append(hits[v.ID], batch[i].Package.PURL)
			}
			if res.Next != "" && res.Next != batch[i].PageToken {
				next := batch[i]
				next.PageToken = res.Next
				queue = append(queue, next)
			}
		}
		if len(hits) > maxOSVVulns {
			return nil, errTooManyVulns
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		firstEr error
		vulns   []osvVuln
		slots   = make(chan struct{}, osvParallelism)
	)
	for id := range hits {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			var v osvVuln
			err := fetchFeed(ctx, osvURL+"/vulns/"+id, nil, &v)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstEr == nil {
					firstEr = err
					cancel()
				}
				return
			}
			vulns = append(vulns, v)
		})
	}
	wg.Wait()
	if firstEr != nil {
		return nil, firstEr
	}

	// Several databases describe the same CVE; keep the entry that says most.
	best := map[string]scanimport.Item{}
	for _, v := range vulns {
		if v.Withdrawn != "" {
			continue
		}
		for _, purl := range hits[v.ID] {
			it := osvItem(v, purl)
			old, ok := best[it.Name]
			if !ok || osvDetail(it) > osvDetail(old) || (osvDetail(it) == osvDetail(old) && it.Evidence < old.Evidence) {
				best[it.Name] = it
			}
		}
	}
	out := make([]scanimport.Item, 0, len(best))
	for _, it := range best {
		out = append(out, it)
	}
	rank := []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow}
	slices.SortFunc(out, func(a, b scanimport.Item) int {
		if d := slices.Index(rank, a.Severity) - slices.Index(rank, b.Severity); d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

const osvNoSeverity = "OSV publishes no severity; medium is assumed."

func osvDetail(it scanimport.Item) int {
	switch {
	case it.CvssVector != "":
		return 2
	case !strings.Contains(it.Summary, osvNoSeverity):
		return 1
	}
	return 0
}

func osvItem(v osvVuln, purl string) scanimport.Item {
	id := v.ID
	for _, a := range v.Aliases {
		if cveIDRe.MatchString(a) {
			id = a
			break
		}
	}
	it := scanimport.Item{
		VulnClass: "Vulnerable component",
		Name:      sbom.Name(purl) + ": " + id,
		Evidence:  purl + "\nhttps://osv.dev/vulnerability/" + v.ID,
	}
	for _, sev := range v.Severity {
		if score, err := db.CalcCVSS31Score(sev.Score); sev.Type == "CVSS_V3" && err == nil {
			it.CvssVector, it.Severity = sev.Score, severityOfScore(score)
		}
	}
	lines := []string{v.Summary, id}
	if it.Severity == "" {
		switch sev := strings.ToLower(v.Specific.Severity); sev {
		case db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow:
			it.Severity = sev
		case "moderate":
			it.Severity = db.SeverityMedium
		default:
			it.Severity = db.SeverityMedium
			lines = append(lines, osvNoSeverity)
		}
	}
	it.Summary = strings.TrimSpace(strings.Join(lines, "\n"))
	return it
}

// severityOfScore is the CVSS 3.1 rating scale; ARTEX has no "none".
func severityOfScore(score float64) string {
	switch {
	case score >= 9:
		return db.SeverityCritical
	case score >= 7:
		return db.SeverityHigh
	case score >= 4:
		return db.SeverityMedium
	}
	return db.SeverityLow
}

// ---- watching the KEV catalog for products in use ----

// Subscribing to vendors and products follows OpenCVE
// (https://github.com/opencve/opencve); only the idea is reused.

func kevKeywords(pg *db.DB) ([]string, error) {
	out := []string{}
	raw, ok, err := pg.GetSetting(kevWatchKey)
	if err == nil && ok {
		err = json.Unmarshal([]byte(raw), &out)
	}
	return out, err
}

func (s *Server) getKEVWatch(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	keywords, err := kevKeywords(pg)
	if err != nil {
		extStoreError(w, err)
		return
	}
	catalog, err := pg.ListKEVCatalog()
	if err != nil {
		extStoreError(w, err)
		return
	}
	checked, _, err := pg.GetSetting(kevCheckedKey)
	if err != nil {
		extStoreError(w, err)
		return
	}
	type match struct {
		db.KEVEntry
		Keyword string `json:"keyword"`
	}
	items := []match{}
	for _, k := range catalog {
		if kw := kevMatch(k, keywords); kw != "" {
			items = append(items, match{k, kw})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keywords": keywords, "checked_at": checked, "total": len(catalog), "items": items})
}

// kevMatch returns the first keyword whose words all start a word of the
// vendor or product, so "ios" does not match "Kiosk".
func kevMatch(k db.KEVEntry, keywords []string) string {
	split := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return strings.ContainsRune(" \t,/()-_", r) })
	}
	words := split(k.Vendor + " " + k.Product)
	for _, kw := range keywords {
		parts := split(kw)
		all := len(parts) > 0
		for _, p := range parts {
			all = all && slices.ContainsFunc(words, func(w string) bool { return strings.HasPrefix(w, p) })
		}
		if all {
			return kw
		}
	}
	return ""
}

func (s *Server) putKEVWatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Keywords []string `json:"keywords"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	keywords := []string{}
	for _, k := range req.Keywords {
		k = strings.Join(strings.Fields(k), " ")
		if n := utf8.RuneCountInString(k); n < 2 || n > 100 {
			writeErr(w, http.StatusBadRequest, errKEVKeywords)
			return
		}
		if !slices.ContainsFunc(keywords, func(o string) bool { return strings.EqualFold(o, k) }) {
			keywords = append(keywords, k)
		}
	}
	if len(keywords) > 100 {
		writeErr(w, http.StatusBadRequest, errKEVKeywords)
		return
	}
	raw, _ := json.Marshal(keywords)
	if err := pg.SetSetting(kevWatchKey, string(raw)); err != nil {
		extStoreError(w, err)
		return
	}
	s.getKEVWatch(w, r)
}

// refreshKEVWatch downloads the catalog. The product names stay here.
func (s *Server) refreshKEVWatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	catalog, err := fetchKEV(ctx)
	if err != nil {
		log.Printf("[extension] kev: %v", err)
		writeErr(w, http.StatusBadGateway, errKEVFeed)
		return
	}
	if err := pg.ReplaceKEVCatalog(catalog); err != nil {
		extStoreError(w, err)
		return
	}
	if err := pg.SetSetting(kevCheckedKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
		extStoreError(w, err)
		return
	}
	s.getKEVWatch(w, r)
}

// ---- asset changes ----

// assetChanges handles GET /api/extension/asset-changes?days=7. Watching an
// inventory for changes follows ARL-Next
// (https://github.com/owl234/ARL-Next, GPL-3.0); only the idea is reused.
func (s *Server) assetChanges(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	days, err := strconv.Atoi(r.URL.Query().Get("days"))
	if err != nil || days < 1 || days > 365 {
		writeErr(w, http.StatusBadRequest, errAssetDays)
		return
	}
	since := time.Now().AddDate(0, 0, -days)
	fresh, freshTotal, err := pg.AssetChanges(since, true, maxAssetRows)
	if err != nil {
		extStoreError(w, err)
		return
	}
	stale, staleTotal, err := pg.AssetChanges(since, false, maxAssetRows)
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"new": fresh, "new_total": freshTotal, "stale": stale, "stale_total": staleTotal})
}

// ---- WSTG checklist ----

// A per-engagement WSTG checklist follows WSTG-Copilot
// (https://github.com/enesbaldemir/WSTG-Copilot, MIT); only the idea is reused.

func (s *Server) wstgTask(w http.ResponseWriter, id string) (int64, bool) {
	if !isTaskNumber(id) || s.m.ResolveTask(id) == nil {
		writeErr(w, http.StatusNotFound, errReportTaskNotFound)
		return 0, false
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	return n, true
}

func (s *Server) getWSTG(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	task, ok := s.wstgTask(w, r.URL.Query().Get("task"))
	if !ok {
		return
	}
	checks, err := pg.ListWSTGChecks(task)
	if err != nil {
		extStoreError(w, err)
		return
	}
	used, err := pg.WSTGSkillsUsed(task)
	if err != nil {
		extStoreError(w, err)
		return
	}
	type row struct {
		ID        string `json:"id"`
		Title     string `json:"title"`
		AgentUsed bool   `json:"agent_used"` // an agent opened the skill for this test
		db.WSTGCheck
	}
	items := make([]row, 0, len(wstgTests))
	for _, t := range wstgTests {
		items = append(items, row{t.ID, t.Title, used[t.ID], checks[t.ID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) putWSTG(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Task string `json:"task"`
		ID   string `json:"id"`
		db.WSTGCheck
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	task, ok := s.wstgTask(w, req.Task)
	if !ok {
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	known := slices.ContainsFunc(wstgTests, func(t struct{ ID, Title string }) bool { return t.ID == req.ID })
	if !known || !slices.Contains([]string{"", "pass", "fail", "na"}, req.Status) || utf8.RuneCountInString(req.Note) > 2000 {
		writeErr(w, http.StatusBadRequest, errWSTGInput)
		return
	}
	if err := pg.SaveWSTGCheck(task, req.ID, req.WSTGCheck); err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
