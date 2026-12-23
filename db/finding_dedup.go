package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Finding dedup. One task's agents report the same vulnerability more than once
// — a worker that lost the earlier call to context compaction, a planner
// reporting on the worker's behalf, a continuous-monitoring run (tasks.schedule)
// that re-tests what an earlier run already recorded. RecordFindingTx refuses a
// report that repeats an unresolved finding of the same task and returns
// *DuplicateFindingError, so every record path (the report_finding tool, the
// CTF flag auto-record, tests) shares one check, and the check sits inside the
// task's evidence lock: two workers reporting the same thing at once are
// serialized, and the second one sees the first one's row.
//
// The rule is deliberately narrow. A false duplicate drops a real finding, while
// a missed duplicate only costs a row the user can mark as such. A report
// therefore repeats an existing finding only when both belong to the same task,
// carry the same vulnclass, the existing one is not resolved or fixed (finding
// the same thing after a fix is a regression, and is recorded), and one of:
//
//   - url:      the affected URL of both reports is the same and carries a
//               query string — same endpoint, same parameter, same value;
//   - params:   same path and same query parameter names — a re-test of the
//               same parameter with a different payload;
//   - url+name: the affected URL has no query on either side (the vulnerable
//               parameter is in a POST body, say), so the path and a non-empty
//               name must both match.
//
// The affected URL is the first URL of the summary, or of the evidence when the
// summary has none. A finding that names no URL is never a duplicate: with
// nothing to place two findings at the same spot, refusing one would be a
// guess. The caller can always override the verdict by reporting again with
// AllowDuplicate.

// ErrDuplicateFinding is the sentinel a caller matches with errors.Is to tell a
// refused duplicate apart from a failed write. Use errors.As to get the
// *DuplicateFindingError and with it the finding that was repeated.
var ErrDuplicateFinding = errors.New("finding repeats an unresolved finding of the same task")

// DuplicateFindingError is returned by RecordFindingTx instead of recording.
type DuplicateFindingError struct {
	FindingID int64 // findings.id — what bind_finding_traffic takes
	NodeID    int64 // exploration node id — what update_finding_report takes
	Name      string
	VulnClass string
	Severity  string
	Status    string
	// Rule names the clause that matched: url, params or url+name.
	Rule string
}

func (e *DuplicateFindingError) Error() string {
	return fmt.Sprintf("%s (existing finding_id=%d finding_node_id=%d vulnclass=%q rule=%s)",
		ErrDuplicateFinding, e.FindingID, e.NodeID, e.VulnClass, e.Rule)
}

func (e *DuplicateFindingError) Unwrap() error { return ErrDuplicateFinding }

// maxDedupCandidates bounds how many same-task, same-vulnclass findings one
// report compares against. The comparison is O(1) per candidate; the bound only
// keeps an absurd task from turning each report into a large read.
const maxDedupCandidates = 500

// duplicateFindingTx looks for the unresolved finding of the task that in
// repeats. The caller holds the task's evidence lock. A report without a task,
// without an affected URL, or flagged AllowDuplicate repeats nothing.
func duplicateFindingTx(tx *sql.Tx, in RecordFindingInput) (*DuplicateFindingError, error) {
	if in.TaskID <= 0 || in.AllowDuplicate || strings.TrimSpace(in.VulnClass) == "" {
		return nil, nil
	}
	target, ok := primaryFindingTarget(in.Summary, in.Evidence)
	if !ok {
		return nil, nil
	}
	report := dedupReport{target: target, name: collapse(in.Name)}
	rows, err := tx.Query(`SELECT id, COALESCE(node_id,0), name, COALESCE(severity,''), status, summary, evidence
FROM findings
WHERE task_id=$1 AND lower(vulnclass)=lower($2) AND status NOT IN ($3,$4)
ORDER BY id LIMIT $5`, in.TaskID, in.VulnClass, FindingResolved, FindingFixed, maxDedupCandidates)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, nodeID int64
		var name, severity, status, summary, evidence string
		if err := rows.Scan(&id, &nodeID, &name, &severity, &status, &summary, &evidence); err != nil {
			return nil, err
		}
		existingTarget, ok := primaryFindingTarget(summary, evidence)
		if !ok {
			continue
		}
		rule := duplicateRule(report, dedupReport{target: existingTarget, name: collapse(name)})
		if rule == "" {
			continue
		}
		return &DuplicateFindingError{
			FindingID: id, NodeID: nodeID, Name: name, VulnClass: in.VulnClass,
			Severity: severity, Status: status, Rule: rule,
		}, nil
	}
	return nil, rows.Err()
}

// dedupReport is one finding in the form the rule compares: where it is, and
// what it is called.
type dedupReport struct {
	target findingTarget
	name   string // lower-cased, whitespace collapsed; "" when unnamed
}

// duplicateRule returns the clause under which report repeats existing, or "".
func duplicateRule(report, existing dedupReport) string {
	a, b := report.target, existing.target
	if a.host != b.host {
		return "" // the same path on another host is another finding
	}
	switch {
	case a.path == b.path && a.query != "" && a.query == b.query:
		return "url"
	case a.path == b.path && a.params != "" && a.params == b.params:
		return "params"
	case a.query == "" && b.query == "" && a.path == b.path && report.name != "" && report.name == existing.name:
		return "url+name"
	}
	return ""
}

// findingTarget is an affected URL reduced to what places a finding: its host,
// its path, its query (parameters sorted by name) and its parameter names.
type findingTarget struct {
	host   string // lower-cased, with the port as written
	path   string // "/" for an empty path
	query  string // canonical "a=1&b=2", "" when there is no query
	params string // parameter names, sorted and comma-joined
}

var (
	// A URL as written in a summary or a command line, up to the first
	// character that cannot belong to one.
	findingURLRe = regexp.MustCompile("[A-Za-z][A-Za-z0-9+.-]*://[^\\s\"'`<>|]+")
	// Punctuation a sentence puts after a URL.
	urlTrailingPunct = ".,;:!?)]}'\""
)

// primaryFindingTarget returns the affected URL of a finding: the first URL of
// summary, or of evidence when the summary has none.
func primaryFindingTarget(summary, evidence string) (findingTarget, bool) {
	m := findingURLRe.FindString(summary)
	if m == "" {
		m = findingURLRe.FindString(evidence)
	}
	if m == "" {
		return findingTarget{}, false
	}
	return normalizeFindingURL(m)
}

func normalizeFindingURL(raw string) (findingTarget, bool) {
	raw = strings.TrimRight(raw, urlTrailingPunct)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return findingTarget{}, false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	t := findingTarget{host: strings.ToLower(u.Host), path: path}
	if values := u.Query(); len(values) > 0 {
		pairs := make([]string, 0, len(values))
		names := make([]string, 0, len(values))
		for name, vals := range values {
			names = append(names, strings.ToLower(name))
			for _, v := range vals {
				pairs = append(pairs, name+"="+v)
			}
		}
		slices.Sort(pairs)
		slices.Sort(names)
		t.query = strings.Join(pairs, "&")
		t.params = strings.Join(slices.Compact(names), ",")
	}
	return t, true
}

// collapse lower-cases text and reduces each run of whitespace to one space.
func collapse(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}
