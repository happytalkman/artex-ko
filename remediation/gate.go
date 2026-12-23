package remediation

import "github.com/Autumn-27/artex/db"

// The build gate follows the headless mode of Strix
// (https://github.com/usestrix/strix, Apache-2.0): a run that finds
// vulnerabilities fails the pipeline. ARTEX adds a severity threshold and an
// allowance, and refuses to pass a scan that has not finished.

// Gate verdicts.
const (
	GatePass       = "pass"
	GateFail       = "fail"
	GateIncomplete = "incomplete"
)

// GatePolicy decides which findings block a build.
type GatePolicy struct {
	FailOn       string `json:"fail_on"`       // lowest severity that blocks
	Max          int    `json:"max"`           // blocking findings tolerated
	VerifiedOnly bool   `json:"verified_only"` // count only confirmed or reproduced findings
}

// GateResult is the outcome for one task.
type GateResult struct {
	Verdict  string         `json:"verdict"`
	Policy   GatePolicy     `json:"policy"`
	Counts   map[string]int `json:"counts"` // open findings by severity
	Blocking []Member       `json:"blocking"`
}

// Evaluate applies policy. A finding with an unknown severity blocks: a value
// the gate cannot rank must not let a build through.
func Evaluate(findings []*db.DBFinding, retests map[int64]string, finished bool, policy GatePolicy) GateResult {
	res := GateResult{Verdict: GatePass, Policy: policy, Blocking: []Member{},
		Counts: map[string]int{db.SeverityCritical: 0, db.SeverityHigh: 0, db.SeverityMedium: 0, db.SeverityLow: 0}}
	for _, f := range findings {
		if !IsOpen(f.Status) {
			continue
		}
		res.Counts[f.Severity]++
		rank, known := severityImpact[f.Severity]
		if known && rank < severityImpact[policy.FailOn] {
			continue
		}
		if policy.VerifiedOnly && !IsVerified(f.Status, retests[f.ID]) {
			continue
		}
		_, target := groupKey(f)
		res.Blocking = append(res.Blocking, score(f, target, retests[f.ID], nil))
	}
	switch {
	case len(res.Blocking) > policy.Max:
		res.Verdict = GateFail
	case !finished:
		res.Verdict = GateIncomplete
	}
	return res
}
