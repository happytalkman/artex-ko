package remediation

import (
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// owaspOf maps a category to the OWASP Top 10:2025 (https://owasp.org/Top10/).
var owaspOf = map[string]string{
	"access": "A01", "csrf": "A01", "ssrf": "A01", "path": "A01", "disclosure": "A01",
	"config": "A02", "dependency": "A03", "crypto": "A04", "injection": "A05", "xss": "A05",
	"upload": "A06", "auth": "A07",
}

// techniqueOf maps a category to the ATT&CK technique an attacker would use it
// for. Categories with no clear counterpart are left out rather than guessed.
var techniqueOf = map[string]string{
	"injection": "T1190", "ssrf": "T1190", "path": "T1190", "dependency": "T1190",
	"xss": "T1059.007", "upload": "T1505.003", "auth": "T1078",
}

// Count is an entry of a standard with its open findings.
type Count struct {
	ID       string  `json:"id"`
	Findings []int64 `json:"findings"`
	Worst    string  `json:"worst"`
}

// Standards maps open findings onto OWASP Top 10:2025 and ATT&CK. unmapped
// lists the findings whose class says too little.
func Standards(findings []*db.DBFinding) (owasp, attack []Count, unmapped []int64) {
	add := func(m map[string]*Count, id string, f *db.DBFinding) {
		if m[id] == nil {
			m[id] = &Count{ID: id}
		}
		m[id].Findings = append(m[id].Findings, f.ID)
		if severityImpact[f.Severity] > severityImpact[m[id].Worst] {
			m[id].Worst = f.Severity
		}
	}
	o, a := map[string]*Count{}, map[string]*Count{}
	unmapped = []int64{}
	for _, f := range findings {
		if !IsOpen(f.Status) {
			continue
		}
		text := f.VulnClass + " " + f.Name
		cat := Category(text)
		if id := owaspOf[cat]; id != "" {
			add(o, id, f)
		} else {
			unmapped = append(unmapped, f.ID)
		}
		tech := techniqueOf[cat]
		if low := strings.ToLower(text); cat == "access" && (strings.Contains(low, "privilege") || strings.Contains(low, "suid") || strings.Contains(low, "권한 상승")) {
			tech = "T1068"
			if strings.Contains(low, "suid") {
				tech = "T1548.001"
			}
		}
		if tech != "" {
			add(a, tech, f)
		}
	}
	return sorted(o), sorted(a), unmapped
}

func sorted(m map[string]*Count) []Count {
	out := make([]Count, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// NavigatorLayer renders the techniques as a layer file for the ATT&CK
// Navigator (https://github.com/mitre-attack/attack-navigator, Apache-2.0),
// layer format 4.5.
func NavigatorLayer(name string, attack []Count) map[string]any {
	techniques := []map[string]any{}
	most := 1
	for _, c := range attack {
		most = max(most, len(c.Findings))
		techniques = append(techniques, map[string]any{"techniqueID": c.ID, "score": len(c.Findings), "enabled": true, "showSubtechniques": true})
	}
	return map[string]any{
		"name": name, "domain": "enterprise-attack", "versions": map[string]string{"layer": "4.5"},
		"description": "ARTEX open findings by technique", "techniques": techniques,
		"gradient": map[string]any{"colors": []string{"#fde68a", "#dc2626"}, "minValue": 0, "maxValue": most},
	}
}
