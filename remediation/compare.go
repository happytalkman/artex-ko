package remediation

import (
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Comparing two scans follows the run comparison of reNgine
// (https://github.com/yogeshojha/rengine, GPL-3.0); only the idea is reused.

// Change is one problem seen in either scan.
type Change struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
	Change   string `json:"change"` // new | gone | same
}

// CompareKey identifies the same problem across scans. A finding with no route
// is matched by class and name, since its id is different in every scan.
func CompareKey(f *db.DBFinding) string {
	key, _ := groupKey(f)
	if strings.HasPrefix(key, "finding:") {
		return "name:" + slug(f.VulnClass) + ":" + slug(f.Name)
	}
	return key
}

// Compare lists what is open in head but not in base, the reverse, and both.
func Compare(base, head []*db.DBFinding) []Change {
	collect := func(fs []*db.DBFinding) map[string]Change {
		out := map[string]Change{}
		for _, f := range fs {
			if !IsOpen(f.Status) {
				continue
			}
			key := CompareKey(f)
			_, target := groupKey(f)
			c := Change{Key: key, Name: f.Name, Target: target, Severity: f.Severity}
			if c.Name == "" {
				c.Name = f.VulnClass
			}
			if old, ok := out[key]; !ok || severityImpact[c.Severity] > severityImpact[old.Severity] {
				out[key] = c
			}
		}
		return out
	}
	b, h := collect(base), collect(head)
	out := []Change{}
	for k, c := range h {
		c.Change = "new"
		if _, ok := b[k]; ok {
			c.Change = "same"
		}
		out = append(out, c)
	}
	for k, c := range b {
		if _, ok := h[k]; !ok {
			c.Change = "gone"
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := severityImpact[out[i].Severity], severityImpact[out[j].Severity]; a != b {
			return a > b
		}
		return out[i].Key+out[i].Change < out[j].Key+out[j].Change
	})
	return out
}
