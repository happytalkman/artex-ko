package server

import (
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// TestCyberstrikeSkillsLoad guards the we-CyberStrike skill import
// (scripts/sync-cyberstrike-skills.mjs): the flattened skills must load via
// norma's one-level LoadDir, and ARTEX matches agent visibility by directory
// base name, so each imported skill's directory must equal its frontmatter
// name. See docs/cyberstrike-integration.md.
func TestCyberstrikeSkillsLoad(t *testing.T) {
	reg, err := skill.LoadDir("../skills")
	if err != nil {
		t.Fatal(err)
	}
	list := reg.List()
	if len(list) < 160 {
		t.Fatalf("expected >=160 skills (3 native + 157 CyberStrike), got %d", len(list))
	}
	for _, want := range []string{"attack-ssrf", "wstg-athn-01", "recon-methodology", "api-recon"} {
		s, ok := reg.Get(want)
		if !ok {
			t.Fatalf("skill %q not loaded", want)
		}
		if filepath.Base(s.Dir) != want {
			t.Errorf("skill %q: directory base %q != name (visibility matching would miss it)", want, filepath.Base(s.Dir))
		}
		if s.Description == "" {
			t.Errorf("skill %q: empty description", want)
		}
	}
}
