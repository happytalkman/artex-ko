package agent

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Only a worker may receive a password; the TOTP secret goes to nobody.
func TestTestAccountSecrets(t *testing.T) {
	for _, s := range BuiltinToolSeeds() {
		if s.Key == "get_test_account" && !slices.Equal(s.Agents, []string{"worker"}) {
			t.Errorf("get_test_account agents = %v", s.Agents)
		}
	}
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	acc := &db.TestAccount{ID: 1, Name: "user", Username: "u", Password: "pw-1", TOTP: secret}
	raw, err := json.Marshal(acc)
	if err != nil || strings.Contains(string(raw), "pw-1") || strings.Contains(string(raw), secret) {
		t.Fatalf("listing leaks a secret: %s (%v)", raw, err)
	}
	res, err := testAccountResult(acc, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(res)
	for _, want := range []string{"pw-1", "287082"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("result lacks %q: %s", want, out)
		}
	}
	if strings.Contains(string(out), secret) {
		t.Errorf("result leaks the TOTP secret: %s", out)
	}
}
