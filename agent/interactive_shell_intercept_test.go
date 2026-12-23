package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// interactive_shell runs arbitrary commands, so the built-in intercept rules must
// treat it exactly like Bash. No command is executed here: only the PreToolUse
// hook and the rule matcher run.
func TestInteractiveShellFollowsInterceptRules(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ic := intercept.New(d)
	if !ic.IsToolEnabled("interactive_shell") {
		t.Fatal("interactive_shell is not subject to intercept rules by default")
	}
	g := guard.NewWithInterceptor(ic)
	for _, command := range []string{
		"rm -rf /var/www",
		"mkfs.ext4 /dev/sda1",
		"dd if=/dev/zero of=/dev/sda",
		"shutdown -h now",
		"iptables -F",
		"DROP DATABASE shop;",
		"TRUNCATE TABLE users;",
		"FLUSHALL",
		"curl -X DELETE https://acme.com/api/users/1",
	} {
		bash, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		want, matched := ic.Match("Bash", bash)
		if !matched {
			t.Errorf("%q: no built-in rule matches Bash", command)
			continue
		}
		for _, action := range []string{"run", "send"} {
			input, err := json.Marshal(map[string]string{"action": action, "input": command})
			if err != nil {
				t.Fatal(err)
			}
			got, _ := ic.Match("interactive_shell", input)
			if got.RuleID != want.RuleID {
				t.Errorf("%s %q: matched rule %q, want %q as for Bash", action, command, got.RuleName, want.RuleName)
			}
			if want.Action != "deny" {
				continue // an "ask" rule would wait for an operator
			}
			if blocked, _, _ := g.Hooks().PreToolUse(t.Context(), "interactive_shell", input); !blocked {
				t.Errorf("%s %q was not blocked", action, command)
			}
		}
	}
	harmless := json.RawMessage(`{"action":"run","input":"msfconsole -q"}`)
	if blocked, message, _ := g.Hooks().PreToolUse(t.Context(), "interactive_shell", harmless); blocked {
		t.Errorf("harmless command was blocked: %s", message)
	}
}
