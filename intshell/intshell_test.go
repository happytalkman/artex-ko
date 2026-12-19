package intshell

import "testing"

func TestAtSentinelPrompt(t *testing.T) {
	yes := []string{
		"ARTEXSH> ",
		"$ whoami\nroot\nARTEXSH> ",
		"some output\n\nARTEXSH>",
	}
	for _, s := range yes {
		if !AtSentinelPrompt(s) {
			t.Errorf("AtSentinelPrompt(%q) = false, want true", s)
		}
	}
	no := []string{"", "msf6 > ", "root@box:~#", "waiting"}
	for _, s := range no {
		if AtSentinelPrompt(s) {
			t.Errorf("AtSentinelPrompt(%q) = true, want false", s)
		}
	}
}

func TestLooksLikeInteractivePrompt(t *testing.T) {
	interactive := map[string]string{
		"msfconsole":  "[*] Starting the Metasploit Framework console...\nmsf6 > ",
		"meterpreter": "meterpreter > ",
		"sliver":      "sliver > ",
		"sliver-sess": "sliver (ROUND_TORNADO) > ",
		"python":      "Python 3.11\n>>> ",
		"pdb":         "(Pdb) ",
		"mysql":       "mysql> ",
		"ftp":         "ftp> ",
		"root-shell":  "root@target:/tmp# ",
		"password":    "Password: ",
		"generic-gt":  "Continue? > ",
	}
	for name, screen := range interactive {
		if !LooksLikeInteractivePrompt(screen) {
			t.Errorf("%s: LooksLikeInteractivePrompt(%q) = false, want true", name, screen)
		}
	}
	notInteractive := map[string]string{
		"sentinel":   "ls done\nARTEXSH> ",      // back at shell = completed, not interactive
		"plain-text": "scanning 100%% complete", // no prompt tail
		"blank":      "\n\n   \n",
		"mid-output": "Nmap scan report for 10.0.0.1\nHost is up",
	}
	for name, screen := range notInteractive {
		if LooksLikeInteractivePrompt(screen) {
			t.Errorf("%s: LooksLikeInteractivePrompt(%q) = true, want false", name, screen)
		}
	}
}

func TestClassifyScreen(t *testing.T) {
	cases := []struct {
		name    string
		screen  string
		changed bool
		want    ShellState
	}{
		{"still-producing", "nmap scanning...", true, StateRunning},
		{"completed", "output\nARTEXSH> ", false, StateCompleted},
		{"interactive", "msf6 > ", false, StateInteractive},
		{"hung", "connecting to 10.0.0.1 ...", false, StateHung},
	}
	for _, c := range cases {
		if got := ClassifyScreen(c.screen, c.changed); got != c.want {
			t.Errorf("%s: ClassifyScreen = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestStripTerminalNoise(t *testing.T) {
	// CSI color (SGR), OSC title, bracketed-paste toggle, CRLF, a stray C0.
	in := "\x1b[32mgreen\x1b[0m\x1b]0;title\x07 text\x1b[?2004h\r\nline2\x01"
	got := StripTerminalNoise(in)
	want := "green text\nline2"
	if got != want {
		t.Errorf("StripTerminalNoise = %q, want %q", got, want)
	}
	if StripTerminalNoise("") != "" {
		t.Error("empty input should stay empty")
	}
	// Plain text, tabs and newlines survive untouched.
	if got := StripTerminalNoise("a\tb\nc"); got != "a\tb\nc" {
		t.Errorf("plain text mangled: %q", got)
	}
}

func TestDeltaOutput(t *testing.T) {
	before := "ARTEXSH> whoami\n"
	after := "ARTEXSH> whoami\nroot\nARTEXSH> "
	if got := deltaOutput(before, after); got != "root\nARTEXSH>" {
		t.Errorf("deltaOutput = %q, want %q", got, "root\nARTEXSH>")
	}
	// Rotated scrollback (before is not a prefix): fall back to tail of after.
	if got := deltaOutput("zzz", "abc"); got != "abc" {
		t.Errorf("deltaOutput fallback = %q, want %q", got, "abc")
	}
}
