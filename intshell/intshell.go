// Package intshell provides persistent, interactive shell sessions backed by
// tmux, so an agent can drive tools that take over the terminal and sit at their
// own prompt — msfconsole, sliver-client, evil-winrm, a database client, a REPL.
// A one-shot `bash -c` cannot do this: it returns when the child exits, and an
// interactive tool never exits on its own.
//
// Design ported (not copied) from BitterSecurity/Decepticon's
// decepticon_sandbox.kernel.tmux (Apache License 2.0,
// https://github.com/BitterSecurity/Decepticon): a persistent tmux session per
// engagement, commands sent with send-keys, output read with capture-pane, and
// a last-non-blank-line heuristic that tells an interactive prompt apart from a
// silently hung process. This is an independent Go reimplementation; no source
// was copied.
//
// Completion is deterministic here via a sentinel PS1 (SentinelPrompt): the
// shell returns to that exact prompt when a foreground command finishes, so a
// screen ending in the sentinel is "done", a screen ending in some OTHER
// recognized prompt tail is "interactive" (waiting for input), and a stalled
// screen with no recognizable prompt is "hung".
package intshell

import (
	"regexp"
	"strings"
)

// SentinelPrompt is the PS1 we set on every session's login shell. The shell
// renders exactly this when it is idle at its own prompt, so seeing it as the
// last non-blank line of a settled screen means the last foreground command
// finished (and control is back at the shell), not that a tool is waiting.
const SentinelPrompt = "ARTEXSH>"

// ShellState classifies a captured screen after a command was sent.
type ShellState string

const (
	StateCompleted   ShellState = "completed"          // back at the sentinel shell prompt
	StateInteractive ShellState = "interactive_prompt" // a tool/REPL is waiting for input
	StateRunning     ShellState = "running"            // still producing output
	StateHung        ShellState = "hung"               // settled, no recognizable prompt
)

// promptTailRE matches common shell / REPL / offensive-tool prompt tails against
// the last non-blank line of a settled screen. Ported from Decepticon's
// _PROMPT_TAIL_RE: generic shells ($ # > : ?), named tools (msf6, meterpreter,
// sliver[, sliver (NAME)], mysql, ftp), the pdb prompt, and the Python REPL.
// Deliberately conservative — anything that does not match is treated as a
// possibly-hung process, never silently as an interactive prompt.
var promptTailRE = regexp.MustCompile(
	`([\$#>:?]\s*$)` +
		`|(^(msf\d*|meterpreter|sliver(\s*\([^)]+\))?|mysql|ftp)\s*>\s*$)` +
		`|(^\(Pdb\)\s*$)` +
		`|(^>>>\s*$)` +
		`|([Pp]assword:\s*$)`,
)

var (
	oscRE = regexp.MustCompile("\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)")
	csiRE = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")
	escRE = regexp.MustCompile("\x1b[@-Z\\-_]")
	c0RE  = regexp.MustCompile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
)

// StripTerminalNoise removes raw-terminal control noise (OSC / CSI / two-char
// ESC sequences and stray C0 control chars) and normalizes CRLF, so a capture
// handed to the model is readable. Plain text, newlines and tabs are preserved.
// Ported from Decepticon's strip_terminal_noise.
func StripTerminalNoise(text string) string {
	if text == "" {
		return text
	}
	text = oscRE.ReplaceAllString(text, "")
	text = csiRE.ReplaceAllString(text, "")
	text = escRE.ReplaceAllString(text, "")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "")
	return c0RE.ReplaceAllString(text, "")
}

// lastNonBlankLine returns the last line of screen that has non-space content,
// right-trimmed. Empty string when the screen is blank.
func lastNonBlankLine(screen string) string {
	lines := strings.Split(screen, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		stripped := strings.TrimRight(lines[i], " \t")
		if strings.TrimSpace(stripped) != "" {
			return stripped
		}
	}
	return ""
}

// AtSentinelPrompt reports whether the settled screen ends at the sentinel shell
// prompt — i.e. the last foreground command has finished and control is back at
// the shell.
func AtSentinelPrompt(screen string) bool {
	last := lastNonBlankLine(screen)
	return strings.HasSuffix(strings.TrimRight(last, " \t"), SentinelPrompt)
}

// LooksLikeInteractivePrompt reports whether the screen's last non-blank line
// looks like a prompt waiting for input. The sentinel shell prompt is excluded
// (that is "completed", not "interactive"). Ported from Decepticon's
// _looks_like_interactive_prompt.
func LooksLikeInteractivePrompt(screen string) bool {
	last := lastNonBlankLine(screen)
	if last == "" {
		return false
	}
	if strings.HasSuffix(strings.TrimRight(last, " \t"), SentinelPrompt) {
		return false
	}
	return promptTailRE.MatchString(last)
}

// ClassifyScreen classifies a settled screen (no new output for the stall
// window). changed reports whether output appeared since the previous poll; when
// it did, the caller should keep polling (StateRunning) rather than classify.
func ClassifyScreen(screen string, changed bool) ShellState {
	if changed {
		return StateRunning
	}
	if AtSentinelPrompt(screen) {
		return StateCompleted
	}
	if LooksLikeInteractivePrompt(screen) {
		return StateInteractive
	}
	return StateHung
}
