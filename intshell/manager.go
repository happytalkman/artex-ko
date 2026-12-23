package intshell

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Tunable timings (ported from Decepticon's tmux kernel; var so tests can lower
// them). A command is "settled" after StallWindow with no new output; a settled
// screen with no recognizable prompt becomes StateHung after HungAfter.
var (
	PollInterval = 400 * time.Millisecond
	StallWindow  = 3 * time.Second
	HungAfter    = 30 * time.Second
	MaxOutput    = 30_000 // chars returned to the model
)

// Result is the outcome of a Run / Send: the new output since the command was
// sent, the classified shell state, and the session id (so the agent can send
// follow-up input to the same session).
type Result struct {
	Output    string
	State     ShellState
	SessionID string
}

// Manager owns the live tmux sessions, keyed by an opaque id (the caller scopes
// it, e.g. "<taskID>:<name>"). It is process-global and safe for concurrent use;
// sessions outlive a single agent run so an interactive tool stays open across
// tool calls.
type Manager struct {
	mu     sync.Mutex
	tmux   string // resolved tmux binary path ("" when unavailable)
	probed bool
	// ProxyEnv, when set, is exported into every new session so tool traffic
	// routes through the engagement's recording/egress proxy (e.g.
	// "HTTPS_PROXY=http://127.0.0.1:8788").
	ProxyEnv []string
}

// Default is the process-wide manager used by the agent tool.
var Default = &Manager{}

func (m *Manager) tmuxBin() string {
	if !m.probed {
		m.probed = true
		if p, err := exec.LookPath("tmux"); err == nil {
			m.tmux = p
		}
	}
	return m.tmux
}

// Available reports whether tmux is installed, so the tool can give a clear
// error instead of a cryptic exec failure.
func (m *Manager) Available() bool { return m.tmuxBin() != "" }

func (m *Manager) sessionName(id string) string {
	// tmux session names cannot contain '.' or ':'; keep it simple and unique.
	safe := strings.NewReplacer(":", "_", ".", "_", " ", "_", "\n", "_").Replace(id)
	return "artexsh_" + safe
}

func (m *Manager) run(ctx context.Context, args ...string) (string, error) {
	bin := m.tmuxBin()
	if bin == "" {
		return "", fmt.Errorf("tmux 를 찾을 수 없습니다: 인터랙티브 셸을 쓰려면 tmux 가 설치돼 있어야 합니다")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, bin, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("tmux %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (m *Manager) hasSession(ctx context.Context, name string) bool {
	_, err := m.run(ctx, "has-session", "-t", name)
	return err == nil
}

// Ensure creates the session (detached) if missing, installs the sentinel PS1,
// and exports any proxy env. Returns the tmux session name.
func (m *Manager) Ensure(ctx context.Context, id string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name := m.sessionName(id)
	if m.hasSession(ctx, name) {
		return name, nil
	}
	if _, err := m.run(ctx, "new-session", "-d", "-s", name, "-x", "220", "-y", "50"); err != nil {
		return "", err
	}
	// Deterministic completion marker: the shell idles at exactly SentinelPrompt.
	setup := []string{"export PS1='" + SentinelPrompt + " '", "export PS2='> '"}
	for _, kv := range m.ProxyEnv {
		if strings.TrimSpace(kv) != "" {
			setup = append(setup, "export "+kv)
		}
	}
	setup = append(setup, "clear")
	if err := m.sendLineLocked(ctx, name, strings.Join(setup, "; ")); err != nil {
		return "", err
	}
	// Let the prompt settle.
	time.Sleep(PollInterval)
	return name, nil
}

// sendLineLocked types text and presses Enter. Caller holds m.mu (or owns the
// session exclusively). tmux send-keys -l sends the literal text so shell
// metacharacters are not reinterpreted by tmux key parsing.
func (m *Manager) sendLineLocked(ctx context.Context, name, text string) error {
	if _, err := m.run(ctx, "send-keys", "-t", name, "-l", text); err != nil {
		return err
	}
	_, err := m.run(ctx, "send-keys", "-t", name, "Enter")
	return err
}

// capture dumps the full pane scrollback, noise-stripped.
func (m *Manager) capture(ctx context.Context, name string) (string, error) {
	out, err := m.run(ctx, "capture-pane", "-t", name, "-p", "-S", "-")
	if err != nil {
		return "", err
	}
	return StripTerminalNoise(out), nil
}

// Run sends command to session id (creating it if needed), then polls until the
// shell settles into completed / interactive_prompt / hung, or until timeout
// (StateRunning). Output is the text appended since the command was sent.
func (m *Manager) Run(ctx context.Context, id, command string, timeout time.Duration) (Result, error) {
	name, err := m.Ensure(ctx, id)
	if err != nil {
		return Result{SessionID: id}, err
	}
	before, err := m.capture(ctx, name)
	if err != nil {
		return Result{SessionID: id}, err
	}
	m.mu.Lock()
	err = m.sendLineLocked(ctx, name, command)
	m.mu.Unlock()
	if err != nil {
		return Result{SessionID: id}, err
	}
	return m.poll(ctx, id, name, before, timeout)
}

// Send delivers follow-up input to an EXISTING session (e.g. answering an
// interactive prompt) and polls for the response. Errors if the session is gone.
func (m *Manager) Send(ctx context.Context, id, input string, timeout time.Duration) (Result, error) {
	name := m.sessionName(id)
	if !m.hasSession(ctx, name) {
		return Result{SessionID: id}, fmt.Errorf("세션 %q 이(가) 없습니다: 먼저 명령을 실행해 세션을 여세요", id)
	}
	before, err := m.capture(ctx, name)
	if err != nil {
		return Result{SessionID: id}, err
	}
	m.mu.Lock()
	err = m.sendLineLocked(ctx, name, input)
	m.mu.Unlock()
	if err != nil {
		return Result{SessionID: id}, err
	}
	return m.poll(ctx, id, name, before, timeout)
}

// poll watches the pane until it settles or times out, then classifies it.
func (m *Manager) poll(ctx context.Context, id, name, before string, timeout time.Duration) (Result, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	deadline := time.Now().Add(timeout)
	prev := ""
	lastChange := time.Now()
	for {
		select {
		case <-ctx.Done():
			return Result{SessionID: id, State: StateRunning, Output: deltaOutput(before, prev)}, nil
		default:
		}
		time.Sleep(PollInterval)
		screen, err := m.capture(ctx, name)
		if err != nil {
			return Result{SessionID: id}, err
		}
		changed := screen != prev
		if changed {
			prev = screen
			lastChange = time.Now()
		}
		settled := time.Since(lastChange) >= StallWindow
		if settled {
			state := ClassifyScreen(screen, false)
			// A settled screen with no prompt is only "hung" once it has been
			// quiet for HungAfter; before that, report it as still running so a
			// slow-but-alive command is not prematurely labelled hung.
			if state == StateHung && time.Since(lastChange) < HungAfter {
				state = StateRunning
			}
			if state != StateRunning {
				return Result{SessionID: id, State: state, Output: deltaOutput(before, screen)}, nil
			}
		}
		if time.Now().After(deadline) {
			return Result{SessionID: id, State: StateRunning, Output: deltaOutput(before, screen)}, nil
		}
	}
}

// Read captures the current pane without sending anything (for a backgrounded or
// long-running command).
func (m *Manager) Read(ctx context.Context, id string) (Result, error) {
	name := m.sessionName(id)
	if !m.hasSession(ctx, name) {
		return Result{SessionID: id}, fmt.Errorf("세션 %q 이(가) 없습니다", id)
	}
	screen, err := m.capture(ctx, name)
	if err != nil {
		return Result{SessionID: id}, err
	}
	return Result{SessionID: id, State: ClassifyScreen(screen, false), Output: tailLimit(screen)}, nil
}

// Close kills the session (idempotent).
func (m *Manager) Close(ctx context.Context, id string) error {
	name := m.sessionName(id)
	if !m.hasSession(ctx, name) {
		return nil
	}
	_, err := m.run(ctx, "kill-session", "-t", name)
	return err
}

// deltaOutput returns the text appended to the pane since `before`, noise is
// already stripped by capture. Falls back to the whole (tail-limited) screen
// when `before` is not a clean prefix (scrollback rotated).
func deltaOutput(before, after string) string {
	if before != "" && strings.HasPrefix(after, before) {
		return tailLimit(strings.TrimPrefix(after, before))
	}
	return tailLimit(after)
}

func tailLimit(s string) string {
	s = strings.TrimRight(s, " \t\n")
	if len(s) <= MaxOutput {
		return s
	}
	return "…(앞부분 생략)…\n" + s[len(s)-MaxOutput:]
}
