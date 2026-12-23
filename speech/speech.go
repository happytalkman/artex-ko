// Package speech turns recorded speech into text on the machine ARTEX runs on,
// using the whisper.cpp command line tool. Recordings never leave that machine;
// the only network access is the one-time model download the operator starts.
package speech

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// SampleRate is the only rate accepted: what the model runs at.
	SampleRate = 16000
	// MaxSeconds bounds one recording.
	MaxSeconds = 120
	// MaxBytes is the size of a MaxSeconds recording with its header.
	MaxBytes = wavHeader + MaxSeconds*SampleRate*2

	wavHeader         = 44
	transcribeTimeout = 2 * time.Minute
)

// Languages are the spoken languages offered, matching the UI languages.
var Languages = []string{"ko", "en", "zh", "es"}

var (
	ErrNoEngine    = errors.New("whisper-cli is not installed")
	ErrNoModel     = errors.New("the speech model is not downloaded")
	ErrBadAudio    = errors.New("audio must be a 16 kHz mono 16-bit WAV file")
	ErrBadLanguage = errors.New("unsupported language")
)

// File is one model file, pinned to a revision and a digest.
type File struct {
	Name, URL, SHA256 string
	Size              int64
}

// The recognizer is the smallest variant that wrote Korean sentences, host names
// and addresses correctly in our trials. The second file detects whether anyone
// speaks at all: without it Whisper invents a sentence for a silent recording.
var (
	recognizer = File{
		Name:   "ggml-large-v3-turbo-q5_0.bin",
		URL:    "https://huggingface.co/ggerganov/whisper.cpp/resolve/5359861c739e955e79d9a303bcbc70fb988958b1/ggml-large-v3-turbo-q5_0.bin",
		SHA256: "394221709cd5ad1f40c46e6031ca61bce88931e6e088c188294c6d5a55ffa7e2",
		Size:   574041195,
	}
	voiceDetector = File{
		Name:   "ggml-silero-v5.1.2.bin",
		URL:    "https://huggingface.co/ggml-org/whisper-vad/resolve/9ffd54a1e1ee413ddf265af9913beaf518d1639b/ggml-silero-v5.1.2.bin",
		SHA256: "29940d98d42b91fbd05ce489f3ecf7c72f0a42f027e4875919a28fb4c04ea2cf",
		Size:   885098,
	}
)

// Status is what the UI needs to offer voice input or explain what is missing.
type Status struct {
	Engine      bool   `json:"engine"`
	Model       bool   `json:"model"`
	Downloading bool   `json:"downloading"`
	Received    int64  `json:"received"`
	Size        int64  `json:"size"`
	Error       string `json:"error,omitempty"` // of the last download
}

// Service transcribes recordings and keeps the model files in one directory.
type Service struct {
	dir   string
	files []File // recognizer, then voice detector
	find  func() string
	turn  chan struct{} // one transcription at a time: each uses the whole GPU

	mu          sync.Mutex
	downloading bool
	received    int64
	lastErr     string
}

// New returns a service that keeps its models in dir.
func New(dir string) *Service {
	return &Service{dir: dir, files: []File{recognizer, voiceDetector}, find: findEngine, turn: make(chan struct{}, 1)}
}

// findEngine locates whisper-cli. Desktop apps start with a minimal PATH, so the
// Homebrew directories are tried explicitly.
func findEngine() string {
	for _, name := range []string{os.Getenv("ARTEX_WHISPER_CLI"), "whisper-cli", "/opt/homebrew/bin/whisper-cli", "/usr/local/bin/whisper-cli"} {
		if name == "" {
			continue
		}
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

func (s *Service) path(f File) string { return filepath.Join(s.dir, f.Name) }

// installed goes by size: a file only gets its final name after its digest matched.
func (s *Service) installed(f File) bool {
	info, err := os.Stat(s.path(f))
	return err == nil && info.Size() == f.Size
}

func (s *Service) hasModel() bool {
	return !slices.ContainsFunc(s.files, func(f File) bool { return !s.installed(f) })
}

// Status reports what is installed and how far a running download is.
func (s *Service) Status() Status {
	st := Status{Engine: s.find() != "", Model: s.hasModel()}
	for _, f := range s.files {
		st.Size += f.Size
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Downloading, st.Received, st.Error = s.downloading, s.received, s.lastErr
	return st
}

// Download fetches the missing model files in the background. It does nothing
// while a download is running or when the model is complete.
func (s *Service) Download(ctx context.Context, client *http.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.downloading || s.hasModel() {
		return
	}
	s.downloading, s.received, s.lastErr = true, 0, ""
	go func() {
		err := s.fetchAll(ctx, client)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.downloading = false
		if err != nil {
			s.lastErr = err.Error()
		}
	}()
}

func (s *Service) fetchAll(ctx context.Context, client *http.Client) error {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	for _, f := range s.files {
		if s.installed(f) {
			s.advance(f.Size)
			continue
		}
		if err := s.fetch(ctx, client, f); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil
}

func (s *Service) advance(n int64) {
	s.mu.Lock()
	s.received += n
	s.mu.Unlock()
}

func (s *Service) fetch(ctx context.Context, client *http.Client, f File) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	part := s.path(f) + ".part"
	out, err := os.Create(part)
	if err != nil {
		return err
	}
	defer os.Remove(part) // gone already after a successful rename
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, sum, progress(s.advance)), io.LimitReader(resp.Body, f.Size+1))
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != f.Size || hex.EncodeToString(sum.Sum(nil)) != f.SHA256 {
		return errors.New("SHA256 mismatch: the download is damaged or was altered")
	}
	return os.Rename(part, s.path(f))
}

type progress func(int64)

func (p progress) Write(b []byte) (int, error) {
	p(int64(len(b)))
	return len(b), nil
}

// Transcribe returns the text spoken in wav, or "" when nobody speaks. The
// recording is written to a private temporary file and removed before returning.
func (s *Service) Transcribe(ctx context.Context, wav []byte, language string) (string, error) {
	if !slices.Contains(Languages, language) {
		return "", ErrBadLanguage
	}
	if !validWAV(wav) {
		return "", ErrBadAudio
	}
	engine := s.find()
	if engine == "" {
		return "", ErrNoEngine
	}
	if !s.hasModel() {
		return "", ErrNoModel
	}
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return "", ctx.Err()
	}

	tmp, err := os.CreateTemp("", "artex-voice-*.wav") // created with mode 0600
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(wav)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, transcribeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, engine, "-m", s.path(s.files[0]), "-f", tmp.Name(), "-l", language,
		"--no-timestamps", "--no-prints", "--suppress-nst", "--vad", "-vm", s.path(s.files[1]))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		detail := strings.TrimSpace(stderr.String())
		return "", fmt.Errorf("whisper-cli: %w: %s", err, detail[max(0, len(detail)-300):])
	}
	return strings.Join(strings.Fields(stdout.String()), " "), nil
}

// validWAV accepts exactly the layout the web client writes, so that no other
// format reaches the decoder of the command line tool.
func validWAV(b []byte) bool {
	if len(b) <= wavHeader || len(b) > MaxBytes {
		return false
	}
	le := binary.LittleEndian
	return string(b[0:4]) == "RIFF" && string(b[8:16]) == "WAVEfmt " && le.Uint32(b[16:]) == 16 &&
		le.Uint16(b[20:]) == 1 && le.Uint16(b[22:]) == 1 && le.Uint32(b[24:]) == SampleRate && le.Uint16(b[34:]) == 16 &&
		string(b[36:40]) == "data" && int(le.Uint32(b[40:])) == len(b)-wavHeader
}
