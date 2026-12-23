package speech

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testWAV(samples int) []byte {
	b := make([]byte, wavHeader+samples*2)
	le := binary.LittleEndian
	copy(b, "RIFF")
	le.PutUint32(b[4:], uint32(len(b)-8))
	copy(b[8:], "WAVEfmt ")
	le.PutUint32(b[16:], 16)
	le.PutUint16(b[20:], 1)
	le.PutUint16(b[22:], 1)
	le.PutUint32(b[24:], SampleRate)
	le.PutUint32(b[28:], SampleRate*2)
	le.PutUint16(b[32:], 2)
	le.PutUint16(b[34:], 16)
	copy(b[36:], "data")
	le.PutUint32(b[40:], uint32(samples*2))
	return b
}

func file(name, content, url string) File {
	sum := sha256.Sum256([]byte(content))
	return File{Name: name, URL: url + "/" + name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content))}
}

func waitDownload(t *testing.T, s *Service) Status {
	t.Helper()
	for range 200 {
		if st := s.Status(); !st.Downloading {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the download did not finish")
	return Status{}
}

func TestDownload(t *testing.T) {
	content := map[string]string{"/a": "recognizer", "/b": "tampered"}
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		_, _ = w.Write([]byte(content[r.URL.Path]))
	}))
	defer srv.Close()
	s := New(filepath.Join(t.TempDir(), "speech"))
	s.files = []File{file("a", "recognizer", srv.URL), file("b", "detector", srv.URL)}

	s.Download(context.Background(), srv.Client())
	if st := waitDownload(t, s); st.Model || !strings.Contains(st.Error, "SHA256") {
		t.Fatalf("an altered file was accepted: %+v", st)
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, "*")); len(left) != 1 {
		t.Errorf("files after a failed download = %v, want only the verified one", left)
	}
	content["/b"] = "detector"
	s.Download(context.Background(), srv.Client())
	if st := waitDownload(t, s); !st.Model || st.Error != "" || st.Received != st.Size {
		t.Fatalf("status after the retry = %+v", st)
	}
	s.Download(context.Background(), srv.Client())
	if waitDownload(t, s); hits["/a"] != 1 || hits["/b"] != 2 {
		t.Errorf("requests = %v; verified files must not be fetched again", hits)
	}
}

func TestTranscribe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in engine is a shell script")
	}
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	engine := filepath.Join(dir, "engine")
	script := "#!/bin/sh\necho \"$@\" > " + dir + "/args\n[ -f " + dir + "/fail ] && { echo broken model >&2; exit 3; }\nprintf '  첫 문장.\\n  둘째 문장.\\n'\n"
	if err := os.WriteFile(engine, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := New(dir)
	s.files = []File{file("a", "x", ""), file("b", "y", "")}
	s.find = func() string { return "" }
	ctx := context.Background()

	if _, err := s.Transcribe(ctx, testWAV(100), "ko"); !errors.Is(err, ErrNoEngine) {
		t.Errorf("no engine: %v", err)
	}
	s.find = func() string { return engine }
	if _, err := s.Transcribe(ctx, testWAV(100), "ko"); !errors.Is(err, ErrNoModel) {
		t.Errorf("no model: %v", err)
	}
	for name, body := range map[string]string{"a": "x", "b": "y"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Transcribe(ctx, testWAV(100), "--help"); !errors.Is(err, ErrBadLanguage) {
		t.Errorf("language: %v", err)
	}
	stereo := testWAV(100)
	stereo[22] = 2
	for name, b := range map[string][]byte{"empty": nil, "no samples": testWAV(0), "not wav": []byte(strings.Repeat("ID3", 50)), "stereo": stereo, "truncated": testWAV(100)[:100], "too long": testWAV(MaxSeconds*SampleRate + 1)} {
		if _, err := s.Transcribe(ctx, b, "ko"); !errors.Is(err, ErrBadAudio) {
			t.Errorf("%s: %v", name, err)
		}
	}
	text, err := s.Transcribe(ctx, testWAV(MaxSeconds*SampleRate), "ko")
	if err != nil || text != "첫 문장. 둘째 문장." {
		t.Errorf("text = %q, %v", text, err)
	}
	if args, _ := os.ReadFile(dir + "/args"); !strings.Contains(string(args), "-l ko") || !strings.Contains(string(args), "--vad") {
		t.Errorf("arguments = %s", args)
	}
	if err := os.WriteFile(dir+"/fail", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Transcribe(ctx, testWAV(100), "ko"); err == nil || !strings.Contains(err.Error(), "broken model") {
		t.Errorf("engine failure: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "artex-voice-*")); len(left) != 0 {
		t.Errorf("recordings left behind: %v", left)
	}
}
