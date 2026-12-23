package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/speech"
)

// TestSpeechTranscribeRejects: input is checked before anything is run, and an
// oversized body is cut off rather than read into memory.
func TestSpeechTranscribeRejects(t *testing.T) {
	s := &Server{speech: speech.New(t.TempDir())}
	for name, c := range map[string]struct{ lang, body, want string }{
		"language":  {"--help", "x", errSpeechLanguage},
		"format":    {"ko", "ID3 not a recording", errSpeechAudio},
		"oversized": {"ko", strings.Repeat("a", speech.MaxBytes+1), errSpeechAudio},
	} {
		rec := httptest.NewRecorder()
		s.speechTranscribe(rec, httptest.NewRequest(http.MethodPost, "/api/speech/transcribe?lang="+c.lang, strings.NewReader(c.body)))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s = %d %s, want 400 %s", name, rec.Code, rec.Body.String(), c.want)
		}
	}
}
