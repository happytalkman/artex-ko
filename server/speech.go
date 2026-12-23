package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/Autumn-27/artex/speech"
)

const (
	errSpeechNoEngine = "음성 인식 프로그램(whisper-cli)이 설치되어 있지 않습니다"
	errSpeechNoModel  = "음성 인식 모델을 먼저 내려받아야 합니다"
	errSpeechAudio    = "녹음 형식이 올바르지 않거나 2분을 넘습니다"
	errSpeechLanguage = "지원하지 않는 언어입니다"
	errSpeechFailed   = "음성을 글자로 바꾸지 못했습니다"
)

func (s *Server) speechStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.speech.Status())
}

// speechDownload starts the model download. Progress is read from the status.
func (s *Server) speechDownload(w http.ResponseWriter, _ *http.Request) {
	s.speech.Download(s.ctx, speechClient(s.m.GlobalProxy()))
	writeJSON(w, http.StatusAccepted, s.speech.Status())
}

// speechTranscribe turns the WAV request body into text. The text goes back to
// the composer only; sending it stays the user's decision.
func (s *Server) speechTranscribe(w http.ResponseWriter, r *http.Request) {
	wav, err := io.ReadAll(http.MaxBytesReader(w, r.Body, speech.MaxBytes))
	if err != nil {
		writeErr(w, http.StatusBadRequest, errSpeechAudio)
		return
	}
	text, err := s.speech.Transcribe(r.Context(), wav, r.URL.Query().Get("lang"))
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]string{"text": text})
	case errors.Is(err, speech.ErrBadAudio):
		writeErr(w, http.StatusBadRequest, errSpeechAudio)
	case errors.Is(err, speech.ErrBadLanguage):
		writeErr(w, http.StatusBadRequest, errSpeechLanguage)
	case errors.Is(err, speech.ErrNoEngine):
		writeErr(w, http.StatusConflict, errSpeechNoEngine)
	case errors.Is(err, speech.ErrNoModel):
		writeErr(w, http.StatusConflict, errSpeechNoModel)
	case errors.Is(err, context.Canceled):
	default:
		log.Printf("[speech] %v", err)
		writeErr(w, http.StatusInternalServerError, errSpeechFailed)
	}
}

// speechClient downloads over HTTPS only, through the global proxy when set.
// What arrives is checked against a pinned digest.
func speechClient(proxy string) *http.Client {
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: time.Minute}
	if u, err := url.Parse(proxy); proxy != "" && err == nil {
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Transport: tr, Timeout: 2 * time.Hour, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 10 {
			return fmt.Errorf("refused redirect to %s", req.URL.Host)
		}
		return nil
	}}
}
