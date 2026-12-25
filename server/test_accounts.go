package server

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/totp"
)

const (
	maxTestAccounts = 20

	errTestAccountFields = "계정 이름(80자)과 아이디(200자)를 입력하고, 로그인 주소는 http(s) 주소로 적어 주세요"
	errTestAccountTOTP   = "OTP 비밀키 형식이 올바르지 않습니다 (Base32 키 또는 otpauth://totp 주소)"
	errTestAccountDup    = "같은 이름의 계정이 이미 있습니다"
	errTestAccountMany   = "작업마다 계정은 20개까지 등록할 수 있습니다"
	errTestAccountGone   = "시험 계정을 찾을 수 없습니다"
)

func (s *Server) listTestAccounts(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scopeTask(w, r)
	if !ok {
		return
	}
	items, err := s.m.pg.ListTestAccounts(id)
	if err != nil {
		extStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// addTestAccount stores a sign-in. Its password and TOTP secret can be replaced
// (delete and add again) but are never sent back.
func (s *Server) addTestAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scopeTask(w, r)
	if !ok {
		return
	}
	var req struct {
		Name     string `json:"name"`
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
		LoginURL string `json:"login_url"`
		Note     string `json:"note"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, authErrBadRequest)
		return
	}
	a := &db.TestAccount{Name: strings.TrimSpace(req.Name), Username: strings.TrimSpace(req.Username), Password: req.Password,
		TOTP: strings.TrimSpace(req.TOTP), LoginURL: strings.TrimSpace(req.LoginURL), Note: strings.TrimSpace(req.Note)}
	if a.Name == "" || utf8.RuneCountInString(a.Name) > 80 || a.Username == "" || utf8.RuneCountInString(a.Username) > 200 ||
		len(a.Password) > 1000 || utf8.RuneCountInString(a.Note) > 1000 || !validLoginURL(a.LoginURL) {
		writeErr(w, http.StatusBadRequest, errTestAccountFields)
		return
	}
	if a.TOTP != "" {
		if _, err := totp.Parse(a.TOTP); err != nil {
			writeErr(w, http.StatusBadRequest, errTestAccountTOTP)
			return
		}
	}
	existing, err := s.m.pg.ListTestAccounts(id)
	if err != nil {
		extStoreError(w, err)
		return
	}
	if len(existing) >= maxTestAccounts {
		writeErr(w, http.StatusBadRequest, errTestAccountMany)
		return
	}
	added, err := s.m.pg.AddTestAccount(id, a)
	if err != nil {
		extStoreError(w, err)
		return
	}
	if !added {
		writeErr(w, http.StatusConflict, errTestAccountDup)
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) deleteTestAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := s.scopeTask(w, r)
	if !ok {
		return
	}
	aid, _ := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	gone, err := s.m.pg.DeleteTestAccount(id, aid)
	if err != nil {
		extStoreError(w, err)
		return
	}
	if !gone {
		writeErr(w, http.StatusNotFound, errTestAccountGone)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func validLoginURL(v string) bool {
	if v == "" {
		return true
	}
	u, err := url.Parse(v)
	return err == nil && len(v) <= 2000 && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
