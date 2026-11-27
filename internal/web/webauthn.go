package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"

	"ianua/internal/auth"
)

const maxWebAuthnJSONBytes = 1 << 20 // 1 MiB

type waLoginFinishReq struct {
	ChallengeID string          `json:"challenge_id"`
	AuthReq     string          `json:"auth_req"`
	ReturnTo    string          `json:"return_to"`
	Credential  json.RawMessage `json:"credential"`
}

type waMFABeginFinishReq struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

type waSettingsBeginReq struct {
	Kind string `json:"kind"`
}

type waSettingsFinishReq struct {
	ChallengeID string          `json:"challenge_id"`
	Kind        string          `json:"kind"`
	Name        string          `json:"name"`
	Credential  json.RawMessage `json:"credential"`
}

func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.verifyJSONWriteGuard(w, r) {
		return
	}
	chID, opts, err := s.Auth.BeginPasskeyLogin(r.Context(), s.clientIP(r))
	if err != nil {
		s.writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error()})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"publicKey":    opts.Response,
	})
}

func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.verifyJSONWriteGuard(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebAuthnJSONBytes)
	var body waLoginFinishReq
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式无效。"})
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body.Credential))
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": auth.ErrWebAuthnInvalid.Error()})
		return
	}

	ctx := r.Context()
	res, err := s.Auth.FinishPasskeyLogin(ctx, strings.TrimSpace(body.ChallengeID), s.clientIP(r), r.UserAgent(), parsed)
	if err != nil {
		s.audit(r, nil, "auth.login.passkey", "failure", "user", "", map[string]any{"err": err.Error()})
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		s.writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.audit(r, res.User, "auth.login.passkey", "success", "user", res.User.ID, nil)

	s.clearMFACookie(w)
	s.setSessionCookie(w, r, res.RawSessionToken)
	redirect := s.postLoginTargetURL(res.NeedsVerification, strings.TrimSpace(body.AuthReq), body.ReturnTo)
	s.writeJSON(w, http.StatusOK, map[string]any{"redirect": redirect})
}

func (s *Server) handleMFAWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	if !s.verifyJSONWriteGuard(w, r) {
		return
	}
	rawTok := ""
	if c, err := r.Cookie(MFACookie); err == nil {
		rawTok = c.Value
	}
	chID, opts, err := s.Auth.BeginMFAWebAuthn(r.Context(), rawTok, s.clientIP(r))
	if err != nil {
		if errors.Is(err, auth.ErrMFAChallengeInvalid) {
			s.clearMFACookie(w)
			s.writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":    err.Error(),
				"redirect": s.Cfg.UIURL("/login?err=" + url.QueryEscape(err.Error())),
			})
			return
		}
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"publicKey":    opts.Response,
	})
}

func (s *Server) handleMFAWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	if !s.verifyJSONWriteGuard(w, r) {
		return
	}
	rawTok := ""
	if c, err := r.Cookie(MFACookie); err == nil {
		rawTok = c.Value
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebAuthnJSONBytes)
	var body waMFABeginFinishReq
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式无效。"})
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body.Credential))
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": auth.ErrWebAuthnInvalid.Error()})
		return
	}

	ctx := r.Context()
	done, err := s.Auth.CompleteMFAWebAuthn(ctx, rawTok, strings.TrimSpace(body.ChallengeID), s.clientIP(r), r.UserAgent(), parsed)
	if err != nil {
		s.audit(r, nil, "auth.mfa.webauthn", "failure", "mfa", "", map[string]any{"err": err.Error()})
		if errors.Is(err, auth.ErrMFAChallengeInvalid) {
			s.clearMFACookie(w)
			s.writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":    err.Error(),
				"redirect": s.Cfg.UIURL("/login?err=" + url.QueryEscape(err.Error())),
			})
			return
		}
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.audit(r, done.User, "auth.mfa.webauthn", "success", "user", done.User.ID, nil)

	s.clearMFACookie(w)
	s.setSessionCookie(w, r, done.RawSessionToken)
	needsVerif := s.Auth.EmailVerificationEnabled(ctx) && done.User.EmailVerifiedAt == nil
	redirect := s.postLoginTargetURL(needsVerif, done.OIDCReqID, done.ReturnTo)
	s.writeJSON(w, http.StatusOK, map[string]any{"redirect": redirect})
}
