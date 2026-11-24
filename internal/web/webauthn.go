package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"ianua/internal/auth"
	"ianua/internal/store"
	"ianua/internal/ui"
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
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		s.writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}

	s.clearMFACookie(w)
	s.setSessionCookie(w, res.RawSessionToken)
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

	s.clearMFACookie(w)
	s.setSessionCookie(w, done.RawSessionToken)
	needsVerif := s.Auth.EmailVerificationEnabled(ctx) && done.User.EmailVerifiedAt == nil
	redirect := s.postLoginTargetURL(needsVerif, done.OIDCReqID, done.ReturnTo)
	s.writeJSON(w, http.StatusOK, map[string]any{"redirect": redirect})
}

func (s *Server) settingsWebAuthnReauthURL() string {
	return s.Cfg.UIURL("/login?reauth=1&return_to=" + url.QueryEscape(s.Cfg.BasePath+"/settings?tab=webauthn"))
}

func (s *Server) handleSettingsWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		s.writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":      "登录会话已失效，请重新登录。",
			"reauth_url": s.Cfg.UIURL("/login?return_to=" + url.QueryEscape(s.Cfg.BasePath+"/settings?tab=webauthn")),
		})
		return
	}
	if !s.verifyJSONWriteGuard(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebAuthnJSONBytes)
	var body waSettingsBeginReq
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式无效。"})
		return
	}
	chID, opts, err := s.Auth.BeginWebAuthnRegister(r.Context(), sess, user, strings.TrimSpace(body.Kind))
	if err != nil {
		if errors.Is(err, auth.ErrPrivilegedRequired) {
			s.writeJSON(w, http.StatusForbidden, map[string]any{
				"error":           err.Error(),
				"reauth_required": true,
				"reauth_url":      s.settingsWebAuthnReauthURL(),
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

func (s *Server) handleSettingsWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		s.writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":      "登录会话已失效，请重新登录。",
			"reauth_url": s.Cfg.UIURL("/login?return_to=" + url.QueryEscape(s.Cfg.BasePath+"/settings?tab=webauthn")),
		})
		return
	}
	if !s.verifyJSONWriteGuard(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebAuthnJSONBytes)
	var body waSettingsFinishReq
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式无效。"})
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(body.Credential))
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": auth.ErrWebAuthnInvalid.Error()})
		return
	}

	cred, err := s.Auth.FinishWebAuthnRegister(
		r.Context(),
		sess,
		user,
		strings.TrimSpace(body.Kind),
		strings.TrimSpace(body.ChallengeID),
		body.Name,
		parsed,
	)
	if err != nil {
		if errors.Is(err, auth.ErrPrivilegedRequired) {
			s.writeJSON(w, http.StatusForbidden, map[string]any{
				"error":           err.Error(),
				"reauth_required": true,
				"reauth_url":      s.settingsWebAuthnReauthURL(),
			})
			return
		}
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	msg := "已添加密钥：" + cred.Name
	s.writeJSON(w, http.StatusOK, map[string]any{
		"redirect": s.Cfg.UIURL("/settings?tab=webauthn&msg=" + url.QueryEscape(msg)),
	})
}

func (s *Server) handleSettingsWebAuthnDelete(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.Cfg.BasePath+"/settings?tab=webauthn")), http.StatusSeeOther)
		return
	}
	if !s.verifyWriteGuard(w, r) {
		return
	}
	if err := s.Auth.DeleteWebAuthnCredential(r.Context(), sess, user, r.PathValue("id")); err != nil {
		if errors.Is(err, auth.ErrPrivilegedRequired) {
			http.Redirect(w, r, s.settingsWebAuthnReauthURL(), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, s.Cfg.UIURL("/settings?tab=webauthn&err="+url.QueryEscape(err.Error())), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.Cfg.UIURL("/settings?tab=webauthn&msg="+url.QueryEscape("已移除密钥。")), http.StatusSeeOther)
}

func toWebAuthnCredViews(list []store.WebAuthnCredential) []ui.WebAuthnCredView {
	out := make([]ui.WebAuthnCredView, 0, len(list))
	for _, c := range list {
		v := ui.WebAuthnCredView{
			ID:           c.ID,
			Kind:         c.Kind,
			Name:         c.Name,
			CreatedAt:    c.CreatedAt.Format(time.RFC3339),
			CloneWarning: c.CloneWarning,
			BackupState:  c.BackupState,
		}
		if c.LastUsedAt != nil && !c.LastUsedAt.IsZero() {
			v.LastUsedAt = c.LastUsedAt.Format(time.RFC3339)
		}
		out = append(out, v)
	}
	return out
}
