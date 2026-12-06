package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"ianua/internal/auth"
	is3 "ianua/internal/s3"
	"ianua/internal/store"
)

type apiWebAuthnCredDTO struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	CreatedAt    string `json:"created_at"`
	LastUsedAt   string `json:"last_used_at,omitempty"`
	CloneWarning bool   `json:"clone_warning"`
	BackupState  bool   `json:"backup_state"`
}

func toAPIWebAuthnCreds(list []store.WebAuthnCredential) []apiWebAuthnCredDTO {
	out := make([]apiWebAuthnCredDTO, 0, len(list))
	for _, c := range list {
		item := apiWebAuthnCredDTO{
			ID:           c.ID,
			Kind:         c.Kind,
			Name:         c.Name,
			CreatedAt:    c.CreatedAt.Format(time.RFC3339),
			CloneWarning: c.CloneWarning,
			BackupState:  c.BackupState,
		}
		if c.LastUsedAt != nil && !c.LastUsedAt.IsZero() {
			item.LastUsedAt = c.LastUsedAt.Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return out
}

func (s *Server) handleAPIMeGet(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	ctx := r.Context()

	totpEnabled := s.Auth.IsTOTPEnabled(ctx, user.ID)
	totpInfo := map[string]any{
		"enabled":             totpEnabled,
		"pending":             false,
		"recovery_codes_left": 0,
	}
	if totpEnabled {
		totpInfo["recovery_codes_left"] = s.Auth.RemainingRecoveryCodes(ctx, user.ID)
	} else if setup, err := s.Auth.GetPendingTOTPEnroll(ctx, user); err == nil {
		totpInfo["pending"] = true
		totpInfo["secret"] = setup.Secret
		totpInfo["otpauth_url"] = setup.OTPAuthURL
		totpInfo["qr_data_uri"] = setup.QRDataURI
	}

	passkeys := make([]apiWebAuthnCredDTO, 0)
	securityKeys := make([]apiWebAuthnCredDTO, 0)
	if creds, err := s.Auth.ListWebAuthnCredentials(ctx, user.ID); err == nil {
		for _, cv := range toAPIWebAuthnCreds(creds) {
			if cv.Kind == auth.WebAuthnKindPasskey {
				passkeys = append(passkeys, cv)
			} else {
				securityKeys = append(securityKeys, cv)
			}
		}
	}

	s.writeJSON(w, http.StatusOK, map[string]any{
		"user":                  s.toAPIUserDTO(r, user),
		"session":               s.toAPISessionDTO(sess),
		"avatar_upload_enabled": true,
		"pending_email":         s.Auth.PendingEmailChange(ctx, user.ID),
		"totp":                  totpInfo,
		"passkeys":              passkeys,
		"security_keys":         securityKeys,
	})
}

func (s *Server) handleAPIMeReauth(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body struct {
		Password string `json:"password"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	if body.Password == "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "请输入当前密码。")
		return
	}
	if err := s.Auth.ReauthenticatePassword(r.Context(), sess, user, body.Password, s.clientIP(r)); err != nil {
		s.audit(r, user, "auth.reauth", "failure", "user", user.ID, map[string]any{"err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "auth.reauth", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"privileged":       true,
		"privileged_until": s.Auth.PrivilegedUntil(sess).Format(time.RFC3339),
	})
}

func (s *Server) handleAPIMeProfilePatch(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	ctx := r.Context()
	oldEmail := user.Email
	normEmail, err := auth.ValidateEmail(body.Email)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	emailChanged := !strings.EqualFold(strings.TrimSpace(oldEmail), normEmail)
	if emailChanged {
		if !s.requirePrivileged(w, sess) {
			return
		}
		if !s.Auth.IsAdmin(ctx, user) && s.Auth.IsReservedAdminEmail(normEmail) {
			s.writeDomainError(w, auth.ErrReservedAdminEmail)
			return
		}
		if s.Auth.EmailVerificationEnabled(ctx) {
			if existing, err := s.Store.GetUserByEmail(ctx, normEmail); err == nil && existing.ID != user.ID {
				s.writeDomainError(w, auth.ErrEmailExists)
				return
			}
			s.writeDomainError(w, auth.ErrEmailChangeVerifyRequired)
			return
		}
	}
	if err := s.Auth.UpdateProfile(ctx, user, body.Email, body.Name, user.Picture, true); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.profile.update", "success", "user", user.ID, map[string]any{"email_changed": emailChanged})
	needsVerif := s.Auth.EmailVerificationEnabled(ctx) && user.EmailVerifiedAt == nil
	s.writeJSON(w, http.StatusOK, map[string]any{
		"user":               s.toAPIUserDTO(r, user),
		"email_changed":      emailChanged,
		"needs_verification": needsVerif,
	})
}

func (s *Server) handleAPIMeAvatarUpload(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	if !s.originMatches(r) {
		s.writeAPIError(w, http.StatusForbidden, "origin_mismatch", "请求来源校验失败。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, is3.MaxFormBytes)
	if !s.csrfOK(r) {
		s.writeAPIError(w, http.StatusForbidden, "csrf_invalid", "安全校验失败，请刷新页面后重试。")
		return
	}

	file, _, err := r.FormFile("file")
	if err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", "请选择头像图片文件。")
		return
	}
	defer file.Close()

	data, ctype, ext, errMsg := is3.ReadAvatarImage(file)
	if errMsg != "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", errMsg)
		return
	}

	oldPicture := user.Picture
	newURL, err := s.saveAvatar(user.ID, data, ctype, ext)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "头像存储失败，请稍后重试。")
		return
	}
	if err := s.Store.UpdateUserPicture(r.Context(), user.ID, newURL); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.removeOldAvatar(user.ID, oldPicture, newURL)
	s.audit(r, user, "me.avatar.update", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"picture": newURL})
}

func (s *Server) handleAPIMeAvatarDelete(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	if user.Picture == "" {
		s.writeJSON(w, http.StatusOK, map[string]any{"picture": ""})
		return
	}
	oldPicture := user.Picture
	if err := s.Store.UpdateUserPicture(r.Context(), user.ID, ""); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.removeOldAvatar(user.ID, oldPicture, "")
	s.audit(r, user, "me.avatar.delete", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"picture": ""})
}

func (s *Server) handleAPIMePassword(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	_, newTok, err := s.Auth.ChangePassword(
		r.Context(),
		sess,
		user,
		body.CurrentPassword,
		body.NewPassword,
		s.clientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		s.audit(r, user, "me.password.change", "failure", "user", user.ID, map[string]any{"err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.password.change", "success", "user", user.ID, nil)
	csrf := s.setSessionCookie(w, r, newTok)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "csrf_token": csrf})
}

func (s *Server) handleAPIMeTOTPBegin(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	setup, err := s.Auth.BeginTOTPEnroll(r.Context(), sess, user)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"secret":      setup.Secret,
		"otpauth_url": setup.OTPAuthURL,
		"qr_data_uri": setup.QRDataURI,
	})
}

func (s *Server) handleAPIMeTOTPConfirm(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body struct {
		Code string `json:"code"`
	}
	if !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	codes, err := s.Auth.ConfirmTOTPEnroll(r.Context(), sess, user, body.Code)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.totp.enable", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleAPIMeTOTPRecoveryCodes(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	codes, err := s.Auth.RegenerateRecoveryCodes(r.Context(), sess, user)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.totp.recovery_regenerate", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleAPIMeTOTPDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	if err := s.Auth.DisableTOTP(r.Context(), sess, user); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.totp.disable", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIMeWebAuthnBegin(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body waSettingsBeginReq
	if !s.decodeJSONBody(w, r, maxWebAuthnJSONBytes, &body) {
		return
	}
	chID, opts, err := s.Auth.BeginWebAuthnRegister(r.Context(), sess, user, strings.TrimSpace(body.Kind))
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"publicKey":    opts.Response,
	})
}

func (s *Server) handleAPIMeWebAuthnFinish(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body waSettingsFinishReq
	if !s.decodeJSONBody(w, r, maxWebAuthnJSONBytes, &body) {
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(body.Credential))
	if err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "webauthn_invalid", auth.ErrWebAuthnInvalid.Error())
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
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.webauthn.add", "success", "webauthn", cred.ID, map[string]any{"kind": cred.Kind, "name": cred.Name})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"credential": toAPIWebAuthnCreds([]store.WebAuthnCredential{*cred})[0],
	})
}

func (s *Server) handleAPIMeWebAuthnDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	credID := r.PathValue("id")
	if err := s.Auth.DeleteWebAuthnCredential(r.Context(), sess, user, credID); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.webauthn.delete", "success", "webauthn", credID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIMeReauthWebAuthnBegin(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	chID, opts, err := s.Auth.BeginWebAuthnReauth(r.Context(), sess, user, s.clientIP(r))
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": chID,
		"publicKey":    opts.Response,
	})
}

func (s *Server) handleAPIMeReauthWebAuthnFinish(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body waMFABeginFinishReq
	if !s.decodeJSONBody(w, r, maxWebAuthnJSONBytes, &body) {
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body.Credential))
	if err != nil {
		s.audit(r, user, "auth.reauth.webauthn", "failure", "user", user.ID, map[string]any{"err": "invalid_credential_payload"})
		s.writeDomainError(w, auth.ErrWebAuthnInvalid)
		return
	}
	if err := s.Auth.FinishWebAuthnReauth(r.Context(), sess, user, strings.TrimSpace(body.ChallengeID), s.clientIP(r), parsed); err != nil {
		s.audit(r, user, "auth.reauth.webauthn", "failure", "user", user.ID, map[string]any{"err": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "auth.reauth.webauthn", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"privileged":       true,
		"privileged_until": s.Auth.PrivilegedUntil(sess).Format(time.RFC3339),
	})
}

func (s *Server) handleAPIMeEmailChangeRequest(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body struct {
		Email string `json:"email"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	pending, err := s.Auth.RequestEmailChange(r.Context(), sess, user, body.Email, s.clientIP(r))
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.email_change.request", "success", "user", user.ID, map[string]any{"pending_email": pending})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"pending_email": pending,
	})
}

func (s *Server) handleAPIMeEmailChangeConfirm(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	var body struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	if err := s.Auth.ConfirmEmailChange(r.Context(), sess, user, body.Email, body.Code); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.email_change.confirm", "success", "user", user.ID, map[string]any{"email": user.Email})
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"user": s.toAPIUserDTO(r, user),
	})
}

func (s *Server) handleAPIMeEmailChangeCancel(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	if err := s.Auth.CancelEmailChange(r.Context(), user.ID); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.email_change.cancel", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIMeApps(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	clients, err := s.Store.ListPortalClientsForUser(r.Context(), user.ID)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]map[string]any, 0, len(clients))
	for _, c := range clients {
		items = append(items, map[string]any{
			"client_id":   c.ClientID,
			"client_name": clientDisplayLabel(c),
			"client_uri":  c.ClientURI,
			"logo_uri":    c.LogoURI,
			"description": c.Description,
		})
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAPIMeSessionsList(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	sessions, err := s.Store.ListActiveSessionsByUser(r.Context(), user.ID)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]map[string]any, 0, len(sessions))
	for _, x := range sessions {
		amr := x.AMR
		if amr == nil {
			amr = []string{}
		}
		items = append(items, map[string]any{
			"id":                  x.ID,
			"aal":                 x.AAL,
			"amr":                 amr,
			"ip":                  x.IP,
			"user_agent":          x.UserAgent,
			"issued_at":           x.AuthenticatedAt.Format(time.RFC3339),
			"last_seen_at":        x.LastSeenAt.Format(time.RFC3339),
			"expires_at":          x.ExpiresAt.Format(time.RFC3339),
			"absolute_expires_at": x.AbsoluteExpiresAt.Format(time.RFC3339),
			"current":             x.ID == sess.ID,
		})
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAPIMeSessionRevoke(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	sid := r.PathValue("id")
	if sid == sess.ID {
		s.writeAPIError(w, http.StatusBadRequest, "cannot_revoke_current_session", "无法在此处注销当前正在使用的会话，请使用退出登录。")
		return
	}
	if err := s.Store.RevokeUserSession(r.Context(), user.ID, sid); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.session.revoke", "success", "session", sid, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIMeSessionsRevokeOthers(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	if err := s.Store.RevokeOtherUserSessions(r.Context(), user.ID, sess.ID); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, user, "me.sessions.revoke_others", "success", "user", user.ID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIMeConsentsList(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	consents, err := s.Store.ListUserConsents(r.Context(), user.ID)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]map[string]any, 0, len(consents))
	for _, c := range consents {
		name := c.ClientName
		if name == "" {
			name = c.ClientID
		}
		items = append(items, map[string]any{
			"client_id":   c.ClientID,
			"client_name": name,
			"client_uri":  c.ClientURI,
			"logo_uri":    c.LogoURI,
			"scopes":      c.Scopes,
			"granted_at":  c.GrantedAt.Format(time.RFC3339),
			"expires_at":  c.ExpiresAt.Format(time.RFC3339),
		})
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAPIMeConsentRevoke(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	clientID := r.PathValue("clientID")
	ctx := r.Context()
	if err := s.Store.DeleteConsent(ctx, user.ID, clientID); err != nil {
		s.writeDomainError(w, err)
		return
	}
	_ = s.Store.RevokeTokensByClientAndUser(ctx, clientID, user.ID)
	s.audit(r, user, "me.consent.revoke", "success", "client", clientID, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// Keep json import explicitly anchored for static checks if needed.
var _ = json.Unmarshal
