package web

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ianua/internal/auth"
	icrypto "ianua/internal/crypto"
	iooidc "ianua/internal/oidc"
	"ianua/internal/safenet"
	"ianua/internal/store"
)

func (s *Server) outboundPolicy() *safenet.Policy {
	if s == nil || s.Cfg == nil {
		return safenet.DefaultPolicy()
	}
	return safenet.NewPolicy(s.Cfg.OutboundAllowCIDRs)
}

type runtimeConfigResolved struct {
	smtpURI            string
	smtpFrom           string
	smtpSource         string
	s3Endpoint         string
	s3Bucket           string
	s3Region           string
	s3AccessKey        string
	s3SecretKey        string
	s3PublicURL        string
	s3Source           string
	gatechaAPIKey      string
	gatechaPublicURL   string
	gatechaInternalURL string
	gatechaSource      string
	siteName           string
}

func (s *Server) decryptSetting(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return ""
	}
	plain, err := icrypto.Decrypt(s.Cfg.AEADKey(), b)
	if err != nil {
		return ""
	}
	return string(plain)
}

func (s *Server) encryptSetting(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	enc, err := icrypto.Encrypt(s.Cfg.AEADKey(), []byte(plain))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(enc), nil
}

func (s *Server) resolveRuntimeConfig(ctx context.Context) runtimeConfigResolved {
	m, _ := s.Store.GetAllSettings(ctx)
	out := runtimeConfigResolved{
		siteName: s.Cfg.SiteName,
	}
	if v := strings.TrimSpace(m[store.SettingBrandSiteName]); v != "" {
		out.siteName = v
	}
	if out.siteName == "" {
		out.siteName = "ianua"
	}

	// SMTP: DB override > .env
	_, hasDBSMTPURI := m[store.SettingCfgSMTPURIEnc]
	_, hasDBSMTPFrom := m[store.SettingCfgSMTPFrom]
	if hasDBSMTPURI || hasDBSMTPFrom {
		out.smtpURI = s.decryptSetting(m[store.SettingCfgSMTPURIEnc])
		out.smtpFrom = strings.TrimSpace(m[store.SettingCfgSMTPFrom])
		out.smtpSource = "database"
	} else if strings.TrimSpace(s.Cfg.SMTPURI) != "" {
		out.smtpURI = s.Cfg.SMTPURI
		out.smtpFrom = s.Cfg.SMTPFrom
		out.smtpSource = "env"
	} else {
		out.smtpSource = "none"
	}

	// S3: DB override > .env
	_, hasDBS3Endpoint := m[store.SettingCfgS3Endpoint]
	_, hasDBS3Bucket := m[store.SettingCfgS3Bucket]
	if hasDBS3Endpoint || hasDBS3Bucket {
		out.s3Endpoint = strings.TrimRight(strings.TrimSpace(m[store.SettingCfgS3Endpoint]), "/")
		out.s3Bucket = strings.TrimSpace(m[store.SettingCfgS3Bucket])
		out.s3Region = strings.TrimSpace(m[store.SettingCfgS3Region])
		if out.s3Region == "" {
			out.s3Region = "us-east-1"
		}
		out.s3AccessKey = strings.TrimSpace(m[store.SettingCfgS3AccessKey])
		out.s3SecretKey = s.decryptSetting(m[store.SettingCfgS3SecretKeyEnc])
		out.s3PublicURL = strings.TrimRight(strings.TrimSpace(m[store.SettingCfgS3PublicURL]), "/")
		out.s3Source = "database"
	} else if strings.TrimSpace(s.Cfg.S3Endpoint) != "" && strings.TrimSpace(s.Cfg.S3Bucket) != "" {
		out.s3Endpoint = s.Cfg.S3Endpoint
		out.s3Bucket = s.Cfg.S3Bucket
		out.s3Region = s.Cfg.S3Region
		out.s3AccessKey = s.Cfg.S3AccessKey
		out.s3SecretKey = s.Cfg.S3SecretKey
		out.s3PublicURL = s.Cfg.S3PublicURL
		out.s3Source = "env"
	} else {
		out.s3Region = "us-east-1"
		out.s3Source = "none"
	}

	// GateCHA: DB override > .env
	_, hasDBGKey := m[store.SettingCfgGatechaAPIKeyEnc]
	_, hasDBGPub := m[store.SettingCfgGatechaPublicURL]
	if hasDBGKey || hasDBGPub {
		out.gatechaAPIKey = s.decryptSetting(m[store.SettingCfgGatechaAPIKeyEnc])
		out.gatechaPublicURL = strings.TrimRight(strings.TrimSpace(m[store.SettingCfgGatechaPublicURL]), "/")
		out.gatechaInternalURL = strings.TrimRight(strings.TrimSpace(m[store.SettingCfgGatechaInternalURL]), "/")
		out.gatechaSource = "database"
	} else if strings.TrimSpace(s.Cfg.GatechaAPIKey) != "" && strings.TrimSpace(s.Cfg.GatechaPublicURL) != "" {
		out.gatechaAPIKey = s.Cfg.GatechaAPIKey
		out.gatechaPublicURL = s.Cfg.GatechaPublicURL
		out.gatechaInternalURL = s.Cfg.GatechaInternalURL
		out.gatechaSource = "env"
	} else {
		out.gatechaSource = "none"
	}
	return out
}

// ApplyRuntimeConfig applies DB overrides (with .env fallback) to live Mailer, S3, and GateCHA instances.
func (s *Server) ApplyRuntimeConfig(ctx context.Context) {
	if s == nil {
		return
	}
	res := s.resolveRuntimeConfig(ctx)
	if s.Auth != nil && s.Auth.Mailer != nil {
		s.Auth.Mailer.Configure(res.smtpURI, res.smtpFrom, res.siteName)
	}
	if s.S3 != nil {
		s.S3.Configure(res.s3Endpoint, res.s3Bucket, res.s3Region, res.s3AccessKey, res.s3SecretKey, res.s3PublicURL)
	}
	if s.Captcha != nil {
		s.Captcha.Configure(res.gatechaAPIKey, res.gatechaPublicURL, res.gatechaInternalURL)
	}
}

func maskSMTPURI(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "smtp://***"
	}
	hasMasked := false
	if u.User != nil {
		user := u.User.Username()
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(user, "IANUA_MASKED_SECRET")
			hasMasked = true
		}
	}
	out := u.String()
	if hasMasked {
		out = strings.Replace(out, "IANUA_MASKED_SECRET", "********", 1)
	}
	return out
}

func (s *Server) buildAdminConfigPayload(ctx context.Context) map[string]any {
	r := s.resolveRuntimeConfig(ctx)
	return map[string]any{
		"smtp": map[string]any{
			"source":     r.smtpSource,
			"enabled":    s.Auth != nil && s.Auth.Mailer != nil && s.Auth.Mailer.Enabled(),
			"uri_masked": maskSMTPURI(r.smtpURI),
			"has_uri":    r.smtpURI != "",
			"from":       r.smtpFrom,
			"has_env":    strings.TrimSpace(s.Cfg.SMTPURI) != "",
		},
		"s3": map[string]any{
			"source":         r.s3Source,
			"enabled":        s.S3 != nil && s.S3.Enabled(),
			"endpoint":       r.s3Endpoint,
			"bucket":         r.s3Bucket,
			"region":         r.s3Region,
			"access_key":     r.s3AccessKey,
			"has_secret_key": r.s3SecretKey != "",
			"public_url":     r.s3PublicURL,
			"has_env":        strings.TrimSpace(s.Cfg.S3Endpoint) != "" && strings.TrimSpace(s.Cfg.S3Bucket) != "",
		},
		"gatecha": map[string]any{
			"source":       r.gatechaSource,
			"enabled":      s.Captcha != nil && s.Captcha.Enabled(),
			"public_url":   r.gatechaPublicURL,
			"internal_url": r.gatechaInternalURL,
			"has_api_key":  r.gatechaAPIKey != "",
			"has_env":      strings.TrimSpace(s.Cfg.GatechaAPIKey) != "" && strings.TrimSpace(s.Cfg.GatechaPublicURL) != "",
		},
	}
}

func (s *Server) handleAPIAdminConfigGet(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	s.writeJSON(w, http.StatusOK, s.buildAdminConfigPayload(r.Context()))
}

func (s *Server) handleAPIAdminConfigSMTPPatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		ResetToEnv bool   `json:"reset_to_env"`
		SMTPURI    string `json:"smtp_uri"`
		SMTPFrom   string `json:"smtp_from"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	ctx := r.Context()
	if body.ResetToEnv {
		if err := s.Store.DeleteSettings(ctx, store.SettingCfgSMTPURIEnc, store.SettingCfgSMTPFrom); err != nil {
			s.writeDomainError(w, err)
			return
		}
		s.ApplyRuntimeConfig(ctx)
		s.audit(r, actor, "admin.config.smtp.reset", "success", "config", "smtp", nil)
		s.writeJSON(w, http.StatusOK, s.buildAdminConfigPayload(ctx))
		return
	}

	rawURI := strings.TrimSpace(body.SMTPURI)
	if rawURI != "" {
		u, err := url.Parse(rawURI)
		if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.Hostname() == "" {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "SMTP URI 格式无效（仅支持 smtp:// 或 smtps://）。")
			return
		}
		if err := s.outboundPolicy().ValidateHost(u.Hostname()); err != nil {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "SMTP 主机不被出站安全策略允许（默认禁止环回、云元数据及未放行的内网地址）。")
			return
		}
		enc, err := s.encryptSetting(rawURI)
		if err != nil {
			s.writeDomainError(w, err)
			return
		}
		if err := s.Store.SetSetting(ctx, store.SettingCfgSMTPURIEnc, enc); err != nil {
			s.writeDomainError(w, err)
			return
		}
	} else {
		// Preserve existing DB secret when updating only SMTPFrom unless neither existed yet.
		if _, ok, _ := s.Store.GetSetting(ctx, store.SettingCfgSMTPURIEnc); !ok && strings.TrimSpace(s.Cfg.SMTPURI) != "" {
			enc, err := s.encryptSetting(s.Cfg.SMTPURI)
			if err == nil && enc != "" {
				_ = s.Store.SetSetting(ctx, store.SettingCfgSMTPURIEnc, enc)
			}
		}
	}

	if err := s.Store.SetSetting(ctx, store.SettingCfgSMTPFrom, strings.TrimSpace(body.SMTPFrom)); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.ApplyRuntimeConfig(ctx)
	s.audit(r, actor, "admin.config.smtp.update", "success", "config", "smtp", map[string]any{"from": strings.TrimSpace(body.SMTPFrom)})
	s.writeJSON(w, http.StatusOK, s.buildAdminConfigPayload(ctx))
}

func (s *Server) handleAPIAdminConfigSMTPTest(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		Recipient string `json:"recipient"`
	}
	if r.ContentLength != 0 && !s.decodeJSONBody(w, r, 4<<10, &body) {
		return
	}
	recipient := strings.TrimSpace(body.Recipient)
	if recipient == "" {
		recipient = actor.Email
	}
	norm, err := auth.ValidateEmail(recipient)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	if err := s.Auth.Mailer.SendTest(r.Context(), norm); err != nil {
		log.Printf("admin smtp test failed (actor=%s): %v", actor.Email, err)
		msg := safenet.SanitizeError(err)
		s.audit(r, actor, "admin.config.smtp.test", "failure", "config", "smtp", map[string]any{"recipient": norm, "error": msg})
		s.writeAPIError(w, http.StatusBadRequest, "integration_test_failed", "测试邮件发送失败："+msg)
		return
	}
	s.audit(r, actor, "admin.config.smtp.test", "success", "config", "smtp", map[string]any{"recipient": norm})
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "recipient": norm})
}

func (s *Server) handleAPIAdminConfigS3Patch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		ResetToEnv bool   `json:"reset_to_env"`
		Endpoint   string `json:"endpoint"`
		Bucket     string `json:"bucket"`
		Region     string `json:"region"`
		AccessKey  string `json:"access_key"`
		SecretKey  string `json:"secret_key"`
		PublicURL  string `json:"public_url"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	ctx := r.Context()
	if body.ResetToEnv {
		if err := s.Store.DeleteSettings(ctx,
			store.SettingCfgS3Endpoint, store.SettingCfgS3Bucket, store.SettingCfgS3Region,
			store.SettingCfgS3AccessKey, store.SettingCfgS3SecretKeyEnc, store.SettingCfgS3PublicURL,
		); err != nil {
			s.writeDomainError(w, err)
			return
		}
		s.ApplyRuntimeConfig(ctx)
		s.audit(r, actor, "admin.config.s3.reset", "success", "config", "s3", nil)
		s.writeJSON(w, http.StatusOK, s.buildAdminConfigPayload(ctx))
		return
	}

	ep := strings.TrimRight(strings.TrimSpace(body.Endpoint), "/")
	if ep != "" {
		if _, ok := validateHTTPURL(ep); !ok {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "S3 Endpoint 必须为 http:// 或 https:// URL。")
			return
		}
		if u, err := url.Parse(ep); err != nil || s.outboundPolicy().ValidateHost(u.Hostname()) != nil {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "S3 Endpoint 主机不被出站安全策略允许（默认禁止环回、云元数据及未放行的内网地址）。")
			return
		}
	}
	pub := strings.TrimRight(strings.TrimSpace(body.PublicURL), "/")
	if pub != "" {
		if _, ok := validateHTTPURL(pub); !ok {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "S3 公开访问地址必须为 http:// 或 https:// URL。")
			return
		}
	}
	region := strings.TrimSpace(body.Region)
	if region == "" {
		region = "us-east-1"
	}
	if sec := strings.TrimSpace(body.SecretKey); sec != "" {
		enc, err := s.encryptSetting(sec)
		if err != nil {
			s.writeDomainError(w, err)
			return
		}
		if err := s.Store.SetSetting(ctx, store.SettingCfgS3SecretKeyEnc, enc); err != nil {
			s.writeDomainError(w, err)
			return
		}
	} else if _, ok, _ := s.Store.GetSetting(ctx, store.SettingCfgS3SecretKeyEnc); !ok && strings.TrimSpace(s.Cfg.S3SecretKey) != "" {
		if enc, err := s.encryptSetting(s.Cfg.S3SecretKey); err == nil && enc != "" {
			_ = s.Store.SetSetting(ctx, store.SettingCfgS3SecretKeyEnc, enc)
		}
	}

	pairs := [][2]string{
		{store.SettingCfgS3Endpoint, ep},
		{store.SettingCfgS3Bucket, strings.TrimSpace(body.Bucket)},
		{store.SettingCfgS3Region, region},
		{store.SettingCfgS3AccessKey, strings.TrimSpace(body.AccessKey)},
		{store.SettingCfgS3PublicURL, pub},
	}
	for _, kv := range pairs {
		if err := s.Store.SetSetting(ctx, kv[0], kv[1]); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	s.ApplyRuntimeConfig(ctx)
	s.audit(r, actor, "admin.config.s3.update", "success", "config", "s3", map[string]any{"bucket": strings.TrimSpace(body.Bucket)})
	s.writeJSON(w, http.StatusOK, s.buildAdminConfigPayload(ctx))
}

func (s *Server) handleAPIAdminConfigS3Test(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	if err := s.S3.TestConnection(r.Context()); err != nil {
		log.Printf("admin s3 test failed (actor=%s): %v", actor.Email, err)
		msg := safenet.SanitizeError(err)
		s.audit(r, actor, "admin.config.s3.test", "failure", "config", "s3", map[string]any{"error": msg})
		s.writeAPIError(w, http.StatusBadRequest, "integration_test_failed", "S3 连通性测试失败："+msg)
		return
	}
	s.audit(r, actor, "admin.config.s3.test", "success", "config", "s3", nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAPIAdminConfigGatechaPatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		ResetToEnv  bool   `json:"reset_to_env"`
		APIKey      string `json:"api_key"`
		PublicURL   string `json:"public_url"`
		InternalURL string `json:"internal_url"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	ctx := r.Context()
	if body.ResetToEnv {
		if err := s.Store.DeleteSettings(ctx,
			store.SettingCfgGatechaAPIKeyEnc, store.SettingCfgGatechaPublicURL, store.SettingCfgGatechaInternalURL,
		); err != nil {
			s.writeDomainError(w, err)
			return
		}
		s.ApplyRuntimeConfig(ctx)
		s.audit(r, actor, "admin.config.gatecha.reset", "success", "config", "gatecha", nil)
		s.writeJSON(w, http.StatusOK, s.buildAdminConfigPayload(ctx))
		return
	}

	pub := strings.TrimRight(strings.TrimSpace(body.PublicURL), "/")
	if pub != "" {
		if _, ok := validateHTTPURL(pub); !ok {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "GateCHA 公网地址必须为 http:// 或 https:// URL。")
			return
		}
		if u, err := url.Parse(pub); err != nil || s.outboundPolicy().ValidateHost(u.Hostname()) != nil {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "GateCHA 公网地址主机不被出站安全策略允许。")
			return
		}
	}
	intl := strings.TrimRight(strings.TrimSpace(body.InternalURL), "/")
	if intl != "" {
		if _, ok := validateHTTPURL(intl); !ok {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "GateCHA 内网地址必须为 http:// 或 https:// URL。")
			return
		}
		if u, err := url.Parse(intl); err != nil || s.outboundPolicy().ValidateHost(u.Hostname()) != nil {
			s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "GateCHA 内网地址主机不被出站安全策略允许（如需连接内网请配置 OUTBOUND_ALLOW_CIDRS）。")
			return
		}
	}
	if key := strings.TrimSpace(body.APIKey); key != "" {
		enc, err := s.encryptSetting(key)
		if err != nil {
			s.writeDomainError(w, err)
			return
		}
		if err := s.Store.SetSetting(ctx, store.SettingCfgGatechaAPIKeyEnc, enc); err != nil {
			s.writeDomainError(w, err)
			return
		}
	} else if _, ok, _ := s.Store.GetSetting(ctx, store.SettingCfgGatechaAPIKeyEnc); !ok && strings.TrimSpace(s.Cfg.GatechaAPIKey) != "" {
		if enc, err := s.encryptSetting(s.Cfg.GatechaAPIKey); err == nil && enc != "" {
			_ = s.Store.SetSetting(ctx, store.SettingCfgGatechaAPIKeyEnc, enc)
		}
	}

	for _, kv := range [][2]string{
		{store.SettingCfgGatechaPublicURL, pub},
		{store.SettingCfgGatechaInternalURL, intl},
	} {
		if err := s.Store.SetSetting(ctx, kv[0], kv[1]); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	s.ApplyRuntimeConfig(ctx)
	s.audit(r, actor, "admin.config.gatecha.update", "success", "config", "gatecha", nil)
	s.writeJSON(w, http.StatusOK, s.buildAdminConfigPayload(ctx))
}

func (s *Server) handleAPIAdminConfigGatechaTest(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	if err := s.Captcha.TestConnection(r.Context()); err != nil {
		log.Printf("admin gatecha test failed (actor=%s): %v", actor.Email, err)
		msg := safenet.SanitizeError(err)
		s.audit(r, actor, "admin.config.gatecha.test", "failure", "config", "gatecha", map[string]any{"error": msg})
		s.writeAPIError(w, http.StatusBadRequest, "integration_test_failed", "GateCHA 连通性检测失败："+msg)
		return
	}
	s.audit(r, actor, "admin.config.gatecha.test", "success", "config", "gatecha", nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- OIDC Signing Key Rotation & Hot Backup ----------

type apiOIDCKeyDTO struct {
	ID        string `json:"id"`
	Algorithm string `json:"algorithm"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

func (s *Server) listAPIKeys(ctx context.Context) ([]apiOIDCKeyDTO, error) {
	keys, err := s.Store.ListOIDCKeys(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]apiOIDCKeyDTO, 0, len(keys))
	for _, k := range keys {
		items = append(items, apiOIDCKeyDTO{
			ID:        k.ID,
			Algorithm: k.Algorithm,
			Status:    k.Status,
			CreatedAt: k.CreatedAt.Format(time.RFC3339),
		})
	}
	return items, nil
}

func (s *Server) handleAPIAdminOpsKeysList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	items, err := s.listAPIKeys(r.Context())
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAPIAdminOpsKeysRotate(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requirePrivileged(w, sess) {
		return
	}
	ctx := r.Context()
	newKey, err := iooidc.GenerateSigningKey(s.Cfg)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	if err := s.Store.RotateOIDCKey(ctx, newKey); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.oidc_key.rotate", "success", "oidc_key", newKey.ID, nil)
	items, _ := s.listAPIKeys(ctx)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"active_kid": newKey.ID,
		"items":      items,
	})
}

func (s *Server) handleAPIAdminOpsKeysDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requirePrivileged(w, sess) {
		return
	}
	id := r.PathValue("id")
	ctx := r.Context()
	if err := s.Store.DeleteVerifyOnlyOIDCKey(ctx, id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.oidc_key.delete", "success", "oidc_key", id, nil)
	items, _ := s.listAPIKeys(ctx)
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAPIAdminOpsBackup(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.requireOwner(w, r, actor) {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	if !s.backupMu.TryLock() {
		s.audit(r, actor, "admin.backup.download", "failure", "system", "database", map[string]any{"error": "backup_in_progress"})
		s.writeAPIError(w, http.StatusConflict, "backup_in_progress", "已有数据库备份任务正在进行，请稍后重试。")
		return
	}
	defer s.backupMu.Unlock()

	if !s.Auth.Limiter.Allow("backup:user:"+actor.ID, 3, 10*time.Minute) || !s.Auth.Limiter.Allow("backup:global", 5, 10*time.Minute) {
		s.audit(r, actor, "admin.backup.download", "failure", "system", "database", map[string]any{"error": "rate_limited"})
		s.writeDomainError(w, auth.ErrRateLimited)
		return
	}
	tmpDir, err := os.MkdirTemp("", "ianua-backup-*")
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	defer os.RemoveAll(tmpDir)

	dst := filepath.Join(tmpDir, "backup.db")
	if err := s.Store.BackupTo(r.Context(), dst); err != nil {
		s.audit(r, actor, "admin.backup.download", "failure", "system", "database", map[string]any{"error": err.Error()})
		s.writeDomainError(w, err)
		return
	}
	f, err := os.Open(dst)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	defer f.Close()

	s.audit(r, actor, "admin.backup.download", "success", "system", "database", nil)
	filename := fmt.Sprintf("ianua-backup-%s.db", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}
