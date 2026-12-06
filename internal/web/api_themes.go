package web

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	is3 "ianua/internal/s3"
	"ianua/internal/store"
	"ianua/internal/ui"
)

const maxThemeZipBytes = 10 << 20 // 10 MiB

var sanitizeThemeNameRe = regexp.MustCompile(`[^a-z0-9_-]+`)

func (s *Server) validBrandLogoURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return true
	}
	if len(raw) > 512 {
		return false
	}
	if strings.HasPrefix(raw, s.Cfg.BasePath+"/avatars/") {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func (s *Server) handleAPIAdminBrandingPatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		SiteName     string `json:"site_name"`
		LogoURL      string `json:"logo_url"`
		PrimaryColor string `json:"primary_color"`
		FooterText   string `json:"footer_text"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}

	siteName := strings.TrimSpace(body.SiteName)
	if len([]rune(siteName)) > 64 {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "站点名称长度不能超过 64 个字符。")
		return
	}
	logoURL := strings.TrimSpace(body.LogoURL)
	if !s.validBrandLogoURL(logoURL) {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_picture", "Logo 地址格式无效。")
		return
	}
	primaryColor := strings.TrimSpace(body.PrimaryColor)
	if primaryColor != "" && !hexColorRe.MatchString(primaryColor) {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "品牌主色必须为 6 位十六进制颜色（例如 #3869ad）。")
		return
	}
	footerText := strings.TrimSpace(body.FooterText)
	if len([]rune(footerText)) > 200 {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", "页脚文案不能超过 200 个字符。")
		return
	}

	ctx := r.Context()
	pairs := [][2]string{
		{store.SettingBrandSiteName, siteName},
		{store.SettingBrandLogoURL, logoURL},
		{store.SettingBrandPrimaryColor, strings.ToLower(primaryColor)},
		{store.SettingBrandFooterText, footerText},
	}
	for _, kv := range pairs {
		if err := s.Store.SetSetting(ctx, kv[0], kv[1]); err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	s.ApplyRuntimeConfig(ctx)
	s.audit(r, actor, "admin.branding.update", "success", "branding", "site", map[string]any{"site_name": siteName})

	s.writeJSON(w, http.StatusOK, map[string]any{
		"branding": s.branding(ctx),
	})
}

func (s *Server) handleAPIAdminBrandingLogoUpload(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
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
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", "请选择 Logo 图片文件。")
		return
	}
	defer file.Close()

	data, ctype, ext, errMsg := is3.ReadAvatarImage(file)
	if errMsg != "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_avatar", errMsg)
		return
	}

	ctx := r.Context()
	oldLogo, _, _ := s.Store.GetSetting(ctx, store.SettingBrandLogoURL)
	newURL, err := s.saveAvatar("_branding", data, ctype, ext)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "Logo 存储失败，请稍后重试。")
		return
	}
	if err := s.Store.SetSetting(ctx, store.SettingBrandLogoURL, newURL); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.removeOldAvatar("_branding", oldLogo, newURL)
	s.audit(r, actor, "admin.branding.logo_update", "success", "branding", "site", nil)

	s.writeJSON(w, http.StatusOK, map[string]any{
		"logo_url": newURL,
		"branding": s.branding(ctx),
	})
}

func (s *Server) handleAPIAdminBrandingLogoDelete(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	ctx := r.Context()
	oldLogo, _, _ := s.Store.GetSetting(ctx, store.SettingBrandLogoURL)
	if err := s.Store.SetSetting(ctx, store.SettingBrandLogoURL, ""); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.removeOldAvatar("_branding", oldLogo, "")
	s.audit(r, actor, "admin.branding.logo_delete", "success", "branding", "site", nil)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"branding": s.branding(ctx),
	})
}

func (s *Server) handleAPIAdminThemeExport(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !s.UI.ValidTheme(name) {
		s.writeAPIError(w, http.StatusNotFound, "not_found", "主题不存在。")
		return
	}
	var buf bytes.Buffer
	if err := s.UI.ExportThemeZip(name, &buf); err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "导出主题失败。")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.zip"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleAPIAdminThemeImport(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.originMatches(r) {
		s.writeAPIError(w, http.StatusForbidden, "origin_mismatch", "请求来源校验失败。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxThemeZipBytes+is3.MaxFormBytes)
	if err := r.ParseMultipartForm(maxThemeZipBytes + is3.MaxFormBytes); err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_theme_package", "主题压缩包过大或格式无效。")
		return
	}
	if !s.csrfOK(r) {
		s.writeAPIError(w, http.StatusForbidden, "csrf_invalid", "安全校验失败，请刷新页面后重试。")
		return
	}
	if !s.Cfg.AllowThemeUpload {
		s.writeAPIError(w, http.StatusForbidden, "theme_upload_disabled", "Web 端主题导入默认关闭，如需开启请在服务端配置 ALLOW_THEME_UPLOAD=true。")
		return
	}
	if !s.requireOwner(w, r, actor) {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}

	file, hdr, err := r.FormFile("file")
	if err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_theme_package", "请选择主题 .zip 压缩包。")
		return
	}
	defer file.Close()

	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" && hdr != nil {
		base := strings.TrimSuffix(filepath.Base(hdr.Filename), filepath.Ext(hdr.Filename))
		base = sanitizeThemeNameRe.ReplaceAllString(strings.ToLower(base), "-")
		name = strings.Trim(base, "-_")
	}

	zipBytes, err := io.ReadAll(io.LimitReader(file, maxThemeZipBytes+1))
	if err != nil || len(zipBytes) > maxThemeZipBytes {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_theme_package", "主题压缩包不能超过 10 MB。")
		return
	}

	info, err := s.UI.ImportThemeZip(name, bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		switch {
		case errors.Is(err, ui.ErrCustomDirDisabled):
			s.writeAPIError(w, http.StatusBadRequest, "custom_templates_disabled", err.Error())
		case errors.Is(err, ui.ErrInvalidThemeName):
			s.writeAPIError(w, http.StatusBadRequest, "invalid_theme_name", err.Error())
		case errors.Is(err, ui.ErrInvalidThemePackage):
			s.writeAPIError(w, http.StatusBadRequest, "invalid_theme_package", err.Error())
		default:
			s.writeAPIError(w, http.StatusInternalServerError, "internal_error", err.Error())
		}
		return
	}

	s.audit(r, actor, "admin.theme.import", "success", "theme", info.Name, nil)
	s.writeJSON(w, http.StatusCreated, map[string]any{
		"theme":  info,
		"themes": s.UI.ThemeList(),
	})
}

func (s *Server) handleAPIAdminThemeDelete(w http.ResponseWriter, r *http.Request, sess *store.Session, actor *store.User) {
	if !s.Cfg.AllowThemeUpload {
		s.writeAPIError(w, http.StatusForbidden, "theme_upload_disabled", "Web 端主题管理默认关闭，如需开启请在服务端配置 ALLOW_THEME_UPLOAD=true。")
		return
	}
	if !s.requireOwner(w, r, actor) {
		return
	}
	if !s.requirePrivileged(w, sess) {
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if err := s.UI.DeleteCustomTheme(name); err != nil {
		switch {
		case errors.Is(err, ui.ErrCustomDirDisabled):
			s.writeAPIError(w, http.StatusBadRequest, "custom_templates_disabled", err.Error())
		case errors.Is(err, ui.ErrInvalidThemeName):
			s.writeAPIError(w, http.StatusBadRequest, "invalid_theme_name", err.Error())
		case errors.Is(err, ui.ErrThemeNotCustom):
			s.writeAPIError(w, http.StatusBadRequest, "theme_not_custom", err.Error())
		default:
			s.writeAPIError(w, http.StatusInternalServerError, "internal_error", err.Error())
		}
		return
	}

	ctx := r.Context()
	if cur, ok, _ := s.Store.GetSetting(ctx, store.SettingDefaultTheme); ok && cur == name && !s.UI.ValidTheme(name) {
		_ = s.Store.SetSetting(ctx, store.SettingDefaultTheme, "default")
	}
	s.audit(r, actor, "admin.theme.delete", "success", "theme", name, nil)

	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"default_theme": s.defaultTheme(ctx),
		"themes":        s.UI.ThemeList(),
	})
}
