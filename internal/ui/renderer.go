package ui

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	texttemplate "text/template"
	"time"
)

const ThemeCookie = "ianua_theme"

var builtinCatalog = map[string]ThemeInfo{
	"default": {Label: "Material You", Desc: "基于品牌色种子生成的 Material 3 色板，配以大圆角卡片、填充式输入框、胶囊按钮与按压涟漪效果。", Swatch: []string{"#3869ad", "#d8e2f7", "#f8f9ff", "#191c20"}},
	"aurora":  {Label: "暗色极光", Desc: "深空渐变光晕与玻璃拟态卡片，固定为暗色主题。", Swatch: []string{"#5b7cfa", "#38bdf8", "#12182f", "#070b18"}},
	"split":   {Label: "分屏企业风", Desc: "左侧品牌展示区、右侧表单区，窄屏下折叠为顶部栏。", Swatch: []string{"#173d75", "#2f62ab", "#f6f8fb", "#101722"}},
	"mono":    {Label: "极简纸感", Desc: "无卡片容器，采用细分割线与下划线输入框，呈纸面风格排版。", Swatch: []string{"#1c1b15", "#faf9f7", "#c9c6ba", "#8f8b7c"}},
	"mc":      {Label: "像素方块", Desc: "Minecraft 经典主菜单风格：泥土纹理、草方块地平线、像素字体与闪烁标语。", Swatch: []string{"#7cbd6b", "#79553a", "#ffff55", "#4c7f30"}},
}

var sharedPageFiles = []string{
	"_avatar.html",
	"login.html",
	"registration.html",
	"mfa.html",
	"recovery.html",
	"verification.html",
	"settings.html",
	"consent.html",
	"logout.html",
	"welcome.html",
	"error.html",
	"_admin.html",
	"admin_dashboard.html",
	"admin_identities.html",
	"admin_identity.html",
	"admin_clients.html",
	"admin_client_form.html",
	"admin_appearance.html",
	"admin_mail.html",
	"admin_settings.html",
}

type Options struct {
	EmbedTemplates fs.FS
	EmbedStatic    fs.FS
	CustomDir      string
	DevMode        bool
	BasePath       string
	SiteName       string
}

type snapshot struct {
	themeSets     map[string]*template.Template
	themeNames    []string
	catalog       map[string]ThemeInfo
	assetVersions map[string]map[string]string
	emailTpls     map[string]*texttemplate.Template
	customActive  bool
	loadedAt      time.Time
}

// Renderer compiles and renders HTML themes/pages and plain-text email templates,
// overlaying CUSTOM_TEMPLATES_DIR over embedded templates with atomic safe reload.
type Renderer struct {
	opts Options

	mu   sync.RWMutex
	snap *snapshot
}

func NewRenderer(opts Options) (*Renderer, error) {
	r := &Renderer{opts: opts}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Renderer) baseTemplateFS() fs.FS {
	if r.opts.DevMode {
		return os.DirFS(".")
	}
	return r.opts.EmbedTemplates
}

func (r *Renderer) baseStaticFS() fs.FS {
	if r.opts.DevMode {
		return os.DirFS(".")
	}
	return r.opts.EmbedStatic
}

func (r *Renderer) customFS() (fs.FS, bool) {
	if r.opts.CustomDir == "" {
		return nil, false
	}
	info, err := os.Stat(r.opts.CustomDir)
	if err != nil || !info.IsDir() {
		return nil, false
	}
	return os.DirFS(r.opts.CustomDir), true
}

// Reload compiles all themes, pages, and email templates into a fresh snapshot.
// If any template fails to parse, the previous known-good snapshot remains active.
func (r *Renderer) Reload() error {
	baseFS := r.baseTemplateFS()
	customFS, customActive := r.customFS()

	// Collect theme names from base and custom directories
	themeOriginCustom := map[string]bool{}
	collectThemes := func(fsys fs.FS, root string, isCustom bool) error {
		if fsys == nil {
			return nil
		}
		dirs, err := fs.ReadDir(fsys, root)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		for _, d := range dirs {
			if !d.IsDir() {
				continue
			}
			name := d.Name()
			if !themeAssetRe.MatchString(name) {
				continue
			}
			// Only count directories that contain theme.html
			if _, err := fs.Stat(fsys, path.Join(root, name, "theme.html")); err == nil {
				if isCustom || !themeOriginCustom[name] {
					themeOriginCustom[name] = isCustom
				}
			}
		}
		return nil
	}

	if err := collectThemes(baseFS, "templates/themes", false); err != nil {
		return fmt.Errorf("scan built-in themes: %w", err)
	}
	if customActive {
		_ = collectThemes(customFS, "themes", true)
	}
	if _, ok := themeOriginCustom["default"]; !ok {
		return fmt.Errorf("templates/themes 下缺少 default 主题")
	}

	var names []string
	for n := range themeOriginCustom {
		names = append(names, n)
	}
	sort.Strings(names)

	assetVers := make(map[string]map[string]string, len(names))
	catalog := make(map[string]ThemeInfo, len(names))

	// Build FuncMap referencing the snapshot-in-progress catalog & assetVers
	funcs := buildFuncMap(catalog, assetVers)

	sets := make(map[string]*template.Template, len(names))
	for _, name := range names {
		// Theme metadata
		info := ThemeInfo{Name: name, Label: name, Desc: "内置主题", Custom: themeOriginCustom[name]}
		if bi, ok := builtinCatalog[name]; ok {
			info = bi
			info.Name = name
			info.Custom = themeOriginCustom[name]
		}
		if metaBytes, ok := readOverlay(customFS, path.Join("themes", name, "theme.json"), baseFS, path.Join("templates/themes", name, "theme.json")); ok {
			var parsed ThemeInfo
			if err := json.Unmarshal(metaBytes, &parsed); err != nil {
				return fmt.Errorf("theme %q theme.json: %w", name, err)
			}
			if parsed.Label != "" {
				info.Label = parsed.Label
			}
			if parsed.Desc != "" {
				info.Desc = parsed.Desc
			}
			if len(parsed.Swatch) > 0 {
				info.Swatch = parsed.Swatch
			}
		}
		catalog[name] = info

		// Theme asset hashes (custom overlays base)
		assetVers[name] = computeThemeAssetVersions(baseFS, customFS, name)

		// Parse theme.html + all shared pages (custom overlays base)
		t := template.New(name).Funcs(funcs)
		themeBytes, ok := readOverlay(customFS, path.Join("themes", name, "theme.html"), baseFS, path.Join("templates/themes", name, "theme.html"))
		if !ok {
			return fmt.Errorf("theme %q missing theme.html", name)
		}
		if _, err := t.New("theme.html").Parse(string(themeBytes)); err != nil {
			return fmt.Errorf("theme %q theme.html: %w", name, err)
		}

		for _, pageFile := range sharedPageFiles {
			pageBytes, ok := readOverlay(customFS, path.Join("pages", pageFile), baseFS, path.Join("templates", pageFile))
			if !ok {
				return fmt.Errorf("missing template %s", pageFile)
			}
			if _, err := t.New(pageFile).Parse(string(pageBytes)); err != nil {
				return fmt.Errorf("theme %q page %s: %w", name, pageFile, err)
			}
		}
		sets[name] = t
	}

	// Email templates
	emailTpls, err := loadEmailTemplates(baseFS, customFS)
	if err != nil {
		return err
	}

	newSnap := &snapshot{
		themeSets:     sets,
		themeNames:    names,
		catalog:       catalog,
		assetVersions: assetVers,
		emailTpls:     emailTpls,
		customActive:  customActive,
		loadedAt:      time.Now(),
	}
	r.mu.Lock()
	r.snap = newSnap
	r.mu.Unlock()
	return nil
}

func readOverlay(customFS fs.FS, customPath string, baseFS fs.FS, basePath string) ([]byte, bool) {
	if customFS != nil {
		if b, err := fs.ReadFile(customFS, customPath); err == nil {
			return b, true
		}
	}
	if baseFS != nil {
		if b, err := fs.ReadFile(baseFS, basePath); err == nil {
			return b, true
		}
	}
	return nil, false
}

func computeThemeAssetVersions(baseFS, customFS fs.FS, theme string) map[string]string {
	m := map[string]string{}
	walk := func(fsys fs.FS, root string) {
		if fsys == nil {
			return
		}
		if _, err := fs.Stat(fsys, root); err != nil {
			return
		}
		_ = fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if b, err := fs.ReadFile(fsys, p); err == nil {
				sum := sha1.Sum(b)
				m[d.Name()] = hex.EncodeToString(sum[:4])
			}
			return nil
		})
	}
	walk(baseFS, path.Join("templates/themes", theme, "assets"))
	walk(customFS, path.Join("themes", theme, "assets"))
	return m
}

func loadEmailTemplates(baseFS, customFS fs.FS) (map[string]*texttemplate.Template, error) {
	files := map[string][]byte{}
	readDir := func(fsys fs.FS, dir string) error {
		if fsys == nil {
			return nil
		}
		entries, err := fs.ReadDir(fsys, dir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
				continue
			}
			b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
			if err != nil {
				return err
			}
			files[e.Name()] = b
		}
		return nil
	}
	if err := readDir(baseFS, "templates/email"); err != nil {
		return nil, fmt.Errorf("read built-in email templates: %w", err)
	}
	if err := readDir(customFS, "email"); err != nil {
		return nil, fmt.Errorf("read custom email templates: %w", err)
	}

	out := make(map[string]*texttemplate.Template, len(files))
	for name, b := range files {
		t, err := texttemplate.New(name).Parse(string(b))
		if err != nil {
			return nil, fmt.Errorf("email template %s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
}

func (r *Renderer) currentSnap() *snapshot {
	if r.opts.DevMode {
		if err := r.Reload(); err != nil {
			log.Printf("dev 模板热加载失败，沿用上一版: %v", err)
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snap
}

func (r *Renderer) Render(w http.ResponseWriter, pageName string, d *PageData) {
	if d.At == "" {
		d.At = time.Now().Format("2006-01-02 15:04")
	}
	if d.SiteName == "" {
		d.SiteName = r.opts.SiteName
	}
	d.Prefix = r.opts.BasePath

	s := r.currentSnap()
	t, ok := s.themeSets[d.Theme]
	if !ok {
		t = s.themeSets["default"]
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, pageName, d); err != nil {
		log.Printf("render %s (theme=%q): %v", pageName, d.Theme, err)
		http.Error(w, "页面渲染失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func (r *Renderer) RenderEmail(name string, data any) (subject, body string, err error) {
	s := r.currentSnap()
	t, ok := s.emailTpls[name]
	if !ok {
		return "", "", fmt.Errorf("email template %q not found", name)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", "", err
	}
	raw := strings.ReplaceAll(buf.String(), "\r\n", "\n")
	lines := strings.SplitN(raw, "\n", 2)
	if len(lines) == 2 && strings.HasPrefix(strings.ToLower(lines[0]), "subject:") {
		subject = strings.TrimSpace(lines[0][len("subject:"):])
		body = strings.TrimLeft(lines[1], "\n")
	} else {
		body = raw
	}
	return subject, body, nil
}

func (r *Renderer) ValidTheme(name string) bool {
	if name == "" {
		return false
	}
	s := r.currentSnap()
	_, ok := s.themeSets[name]
	return ok
}

func (r *Renderer) ThemeList() []ThemeInfo {
	s := r.currentSnap()
	out := make([]ThemeInfo, 0, len(s.themeNames))
	for _, n := range s.themeNames {
		if info, ok := s.catalog[n]; ok {
			out = append(out, info)
		}
	}
	return out
}

func (r *Renderer) ThemeLabel(name string) string {
	s := r.currentSnap()
	if info, ok := s.catalog[name]; ok && info.Label != "" {
		return info.Label
	}
	return name
}

func (r *Renderer) Status() (customDir string, customActive bool, loadedAt string) {
	s := r.currentSnap()
	return r.opts.CustomDir, s.customActive, s.loadedAt.Format(time.RFC3339)
}

// ---------- Static & Theme Assets ----------

var themeAssetRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

var assetContentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".webp":  "image/webp",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
}

func (r *Renderer) ServeThemeAsset(w http.ResponseWriter, req *http.Request) {
	theme, file := req.PathValue("theme"), req.PathValue("file")
	if !r.ValidTheme(theme) || !themeAssetRe.MatchString(file) {
		http.NotFound(w, req)
		return
	}
	ext := strings.ToLower(filepath.Ext(file))
	ct := assetContentTypes[ext]
	if ct == "" {
		http.NotFound(w, req)
		return
	}
	customFS, _ := r.customFS()
	b, ok := readOverlay(customFS, path.Join("themes", theme, "assets", file), r.baseTemplateFS(), path.Join("templates/themes", theme, "assets", file))
	if !ok {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(b)
}

func (r *Renderer) ServeStaticAsset(w http.ResponseWriter, req *http.Request, urlPrefix, dir string) {
	rel := strings.TrimPrefix(req.URL.Path, urlPrefix)
	rel = path.Clean("/" + rel)[1:]
	if rel == "" || rel == "." || strings.Contains(rel, "..") {
		http.NotFound(w, req)
		return
	}
	data, err := fs.ReadFile(r.baseStaticFS(), dir+rel)
	if err != nil {
		http.NotFound(w, req)
		return
	}
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if req.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	ct := assetContentTypes[path.Ext(rel)]
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

// ---------- Template Helpers ----------

func buildFuncMap(catalog map[string]ThemeInfo, assetVers map[string]map[string]string) template.FuncMap {
	return template.FuncMap{
		"initial": func(v any) string {
			s, _ := v.(string)
			s = strings.TrimSpace(s)
			if s == "" {
				return "?"
			}
			return strings.ToUpper(string([]rune(s)[0]))
		},
		"displayName": displayNameOf,
		"trait":       traitField,
		"avatarURL":   avatarURL,
		"short":       shortID,
		"fmtTime":     fmtTime,
		"join":        func(v []string) string { return strings.Join(v, ", ") },
		"json":        jsonPreview,
		"has":         hasStr,
		"shortURL":    shortURL,
		"mailLabel":   mailLabel,
		"mailSubject": mailSubject,
		"addrStatus":  addrStatus,
		"mailStatus":  mailStatus,
		"themeLabel": func(name string) string {
			if info, ok := catalog[name]; ok && info.Label != "" {
				return info.Label
			}
			return name
		},
		"randomOf": func(items ...string) string {
			if len(items) == 0 {
				return ""
			}
			return items[rand.Intn(len(items))]
		},
		"assetURL": func(prefix, theme, file string) string {
			if v := assetVers[theme][file]; v != "" {
				return fmt.Sprintf("%s/themes-assets/%s/%s?v=%s", prefix, theme, file, v)
			}
			return fmt.Sprintf("%s/themes-assets/%s/%s", prefix, theme, file)
		},
	}
}

func displayNameOf(v any) string {
	switch t := v.(type) {
	case map[string]any:
		if s, ok := t["name"].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
		if e, ok := t["email"].(string); ok {
			return e
		}
	case UserView:
		if strings.TrimSpace(t.Name) != "" {
			return t.Name
		}
		return t.Email
	case *UserView:
		if t != nil {
			if strings.TrimSpace(t.Name) != "" {
				return t.Name
			}
			return t.Email
		}
	case AdminUser:
		if strings.TrimSpace(t.Name) != "" {
			return t.Name
		}
		return t.Email
	case *AdminUser:
		if t != nil {
			if strings.TrimSpace(t.Name) != "" {
				return t.Name
			}
			return t.Email
		}
	}
	return ""
}

func traitField(v any, key string) string {
	switch t := v.(type) {
	case map[string]any:
		s, _ := t[key].(string)
		return s
	case UserView:
		switch key {
		case "email":
			return t.Email
		case "name":
			return t.Name
		case "picture":
			return t.Picture
		}
	case *UserView:
		if t == nil {
			return ""
		}
		switch key {
		case "email":
			return t.Email
		case "name":
			return t.Name
		case "picture":
			return t.Picture
		}
	case AdminUser:
		switch key {
		case "email":
			return t.Email
		case "name":
			return t.Name
		case "picture":
			return t.Picture
		}
	case *AdminUser:
		if t == nil {
			return ""
		}
		switch key {
		case "email":
			return t.Email
		case "name":
			return t.Name
		case "picture":
			return t.Picture
		}
	}
	return ""
}

func avatarURL(v any) string {
	raw := traitField(v, "picture")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return raw
}

func shortID(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:8]
}

func fmtTime(s string) string {
	if s == "" {
		return "—"
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04")
}

func jsonPreview(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

func hasStr(v []string, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}

func shortURL(u string) string {
	if len(u) <= 58 {
		return u
	}
	return u[:30] + "…" + u[len(u)-24:]
}

var mailLabels = map[string]string{
	"recovery_code":     "找回密码验证码",
	"verification_code": "邮箱验证码",
}

func mailLabel(t string) string {
	if v, ok := mailLabels[t]; ok {
		return v
	}
	if t == "" {
		return "—"
	}
	return t
}

func mailSubject(subject, ttype string) string {
	if subject != "" {
		return subject
	}
	return mailLabel(ttype)
}

func addrStatus(s string) string {
	switch s {
	case "completed", "verified":
		return "已验证"
	case "pending":
		return "未验证"
	}
	return s
}

func mailStatus(s string) string {
	switch s {
	case "sent":
		return "已发送"
	case "failed":
		return "失败"
	}
	return s
}
