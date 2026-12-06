package ui

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"io/fs"
	"log"
	mrand "math/rand/v2"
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

var (
	ErrCustomDirDisabled   = errors.New("未启用外部自定义模板目录 (CUSTOM_TEMPLATES_DIR)")
	ErrInvalidThemeName    = errors.New("主题名称仅支持小写字母、数字、连字符或下划线，长度 1-32 位")
	ErrInvalidThemePackage = errors.New("主题压缩包无效")
	ErrThemeNotCustom      = errors.New("仅可删除外部自定义目录中的主题")
)

var (
	themeAssetRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	themeNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

var allAuthFlows = []string{"login", "registration", "mfa", "recovery", "verification", "consent", "logout", "error"}

var builtinCatalog = map[string]ThemeInfo{
	"default":  {Label: "默认极简", Desc: "与身份中心同源的中性极简风格，自适应浅色与深色模式，并联动站点品牌主色。", Swatch: []string{"#262626", "#f5f5f5", "#ffffff", "#0e0e0e"}},
	"material": {Label: "Material You", Desc: "基于品牌色种子生成的 Material 3 色板，配以大圆角卡片、填充式输入框、胶囊按钮与按压涟漪效果。", Swatch: []string{"#3869ad", "#d8e2f7", "#f8f9ff", "#191c20"}},
	"aurora":   {Label: "暗色极光", Desc: "深空渐变光晕与玻璃拟态卡片，固定为暗色主题。", Swatch: []string{"#5b7cfa", "#38bdf8", "#12182f", "#070b18"}},
	"split":    {Label: "分屏企业风", Desc: "左侧品牌展示区、右侧表单区，窄屏下折叠为顶部栏。", Swatch: []string{"#173d75", "#2f62ab", "#f6f8fb", "#101722"}},
	"mono":     {Label: "极简纸感", Desc: "无卡片容器，采用细分割线与下划线输入框，呈纸面风格排版。", Swatch: []string{"#1c1b15", "#faf9f7", "#c9c6ba", "#8f8b7c"}},
	"mc":       {Label: "像素方块", Desc: "Minecraft 经典主菜单风格：泥土纹理、草方块地平线、像素字体与闪烁标语。", Swatch: []string{"#7cbd6b", "#79553a", "#ffff55", "#4c7f30"}},
}

var sharedPageFiles = []string{
	"_avatar.html",
	"_brand.html",
	"login.html",
	"registration.html",
	"mfa.html",
	"recovery.html",
	"verification.html",
	"consent.html",
	"logout.html",
	"error.html",
}

type Options struct {
	EmbedTemplates          fs.FS
	EmbedStatic             fs.FS
	CustomDir               string
	DevMode                 bool
	BasePath                string
	SiteName                string
	AllowCustomThemeScripts bool
}

type themeBundle struct {
	info     ThemeInfo
	tpl      *template.Template
	spaHTML  []byte
	viewHTML map[string][]byte
	flowsSet map[string]bool
}

type snapshot struct {
	bundles       map[string]*themeBundle
	themeNames    []string
	catalog       map[string]ThemeInfo
	assetVersions map[string]map[string]string
	portalVers    map[string]string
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
// If any template or headless manifest fails to parse, the previous known-good snapshot remains active.
func (r *Renderer) Reload() error {
	baseFS := r.baseTemplateFS()
	customFS, customActive := r.customFS()

	themeBuiltin := map[string]bool{}
	themeCustom := map[string]bool{}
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
			_, errHTML := fs.Stat(fsys, path.Join(root, name, "theme.html"))
			_, errJSON := fs.Stat(fsys, path.Join(root, name, "theme.json"))
			if errHTML == nil || errJSON == nil {
				if isCustom {
					themeCustom[name] = true
				} else {
					themeBuiltin[name] = true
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
	if !themeBuiltin["default"] && !themeCustom["default"] {
		return fmt.Errorf("templates/themes 下缺少 default 主题")
	}

	nameSet := map[string]bool{}
	for n := range themeBuiltin {
		nameSet[n] = true
	}
	for n := range themeCustom {
		nameSet[n] = true
	}
	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	sort.Strings(names)

	assetVers := make(map[string]map[string]string, len(names))
	portalVers := computePortalAssetVersions(r.baseStaticFS())
	catalog := make(map[string]ThemeInfo, len(names))
	funcs := buildFuncMap(catalog, assetVers, portalVers)
	bundles := make(map[string]*themeBundle, len(names))

	for _, name := range names {
		info := ThemeInfo{
			Name:       name,
			APIVersion: 1,
			Mode:       "template",
			Label:      name,
			Desc:       "外部自定义主题",
			Custom:     themeCustom[name],
			Builtin:    themeBuiltin[name],
		}
		if bi, ok := builtinCatalog[name]; ok {
			info.Label = bi.Label
			info.Desc = bi.Desc
			info.Swatch = bi.Swatch
		}

		if metaBytes, ok := readOverlay(customFS, path.Join("themes", name, "theme.json"), baseFS, path.Join("templates/themes", name, "theme.json")); ok {
			var parsed ThemeInfo
			if err := json.Unmarshal(metaBytes, &parsed); err != nil {
				return fmt.Errorf("theme %q theme.json: %w", name, err)
			}
			if parsed.APIVersion > 0 {
				info.APIVersion = parsed.APIVersion
			}
			if parsed.Mode != "" {
				info.Mode = parsed.Mode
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
			if len(parsed.Flows) > 0 {
				info.Flows = parsed.Flows
			}
			if parsed.Entry != "" {
				info.Entry = parsed.Entry
			}
			if len(parsed.Views) > 0 {
				info.Views = parsed.Views
			}
		}

		switch info.Mode {
		case "template", "multipage", "spa":
		default:
			return fmt.Errorf("theme %q invalid mode %q", name, info.Mode)
		}

		assetVers[name] = computeThemeAssetVersions(baseFS, customFS, name)
		bundle := &themeBundle{info: info}
		if len(info.Flows) > 0 {
			bundle.flowsSet = make(map[string]bool, len(info.Flows))
			for _, fl := range info.Flows {
				bundle.flowsSet[fl] = true
			}
		}

		switch info.Mode {
		case "spa":
			entry := strings.TrimSpace(info.Entry)
			if entry == "" {
				entry = "index.html"
			}
			rel, ok := cleanThemeRelPath(entry)
			if !ok {
				return fmt.Errorf("theme %q invalid entry %q", name, entry)
			}
			raw, ok := readOverlay(customFS, path.Join("themes", name, rel), baseFS, path.Join("templates/themes", name, rel))
			if !ok {
				return fmt.Errorf("theme %q missing entry %s", name, rel)
			}
			bundle.spaHTML = raw

		case "multipage":
			bundle.viewHTML = make(map[string][]byte)
			for flow, vp := range info.Views {
				rel, ok := cleanThemeRelPath(vp)
				if !ok {
					return fmt.Errorf("theme %q invalid view path %q", name, vp)
				}
				raw, ok := readOverlay(customFS, path.Join("themes", name, rel), baseFS, path.Join("templates/themes", name, rel))
				if !ok {
					return fmt.Errorf("theme %q missing view %s (%s)", name, flow, rel)
				}
				bundle.viewHTML[flow] = raw
			}
			for _, flow := range allAuthFlows {
				if _, exists := bundle.viewHTML[flow]; exists {
					continue
				}
				if raw, ok := readOverlay(customFS, path.Join("themes", name, flow+".html"), baseFS, path.Join("templates/themes", name, flow+".html")); ok {
					bundle.viewHTML[flow] = raw
				}
			}
			if len(bundle.viewHTML) == 0 {
				return fmt.Errorf("theme %q multipage mode has no view html files", name)
			}
			if bundle.flowsSet == nil {
				bundle.flowsSet = make(map[string]bool, len(bundle.viewHTML))
				for flow := range bundle.viewHTML {
					bundle.flowsSet[flow] = true
				}
			}

		default: // "template"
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
			bundle.tpl = t
		}

		catalog[name] = bundle.info
		bundles[name] = bundle
	}

	emailTpls, err := loadEmailTemplates(baseFS, customFS)
	if err != nil {
		return err
	}

	newSnap := &snapshot{
		bundles:       bundles,
		themeNames:    names,
		catalog:       catalog,
		assetVersions: assetVers,
		portalVers:    portalVers,
		emailTpls:     emailTpls,
		customActive:  customActive,
		loadedAt:      time.Now(),
	}
	r.mu.Lock()
	r.snap = newSnap
	r.mu.Unlock()
	return nil
}

func cleanThemeRelPath(p string) (string, bool) {
	p = strings.TrimSpace(strings.TrimPrefix(p, "./"))
	cleaned := strings.TrimPrefix(path.Clean("/"+p), "/")
	if cleaned == "" || cleaned == "." || strings.Contains(cleaned, "..") {
		return "", false
	}
	return cleaned, true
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
				rel := strings.TrimPrefix(p, root+"/")
				sum := sha1.Sum(b)
				m[rel] = hex.EncodeToString(sum[:4])
			}
			return nil
		})
	}
	walk(baseFS, path.Join("templates/themes", theme, "assets"))
	walk(customFS, path.Join("themes", theme, "assets"))
	return m
}

func computePortalAssetVersions(staticFS fs.FS) map[string]string {
	m := map[string]string{}
	if staticFS == nil {
		return m
	}
	root := "static/portal"
	if _, err := fs.Stat(staticFS, root); err != nil {
		return m
	}
	_ = fs.WalkDir(staticFS, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if b, err := fs.ReadFile(staticFS, p); err == nil {
			rel := strings.TrimPrefix(p, root+"/")
			sum := sha1.Sum(b)
			m[rel] = hex.EncodeToString(sum[:4])
		}
		return nil
	})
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

func (b *themeBundle) supportsFlow(flow string) bool {
	if len(b.flowsSet) > 0 && !b.flowsSet[flow] {
		return false
	}
	if b.info.Mode == "multipage" {
		return b.viewHTML[flow] != nil
	}
	return true
}

func (r *Renderer) Render(w http.ResponseWriter, pageName string, d *PageData) {
	r.RenderStatus(w, http.StatusOK, pageName, d)
}

func (r *Renderer) RenderStatus(w http.ResponseWriter, status int, pageName string, d *PageData) {
	if status <= 0 {
		status = http.StatusOK
	}
	if d.At == "" {
		d.At = time.Now().Format("2006-01-02 15:04")
	}
	if d.SiteName == "" {
		d.SiteName = r.opts.SiteName
	}
	if d.Branding.SiteName == "" {
		d.Branding.SiteName = d.SiteName
	}
	if d.Branding.FooterText == "" {
		d.Branding.FooterText = DefaultFooterText(d.Branding.SiteName)
	}
	if d.Locale == "" {
		d.Locale = "zh-CN"
	}
	d.Prefix = r.opts.BasePath

	flow := strings.TrimSuffix(pageName, ".html")
	if d.Kind == "" {
		d.Kind = flow
	}
	if d.ContextJSON == "" {
		d.ContextJSON = buildMinimalContextJSON(d, flow)
	}

	s := r.currentSnap()
	bundle, ok := s.bundles[d.Theme]
	if !ok || !bundle.supportsFlow(flow) {
		bundle = s.bundles["default"]
		d.Theme = "default"
	}

	switch bundle.info.Mode {
	case "spa":
		out := renderHeadlessHTML(bundle.spaHTML, bundle.info.Name, d, s)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(out)
	case "multipage":
		raw := bundle.viewHTML[flow]
		out := renderHeadlessHTML(raw, bundle.info.Name, d, s)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(out)
	default:
		var buf bytes.Buffer
		if err := bundle.tpl.ExecuteTemplate(&buf, pageName, d); err != nil {
			log.Printf("render %s (theme=%q): %v", pageName, d.Theme, err)
			http.Error(w, "页面渲染失败", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = buf.WriteTo(w)
	}
}

func buildMinimalContextJSON(d *PageData, flow string) template.JS {
	ctx := AuthContext{
		APIVersion: 2,
		Flow:       flow,
		Locale:     d.Locale,
		BasePath:   d.Prefix,
		CSRFToken:  d.CSRF,
		Theme:      d.Theme,
		Branding:   d.Branding,
		Policy: AuthPolicyContext{
			SiteUninitialized:        d.SiteUninitialized,
			RegistrationEnabled:      d.RegistrationEnabled,
			EmailVerificationEnabled: d.EmailVerificationEnabled,
			EmailLoginEnabled:        d.EmailLoginEnabled,
		},
		Captcha: AuthCaptchaContext{
			Enabled:      d.CaptchaEnabled,
			ChallengeURL: d.CaptchaChallenge,
		},
		Passkey: AuthPasskeyContext{
			Enabled: d.PasskeyEnabled,
		},
		State: AuthStateContext{
			Title:        d.Title,
			Subtitle:     d.Subtitle,
			Msg:          d.Msg,
			ErrorMessage: firstNonEmpty(d.ErrMsg, d.Error),
			ErrorCode:    d.ErrCode,
			ErrorSubject: d.Subject,
		},
	}
	return MarshalContextJSON(ctx)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// DefaultFooterText builds the default brand hierarchy footer line.
func DefaultFooterText(siteName string) string {
	siteName = strings.TrimSpace(siteName)
	if siteName == "" || strings.EqualFold(siteName, "ianua") {
		return "ianua · Self-hosted Identity Provider"
	}
	return siteName + " · ianua · Self-hosted Identity Provider"
}

func (r *Renderer) PortalAssetURL(prefix, file string) string {
	return portalURLWithVersion(r.currentSnap(), prefix, file)
}

func portalURLWithVersion(s *snapshot, prefix, file string) string {
	if s != nil {
		if v := s.portalVers[file]; v != "" {
			return fmt.Sprintf("%s/portal-assets/%s?v=%s", prefix, file, v)
		}
	}
	return fmt.Sprintf("%s/portal-assets/%s", prefix, file)
}

func renderHeadlessHTML(raw []byte, themeName string, d *PageData, s *snapshot) []byte {
	page := string(raw)
	assetPrefix := d.Prefix + "/themes-assets/" + themeName + "/"
	page = strings.ReplaceAll(page, "./assets/", assetPrefix)
	page = strings.ReplaceAll(page, `"/assets/`, `"`+assetPrefix)

	var tags []string
	if d.CSPNonce != "" {
		tags = append(tags, `<meta name="csp-nonce" content="`+html.EscapeString(d.CSPNonce)+`">`)
	}
	if !strings.Contains(strings.ToLower(page), `rel="icon"`) && !strings.Contains(strings.ToLower(page), `rel='icon'`) {
		tags = append(tags,
			`<link rel="icon" type="image/svg+xml" href="`+html.EscapeString(portalURLWithVersion(s, d.Prefix, "favicon.svg"))+`">`,
			`<link rel="icon" sizes="32x32" href="`+html.EscapeString(portalURLWithVersion(s, d.Prefix, "favicon.ico"))+`">`,
		)
	}
	brandingHref := d.Prefix + "/branding.css"
	if d.Branding.Version != "" {
		brandingHref += "?v=" + d.Branding.Version
	}
	nonceAttr := ""
	if d.CSPNonce != "" {
		nonceAttr = ` nonce="` + html.EscapeString(d.CSPNonce) + `"`
	}
	tags = append(tags,
		`<link rel="stylesheet" href="`+html.EscapeString(brandingHref)+`">`,
		`<link rel="stylesheet" href="`+html.EscapeString(portalURLWithVersion(s, d.Prefix, "auth-base.css"))+`">`,
		`<script id="ianua-context" type="application/json">`+string(d.ContextJSON)+`</script>`,
		`<script src="`+html.EscapeString(portalURLWithVersion(s, d.Prefix, "ianua-auth.js"))+`"`+nonceAttr+` defer></script>`,
	)
	if d.CaptchaEnabled {
		tags = append(tags, `<script src="`+html.EscapeString(portalURLWithVersion(s, d.Prefix, "altcha.min.js"))+`"`+nonceAttr+` defer></script>`)
	}
	block := "\n  " + strings.Join(tags, "\n  ") + "\n"

	switch {
	case strings.Contains(page, "</head>"):
		page = strings.Replace(page, "</head>", block+"</head>", 1)
	case strings.Contains(page, "<head>"):
		page = strings.Replace(page, "<head>", "<head>"+block, 1)
	default:
		page = block + page
	}
	return []byte(page)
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
	_, ok := s.bundles[name]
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

func (r *Renderer) ThemeInfo(name string) (ThemeInfo, bool) {
	s := r.currentSnap()
	info, ok := s.catalog[name]
	return info, ok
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

var assetContentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".ico":   "image/x-icon",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".webp":  "image/webp",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
}

// allowedThemePackageExts strictly excludes executable JavaScript (.js/.mjs)
// to prevent uploaded custom themes from executing arbitrary same-origin scripts.
var allowedThemePackageExts = map[string]bool{
	".html":  true,
	".json":  true,
	".css":   true,
	".svg":   true,
	".png":   true,
	".jpg":   true,
	".jpeg":  true,
	".webp":  true,
	".woff":  true,
	".woff2": true,
	".txt":   true,
}

var (
	unsafeHTMLTagRe    = regexp.MustCompile(`(?is)<\s*(script|iframe|object|embed|applet|base)\b`)
	unsafeEventAttrRe  = regexp.MustCompile(`(?i)[\s/]+on[a-z]{2,32}\s*=`)
	unsafeURISchemeRe  = regexp.MustCompile(`(?i)\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html`)
	unsafeMetaRefresh  = regexp.MustCompile(`(?is)<\s*meta\b[^>]*http-equiv\s*=\s*["']?\s*refresh`)
	unsafeSVGTagRe     = regexp.MustCompile(`(?is)<\s*(script|foreignobject|iframe|object|embed)\b|<\?\s*xml-stylesheet|<!\s*entity`)
)

func validateSafeThemeHTML(rel string, data []byte) error {
	if unsafeHTMLTagRe.Match(data) || unsafeEventAttrRe.Match(data) || unsafeURISchemeRe.Match(data) || unsafeMetaRefresh.Match(data) {
		return fmt.Errorf("%w: 文件 %s 包含禁止的脚本、内联事件或危险标签", ErrInvalidThemePackage, rel)
	}
	return nil
}

func validateSafeSVG(rel string, data []byte) error {
	if unsafeSVGTagRe.Match(data) || unsafeEventAttrRe.Match(data) || unsafeURISchemeRe.Match(data) {
		return fmt.Errorf("%w: SVG 文件 %s 包含潜在脚本或危险指令", ErrInvalidThemePackage, rel)
	}
	return nil
}

func (r *Renderer) ServeThemeAsset(w http.ResponseWriter, req *http.Request) {
	theme, file := req.PathValue("theme"), req.PathValue("file")
	rel := strings.TrimPrefix(path.Clean("/"+file), "/")
	if !r.ValidTheme(theme) || rel == "" || rel == "." || strings.Contains(rel, "..") {
		http.NotFound(w, req)
		return
	}
	for _, seg := range strings.Split(rel, "/") {
		if !themeAssetRe.MatchString(seg) {
			http.NotFound(w, req)
			return
		}
	}
	ext := strings.ToLower(filepath.Ext(rel))
	ct := assetContentTypes[ext]
	if ct == "" {
		http.NotFound(w, req)
		return
	}
	var customFS fs.FS
	if (ext != ".js" && ext != ".mjs") || r.opts.AllowCustomThemeScripts {
		customFS, _ = r.customFS()
	}
	b, ok := readOverlay(customFS, path.Join("themes", theme, "assets", rel), r.baseTemplateFS(), path.Join("templates/themes", theme, "assets", rel))
	if !ok {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if ext == ".svg" {
		// Isolate top-level SVG navigation in an opaque sandboxed origin and force download
		// while still allowing safe <img> subresource rendering.
		w.Header().Set("Content-Security-Policy", "sandbox")
		w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(rel)+`"`)
	}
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
	r.ServeStaticFile(w, req, dir+rel)
}

func (r *Renderer) ServeStaticFile(w http.ResponseWriter, req *http.Request, filePath string) {
	data, err := fs.ReadFile(r.baseStaticFS(), filePath)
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
	ct := assetContentTypes[strings.ToLower(path.Ext(filePath))]
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

// ---------- ZIP Theme Export / Import / Delete ----------

func (r *Renderer) ExportThemeZip(name string, w io.Writer) error {
	if !r.ValidTheme(name) {
		return os.ErrNotExist
	}
	files := map[string][]byte{}
	collectDir := func(fsys fs.FS, root string) {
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
			rel := strings.TrimPrefix(p, root+"/")
			if rel == "" || rel == p {
				return nil
			}
			if b, err := fs.ReadFile(fsys, p); err == nil {
				files[rel] = b
			}
			return nil
		})
	}
	collectDir(r.baseTemplateFS(), path.Join("templates/themes", name))
	if customFS, ok := r.customFS(); ok {
		collectDir(customFS, path.Join("themes", name))
	}

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	zw := zip.NewWriter(w)
	for _, k := range keys {
		fw, err := zw.Create(k)
		if err != nil {
			_ = zw.Close()
			return err
		}
		if _, err := fw.Write(files[k]); err != nil {
			_ = zw.Close()
			return err
		}
	}
	return zw.Close()
}

func (r *Renderer) ImportThemeZip(name string, ra io.ReaderAt, size int64) (ThemeInfo, error) {
	if r.opts.CustomDir == "" {
		return ThemeInfo{}, ErrCustomDirDisabled
	}
	name = strings.TrimSpace(name)
	if !themeNameRe.MatchString(name) {
		return ThemeInfo{}, ErrInvalidThemeName
	}

	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return ThemeInfo{}, fmt.Errorf("%w: %v", ErrInvalidThemePackage, err)
	}

	const maxFiles = 200
	const maxTotalBytes = 20 << 20

	type rawEntry struct {
		rel  string
		file *zip.File
	}
	var entries []rawEntry
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return ThemeInfo{}, fmt.Errorf("%w: 不支持符号链接 (%s)", ErrInvalidThemePackage, f.Name)
		}
		norm := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "./")
		if norm == "" || strings.HasPrefix(norm, "/") || strings.Contains(norm, "..") {
			return ThemeInfo{}, fmt.Errorf("%w: 非法路径 (%s)", ErrInvalidThemePackage, f.Name)
		}
		if strings.HasPrefix(norm, "__MACOSX/") || path.Base(norm) == ".DS_Store" {
			continue
		}
		entries = append(entries, rawEntry{rel: norm, file: f})
	}
	if len(entries) == 0 || len(entries) > maxFiles {
		return ThemeInfo{}, fmt.Errorf("%w: 文件数量无效 (%d)", ErrInvalidThemePackage, len(entries))
	}

	// Strip optional top-level wrapper folder when users archive a folder.
	hasRootManifest := false
	firstSeg := ""
	allSharePrefix := true
	for _, e := range entries {
		if e.rel == "theme.json" || e.rel == "theme.html" {
			hasRootManifest = true
			break
		}
		parts := strings.SplitN(e.rel, "/", 2)
		if len(parts) < 2 {
			allSharePrefix = false
			break
		}
		if firstSeg == "" {
			firstSeg = parts[0]
		} else if firstSeg != parts[0] {
			allSharePrefix = false
			break
		}
	}
	if !hasRootManifest && allSharePrefix && firstSeg != "" {
		prefix := firstSeg + "/"
		for i := range entries {
			entries[i].rel = strings.TrimPrefix(entries[i].rel, prefix)
		}
	}

	extracted := make(map[string][]byte, len(entries))
	var totalBytes int64
	for _, e := range entries {
		cleaned, ok := cleanThemeRelPath(e.rel)
		if !ok {
			return ThemeInfo{}, fmt.Errorf("%w: 非法文件路径 (%s)", ErrInvalidThemePackage, e.rel)
		}
		ext := strings.ToLower(path.Ext(cleaned))
		if !allowedThemePackageExts[ext] {
			return ThemeInfo{}, fmt.Errorf("%w: 不支持的文件类型 %s", ErrInvalidThemePackage, ext)
		}
		rc, err := e.file.Open()
		if err != nil {
			return ThemeInfo{}, fmt.Errorf("%w: %v", ErrInvalidThemePackage, err)
		}
		remaining := maxTotalBytes - totalBytes
		data, err := io.ReadAll(io.LimitReader(rc, remaining+1))
		_ = rc.Close()
		if err != nil {
			return ThemeInfo{}, fmt.Errorf("%w: %v", ErrInvalidThemePackage, err)
		}
		totalBytes += int64(len(data))
		if totalBytes > maxTotalBytes {
			return ThemeInfo{}, fmt.Errorf("%w: 解压体积超过 20 MB 限制", ErrInvalidThemePackage)
		}
		switch ext {
		case ".html":
			if err := validateSafeThemeHTML(cleaned, data); err != nil {
				return ThemeInfo{}, err
			}
		case ".svg":
			if err := validateSafeSVG(cleaned, data); err != nil {
				return ThemeInfo{}, err
			}
		}
		extracted[cleaned] = data
	}

	if _, hasJSON := extracted["theme.json"]; !hasJSON {
		if _, hasHTML := extracted["theme.html"]; !hasHTML {
			return ThemeInfo{}, fmt.Errorf("%w: 缺少 theme.json 或 theme.html", ErrInvalidThemePackage)
		}
	}

	themesRoot := filepath.Join(r.opts.CustomDir, "themes")
	if err := os.MkdirAll(themesRoot, 0o755); err != nil {
		return ThemeInfo{}, err
	}
	randTag := randomHexShort()
	stageDir := filepath.Join(themesRoot, ".staging-"+randTag)
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return ThemeInfo{}, err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	for rel, data := range extracted {
		dst := filepath.Join(stageDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return ThemeInfo{}, err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return ThemeInfo{}, err
		}
	}

	targetDir := filepath.Join(themesRoot, name)
	backupDir := filepath.Join(themesRoot, ".backup-"+name+"-"+randTag)
	hadBackup := false
	if _, err := os.Stat(targetDir); err == nil {
		if err := os.Rename(targetDir, backupDir); err != nil {
			return ThemeInfo{}, err
		}
		hadBackup = true
	}
	if err := os.Rename(stageDir, targetDir); err != nil {
		if hadBackup {
			_ = os.Rename(backupDir, targetDir)
		}
		return ThemeInfo{}, err
	}
	cleanupStage = false

	if err := r.Reload(); err != nil {
		_ = os.RemoveAll(targetDir)
		if hadBackup {
			_ = os.Rename(backupDir, targetDir)
		}
		_ = r.Reload()
		return ThemeInfo{}, fmt.Errorf("%w: %v", ErrInvalidThemePackage, err)
	}
	if hadBackup {
		_ = os.RemoveAll(backupDir)
	}

	info, _ := r.ThemeInfo(name)
	return info, nil
}

func (r *Renderer) DeleteCustomTheme(name string) error {
	if r.opts.CustomDir == "" {
		return ErrCustomDirDisabled
	}
	if !themeAssetRe.MatchString(name) {
		return ErrInvalidThemeName
	}
	targetDir := filepath.Join(r.opts.CustomDir, "themes", name)
	info, err := os.Stat(targetDir)
	if err != nil || !info.IsDir() {
		return ErrThemeNotCustom
	}
	if err := os.RemoveAll(targetDir); err != nil {
		return err
	}
	return r.Reload()
}

func randomHexShort() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

// ---------- Template Helpers ----------

func buildFuncMap(catalog map[string]ThemeInfo, assetVers map[string]map[string]string, portalVers map[string]string) template.FuncMap {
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
			return items[mrand.IntN(len(items))]
		},
		"assetURL": func(prefix, theme, file string) string {
			if v := assetVers[theme][file]; v != "" {
				return fmt.Sprintf("%s/themes-assets/%s/%s?v=%s", prefix, theme, file, v)
			}
			return fmt.Sprintf("%s/themes-assets/%s/%s", prefix, theme, file)
		},
		"portalAssetURL": func(prefix, file string) string {
			if v := portalVers[file]; v != "" {
				return fmt.Sprintf("%s/portal-assets/%s?v=%s", prefix, file, v)
			}
			return fmt.Sprintf("%s/portal-assets/%s", prefix, file)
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
