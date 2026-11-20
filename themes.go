package main

// 主题系统：templates/themes/<name>/theme.html 提供 {{define "head"}}/{{define "foot"}}
// 两个壳模板（含全部样式，可注入额外布局结构），与根目录的共享页
// （flow/consent/error/welcome/logout）及后台模板组合成一套独立模板集。
// 表单内容由 render.go 生成，跨主题共用，因此加一套主题只需一个 theme.html。
//
// 主题解析优先级：
//  1. ?theme= 查询参数（预览用，不落 cookie）
//  2. 应用绑定（Hydra challenge 流程按 client_id 查配置），命中时种
//     ianua_theme cookie，让登录→注册/找回的整个旅程在 Kratos 回跳后保持同主题
//  3. ianua_theme cookie
//  4. 全局默认主题（管理后台可切换，存 uiConfig）
//
// 任何无效值一律回退 default，页面永远可渲染。

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

const themeCookie = "ianua_theme"

// themeInfo 是后台「外观」画廊展示的主题条目
type themeInfo struct {
	Name   string   `json:"name"`
	Label  string   `json:"label"`
	Desc   string   `json:"desc"`
	Swatch []string `json:"swatch"`
}

// themeCatalog 为已知主题补充展示信息；目录存在但不在表内时用目录名兜底，
// 这样往 themes/ 里丢新目录就能出现在后台（哪怕没写介绍）。
var themeCatalog = map[string]themeInfo{
	"default": {Label: "Material You", Desc: "品牌色种子推导的 M3 色板，大圆角卡片、填充输入框、胶囊按钮与按压涟漪", Swatch: []string{"#3869ad", "#d8e2f7", "#f8f9ff", "#191c20"}},
	"aurora":  {Label: "暗色极光", Desc: "深空渐变光晕 + 玻璃拟态卡片，恒为暗色", Swatch: []string{"#5b7cfa", "#38bdf8", "#12182f", "#070b18"}},
	"split":   {Label: "分屏企业风", Desc: "左侧品牌叙事区 + 右侧表单，窄屏折叠为顶栏", Swatch: []string{"#173d75", "#2f62ab", "#f6f8fb", "#101722"}},
	"mono":    {Label: "极简纸感", Desc: "无卡片、细分割线、下划线输入框，纸面排版", Swatch: []string{"#1c1b15", "#faf9f7", "#c9c6ba", "#8f8b7c"}},
	"mc":      {Label: "像素方块", Desc: "Minecraft 经典菜单：暗化泥土平铺、草方块地平线、像素字体与闪烁标语", Swatch: []string{"#7cbd6b", "#79553a", "#ffff55", "#4c7f30"}},
}

var (
	themeSets     map[string]*template.Template    // 主题名 → 模板集
	themeNames    []string                         // 可用主题名（按目录扫描结果排序）
	assetVersions = map[string]map[string]string{} // 主题 → 资源文件 → 内容短哈希（缓存穿透用）
)

// portalPagePatterns 是每套模板集都要包含的共享页：
// 五个门户页（壳由主题提供）+ 后台模板（用独立的 admin_head/admin_foot，与主题无冲突）。
var portalPagePatterns = []string{
	"templates/flow.html", "templates/consent.html", "templates/error.html",
	"templates/welcome.html", "templates/logout.html",
	"templates/_admin.html", "templates/admin_*.html",
}

// loadThemeSets 扫描 templates/themes/*，为每套主题解析独立模板集。
// 缺 default 或任何一套解析失败都直接致命——模板坏了必须在启动时暴露。
func loadThemeSets(funcs template.FuncMap) error {
	dirs, err := fs.ReadDir(tplFS, "templates/themes")
	if err != nil {
		return err
	}
	sets := map[string]*template.Template{}
	var names []string
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		name := d.Name()
		patterns := append([]string{"templates/themes/" + name + "/*.html"}, portalPagePatterns...)
		t := template.New(name).Funcs(funcs)
		if _, err := t.ParseFS(tplFS, patterns...); err != nil {
			return fmt.Errorf("theme %q: %w", name, err)
		}
		sets[name] = t
		names = append(names, name)
		loadAssetVersions(name)
	}
	if _, ok := sets["default"]; !ok {
		return fmt.Errorf("templates/themes 下缺少 default 主题")
	}
	sort.Strings(names)
	themeSets = sets
	themeNames = names
	return nil
}

func validTheme(name string) bool { return name != "" && themeSets[name] != nil }

// loadAssetVersions 计算主题 assets/ 下每个文件的内容短哈希。
// 资源路由按 immutable 强缓存，URL 必须带内容指纹：文件一变 URL 随之变化，
// 浏览器立刻重新拉取 —— 否则改了贴图用户永远看到旧缓存（踩过的坑）。
// 开发模式每次渲染都会重算，改素材刷新即见。
func loadAssetVersions(theme string) {
	root := "templates/themes/" + theme + "/assets"
	if _, err := fs.Stat(tplFS, root); err != nil {
		return // 该主题没有 assets 目录
	}
	m := map[string]string{}
	err := fs.WalkDir(tplFS, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(tplFS, p)
		if err != nil {
			return nil
		}
		sum := sha1.Sum(b)
		m[d.Name()] = hex.EncodeToString(sum[:4])
		return nil
	})
	if err != nil {
		return
	}
	assetVersions[theme] = m
}

// assetURL 拼主题资源地址,自动带内容哈希参数
func assetURL(prefix, theme, file string) string {
	if v := assetVersions[theme][file]; v != "" {
		return fmt.Sprintf("%s/themes-assets/%s/%s?v=%s", prefix, theme, file, v)
	}
	return fmt.Sprintf("%s/themes-assets/%s/%s", prefix, theme, file)
}

// 主题静态资源文件名白名单：单段路径、小写、无斜杠（杜绝目录穿越）
var themeAssetRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

var themeAssetTypes = map[string]string{
	".woff2": "font/woff2",
	".woff":  "font/woff",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".txt":   "text/plain; charset=utf-8",
}

// handleThemeAsset 提供主题自带的静态资源（如 mc 主题的像素字体），
// 路径 /themes-assets/{theme}/{file}。资源随二进制 embed，内容固定，
// 所以这里覆盖全局中间件的 no-store，改成一年 immutable 强缓存。
func handleThemeAsset(w http.ResponseWriter, r *http.Request) {
	theme, file := r.PathValue("theme"), r.PathValue("file")
	if !validTheme(theme) || !themeAssetRe.MatchString(file) {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(tplFS, "templates/themes/"+theme+"/assets/"+file)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	dot := strings.LastIndexByte(file, '.')
	if dot < 0 || themeAssetTypes[strings.ToLower(file[dot:])] == "" {
		// 无扩展名或未登记的类型不提供,避免把模板当文件泄露
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", themeAssetTypes[strings.ToLower(file[dot:])])
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(b)
}

// themeList 可用主题的展示信息，供后台画廊与下拉框使用
func themeList() []themeInfo {
	out := make([]themeInfo, 0, len(themeNames))
	for _, n := range themeNames {
		if t, ok := themeCatalog[n]; ok {
			t.Name = n
			out = append(out, t)
			continue
		}
		out = append(out, themeInfo{Name: n, Label: n, Desc: "内置主题"})
	}
	return out
}

func themeLabel(name string) string {
	if t, ok := themeCatalog[name]; ok && t.Label != "" {
		return t.Label
	}
	return name
}

// defaultTheme 当前全局默认主题（配置无效时回退 default）
func defaultTheme() string {
	if t := uiCfgDefault(); validTheme(t) {
		return t
	}
	return "default"
}

// pickTheme 按优先级决定本页主题；见文件头注释。
func pickTheme(w http.ResponseWriter, r *http.Request, clientID string) string {
	if t := r.URL.Query().Get("theme"); validTheme(t) {
		return t // 预览：不落 cookie
	}
	if clientID != "" {
		if t := uiCfgClientTheme(clientID); validTheme(t) {
			// 记住这轮旅程的主题，注册/找回等后续页面保持同一套皮肤
			http.SetCookie(w, &http.Cookie{
				Name: themeCookie, Value: t, Path: basePath + "/",
				HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
				MaxAge: 1800,
			})
			return t
		}
	}
	if c, err := r.Cookie(themeCookie); err == nil && validTheme(c.Value) {
		return c.Value
	}
	return defaultTheme()
}
