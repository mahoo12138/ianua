package ui

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func newTestRenderer(t *testing.T, customDir string) *Renderer {
	t.Helper()
	fsys := os.DirFS("../..")
	r, err := NewRenderer(Options{
		EmbedTemplates: fsys,
		EmbedStatic:    fsys,
		CustomDir:      customDir,
		BasePath:       "",
		SiteName:       "ianua",
	})
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	return r
}

func TestBuiltinThemesRenderAllPages(t *testing.T) {
	r := newTestRenderer(t, "")
	themes := r.ThemeList()
	if len(themes) < 5 {
		t.Fatalf("expected >= 5 builtin themes, got %d", len(themes))
	}

	pages := []string{
		"login.html", "registration.html", "mfa.html", "recovery.html", "verification.html",
		"consent.html", "logout.html", "error.html",
	}

	d := &PageData{
		Title:          "测试页",
		SiteName:       "ianua",
		CSRF:           "csrf-token",
		Email:          "u@example.com",
		PasskeyEnabled: true,
		MFAHasTOTP:     true,
		MFAHasWebAuthn: true,
		MFAHasRecovery: true,
		ClientName:     "App",
		ClientID:       "c1",
		ClientLogoURI:  "https://app.example.com/logo.png",
		Scopes:         []ScopeItem{{Name: "openid", Label: "确认身份", Desc: "用于确认您为同一账号"}},
		Session: &SessionView{
			ID: "s1",
			Identity: &UserView{
				ID:     "u1",
				Email:  "u@example.com",
				Name:   "User",
				Traits: map[string]any{"email": "u@example.com", "name": "User"},
			},
		},
		Identity: map[string]any{"email": "u@example.com", "name": "User"},
	}

	execScriptRe := regexp.MustCompile(`(?is)<script(?:\s+[^>]*)?>`)
	ctxScriptRe := regexp.MustCompile(`(?is)<script id="ianua-context" type="application/json">(.*?)</script>`)

	for _, th := range themes {
		if th.APIVersion != 2 || th.Mode != "template" || !th.Builtin {
			t.Fatalf("theme %q unexpected metadata: %+v", th.Name, th)
		}
		d.Theme = th.Name
		d.CSPNonce = "test-nonce-123"
		for _, page := range pages {
			rr := httptest.NewRecorder()
			r.Render(rr, page, d)
			body := rr.Body.String()
			if rr.Code != http.StatusOK {
				t.Fatalf("theme %q page %q failed: status=%d body=%s", th.Name, page, rr.Code, body)
			}
			if !strings.Contains(body, "</html>") {
				t.Fatalf("theme %q page %q incomplete HTML", th.Name, page)
			}
			if !strings.Contains(body, "favicon.svg") || !strings.Contains(body, `class="brand-mark"`) {
				t.Fatalf("theme %q page %q missing favicon or brand-mark SVG", th.Name, page)
			}
			if page == "consent.html" && (!strings.Contains(body, `class="consent-bridge"`) || !strings.Contains(body, `https://app.example.com/logo.png`)) {
				t.Fatalf("theme %q consent page missing consent-bridge or client logo", th.Name)
			}
			// Strict CSP checks: no inline <style>, no style="", no inline event handlers, no inline executable <script>.
			if strings.Contains(strings.ToLower(body), "<style") || strings.Contains(body, ` style="`) || strings.Contains(body, "onclick=") || strings.Contains(body, "onerror=") {
				t.Fatalf("theme %q page %q violates strict CSP inline rules:\n%s", th.Name, page, body)
			}
			for _, tag := range execScriptRe.FindAllString(body, -1) {
				if !strings.Contains(tag, `type="application/json"`) && !strings.Contains(tag, ` src="`) {
					t.Fatalf("theme %q page %q contains executable inline script tag %q", th.Name, page, tag)
				}
			}
			m := ctxScriptRe.FindStringSubmatch(body)
			if len(m) != 2 {
				t.Fatalf("theme %q page %q missing #ianua-context json script", th.Name, page)
			}
			var decoded map[string]any
			if err := json.Unmarshal([]byte(m[1]), &decoded); err != nil {
				t.Fatalf("theme %q page %q invalid #ianua-context JSON: %v", th.Name, page, err)
			}
		}
	}
}

func TestCustomTemplatesOverlayAndAtomicReload(t *testing.T) {
	customDir := t.TempDir()

	// 1. Add custom theme with theme.json + assets
	corpDir := filepath.Join(customDir, "themes", "corporate", "assets")
	if err := os.MkdirAll(corpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "themes", "corporate", "theme.json"),
		[]byte(`{"label":"企业定制","desc":"外部目录主题","swatch":["#111111","#222222"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "themes", "corporate", "theme.html"),
		[]byte(`{{define "head"}}<!DOCTYPE html><html><body data-custom-theme="corporate">{{end}}{{define "foot"}}</body></html>{{end}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corpDir, "logo.svg"), []byte(`<svg></svg>`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Override login.html page
	if err := os.MkdirAll(filepath.Join(customDir, "pages"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "pages", "login.html"),
		[]byte(`{{template "head" .}}<div id="custom-login">{{.Title}}</div>{{template "foot" .}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Override recovery_code.txt email template
	if err := os.MkdirAll(filepath.Join(customDir, "email"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "email", "recovery_code.txt"),
		[]byte("Subject: Custom Reset {{.SiteName}}\n\nCode={{.Code}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := newTestRenderer(t, customDir)
	if !r.ValidTheme("corporate") || r.ThemeLabel("corporate") != "企业定制" {
		t.Fatalf("custom theme not discovered properly: valid=%v label=%q", r.ValidTheme("corporate"), r.ThemeLabel("corporate"))
	}

	// Verify rendered login page uses custom theme + custom login page
	rr := httptest.NewRecorder()
	r.Render(rr, "login.html", &PageData{Title: "定制登录", Theme: "corporate"})
	body := rr.Body.String()
	if !strings.Contains(body, `data-custom-theme="corporate"`) || !strings.Contains(body, `<div id="custom-login">定制登录</div>`) {
		t.Fatalf("unexpected custom login render: %s", body)
	}

	// Verify custom theme asset served
	req := httptest.NewRequest(http.MethodGet, "/themes-assets/corporate/logo.svg", nil)
	req.SetPathValue("theme", "corporate")
	req.SetPathValue("file", "logo.svg")
	ar := httptest.NewRecorder()
	r.ServeThemeAsset(ar, req)
	if ar.Code != 200 || ar.Body.String() != "<svg></svg>" {
		t.Fatalf("ServeThemeAsset = %d %q", ar.Code, ar.Body.String())
	}

	// Verify custom email template
	subj, mailBody, err := r.RenderEmail("recovery_code.txt", map[string]any{"SiteName": "CorpID", "Code": "998877"})
	if err != nil || subj != "Custom Reset CorpID" || strings.TrimSpace(mailBody) != "Code=998877" {
		t.Fatalf("RenderEmail = (%q, %q, %v)", subj, mailBody, err)
	}

	// 4. Introduce syntax error -> Reload fails, previous working snapshot preserved!
	if err := os.WriteFile(filepath.Join(customDir, "pages", "login.html"),
		[]byte(`{{template "head" .}}{{.Broken{{end}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err == nil {
		t.Fatal("Reload should fail on broken template syntax")
	}

	rr2 := httptest.NewRecorder()
	r.Render(rr2, "login.html", &PageData{Title: "保持可用", Theme: "corporate"})
	if rr2.Code != 200 || !strings.Contains(rr2.Body.String(), `<div id="custom-login">保持可用</div>`) {
		t.Fatalf("previous snapshot must remain intact after failed reload: %d %s", rr2.Code, rr2.Body.String())
	}
}

func makeZipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHeadlessV2SPAAndMultipageFallback(t *testing.T) {
	customDir := t.TempDir()

	// 1. Headless v2 SPA theme only supporting login
	spaDir := filepath.Join(customDir, "themes", "spa-login", "assets")
	if err := os.MkdirAll(spaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(customDir, "themes", "spa-login", "theme.json"),
		[]byte(`{"api_version":2,"mode":"spa","label":"SPA Login","flows":["login"],"entry":"index.html"}`), 0o644)
	_ = os.WriteFile(filepath.Join(customDir, "themes", "spa-login", "index.html"),
		[]byte(`<!DOCTYPE html><html><head><title>Custom SPA</title><script type="module" src="./assets/app.js"></script></head><body><div id="app"></div></body></html>`), 0o644)
	_ = os.WriteFile(filepath.Join(spaDir, "app.js"), []byte(`console.log("spa");`), 0o644)

	// 2. Headless v2 multipage theme supporting only login
	mpDir := filepath.Join(customDir, "themes", "mp-partial")
	if err := os.MkdirAll(mpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(mpDir, "theme.json"),
		[]byte(`{"api_version":2,"mode":"multipage","label":"MP Partial"}`), 0o644)
	_ = os.WriteFile(filepath.Join(mpDir, "login.html"),
		[]byte(`<!DOCTYPE html><html><head><title>MP</title></head><body><div id="mp-login"></div></body></html>`), 0o644)

	fsys := os.DirFS("../..")
	r, err := NewRenderer(Options{
		EmbedTemplates: fsys,
		EmbedStatic:    fsys,
		CustomDir:      customDir,
		BasePath:       "/ui",
		SiteName:       "ianua",
	})
	if err != nil {
		t.Fatal(err)
	}

	// SPA renders login with rewritten assets + context + SDK + CSP nonce + branding.css
	rr := httptest.NewRecorder()
	r.Render(rr, "login.html", &PageData{
		Title:    "登录",
		Theme:    "spa-login",
		CSPNonce: "nonce-xyz",
		Branding: Branding{SiteName: "Acme", Version: "v1"},
		ContextJSON: MarshalContextJSON(AuthContext{
			Flow:  "login",
			State: AuthStateContext{Subtitle: `Evil </script> Attempt`},
		}),
	})
	body := rr.Body.String()
	if !strings.Contains(body, `/ui/themes-assets/spa-login/app.js`) ||
		!strings.Contains(body, `<meta name="csp-nonce" content="nonce-xyz">`) ||
		!strings.Contains(body, `/ui/branding.css?v=v1`) ||
		!strings.Contains(body, `/ui/portal-assets/ianua-auth.js`) ||
		strings.Contains(body, `</script> Attempt`) {
		t.Fatalf("unexpected SPA headless render:\n%s", body)
	}

	// SPA falls back to default for unsupported flow (registration.html)
	rrFallback := httptest.NewRecorder()
	r.Render(rrFallback, "registration.html", &PageData{Title: "注册", Theme: "spa-login"})
	if !strings.Contains(rrFallback.Body.String(), "创建账号") {
		t.Fatalf("expected SPA unsupported flow to fall back to default template:\n%s", rrFallback.Body.String())
	}

	// Multipage renders login.html cleanly and falls back to default on consent.html
	rrMP := httptest.NewRecorder()
	r.Render(rrMP, "login.html", &PageData{Title: "登录", Theme: "mp-partial"})
	if !strings.Contains(rrMP.Body.String(), `<div id="mp-login"></div>`) {
		t.Fatalf("unexpected multipage render:\n%s", rrMP.Body.String())
	}
	rrMPFallback := httptest.NewRecorder()
	r.Render(rrMPFallback, "consent.html", &PageData{Title: "授权", Theme: "mp-partial", ClientName: "App"})
	if !strings.Contains(rrMPFallback.Body.String(), "App") {
		t.Fatalf("expected multipage unsupported flow to fall back to default")
	}

	// Nested SPA asset serving
	req := httptest.NewRequest(http.MethodGet, "/ui/themes-assets/spa-login/app.js", nil)
	req.SetPathValue("theme", "spa-login")
	req.SetPathValue("file", "app.js")
	ar := httptest.NewRecorder()
	r.ServeThemeAsset(ar, req)
	if ar.Code != http.StatusOK || ar.Body.String() != `console.log("spa");` {
		t.Fatalf("ServeThemeAsset = %d %q", ar.Code, ar.Body.String())
	}
}

func TestThemeZipExportImportDeleteAndRollback(t *testing.T) {
	customDir := t.TempDir()
	r := newTestRenderer(t, customDir)

	// Export built-in default theme
	var exportBuf bytes.Buffer
	if err := r.ExportThemeZip("default", &exportBuf); err != nil {
		t.Fatalf("ExportThemeZip: %v", err)
	}
	if exportBuf.Len() == 0 {
		t.Fatal("exported zip empty")
	}

	// Reject disallowed extension & zip-slip
	badExtZip := makeZipBytes(t, map[string]string{
		"theme.json": `{"api_version":2,"mode":"spa","entry":"index.html"}`,
		"index.html": `<html></html>`,
		"evil.php":   `<?php echo 1;`,
	})
	if _, err := r.ImportThemeZip("bad-ext", bytes.NewReader(badExtZip), int64(len(badExtZip))); err == nil {
		t.Fatal("expected disallowed extension error")
	}

	slipZip := makeZipBytes(t, map[string]string{
		"../escape.txt": "x",
		"theme.json":    `{}`,
	})
	if _, err := r.ImportThemeZip("slip", bytes.NewReader(slipZip), int64(len(slipZip))); err == nil {
		t.Fatal("expected zip-slip error")
	}

	// Valid packaged theme wrapped in single folder (e.g. Finder compress)
	goodZip := makeZipBytes(t, map[string]string{
		"mytheme/theme.json":     `{"api_version":2,"mode":"spa","label":"Zip SPA","entry":"index.html"}`,
		"mytheme/index.html":     `<!DOCTYPE html><html><head></head><body><div id="zip-spa"></div></body></html>`,
		"mytheme/assets/main.js": `console.log(1);`,
	})
	info, err := r.ImportThemeZip("zip-spa", bytes.NewReader(goodZip), int64(len(goodZip)))
	if err != nil {
		t.Fatalf("ImportThemeZip valid failed: %v", err)
	}
	if info.Name != "zip-spa" || !info.Custom || info.Mode != "spa" {
		t.Fatalf("unexpected imported ThemeInfo: %+v", info)
	}

	// Overwrite with invalid theme package -> rolls back to previous valid zip-spa
	brokenZip := makeZipBytes(t, map[string]string{
		"theme.json": `{"api_version":2,"mode":"spa","entry":"missing.html"}`,
	})
	if _, err := r.ImportThemeZip("zip-spa", bytes.NewReader(brokenZip), int64(len(brokenZip))); err == nil {
		t.Fatal("expected broken zip import to fail")
	}
	rr := httptest.NewRecorder()
	r.Render(rr, "login.html", &PageData{Title: "登录", Theme: "zip-spa"})
	if !strings.Contains(rr.Body.String(), `<div id="zip-spa"></div>`) {
		t.Fatalf("expected rollback to keep previous zip-spa intact:\n%s", rr.Body.String())
	}

	// Delete custom theme
	if err := r.DeleteCustomTheme("zip-spa"); err != nil {
		t.Fatalf("DeleteCustomTheme: %v", err)
	}
	if r.ValidTheme("zip-spa") {
		t.Fatal("zip-spa should be gone after delete")
	}
}
