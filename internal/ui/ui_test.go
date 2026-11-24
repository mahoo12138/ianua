package ui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
		"settings.html", "consent.html", "logout.html", "welcome.html", "error.html",
		"admin_dashboard.html", "admin_identities.html", "admin_identity.html",
		"admin_clients.html", "admin_client_form.html", "admin_appearance.html",
		"admin_mail.html", "admin_settings.html",
	}

	d := &PageData{
		Title:         "测试页",
		SiteName:      "ianua",
		CSRF:          "csrf-token",
		Email:         "u@example.com",
		Counts:        map[string]int{"identities": 1, "active": 1, "clients": 1, "mail": 0},
		DefaultTheme:  "default",
		Themes:        themes,
		Client:        &AdminClient{ClientID: "c1", ClientName: "App"},
		SettingsTab:   "mfa",
		TOTPPending:   true,
		TOTPSecret:    "JBSWY3DPEHPK3PXP",
		TOTPQRDataURI: "data:image/png;base64,AAAA",
		IdentHasMFA:   true,
		PasskeyEnabled: true,
		MFAHasTOTP:     true,
		MFAHasWebAuthn: true,
		MFAHasRecovery: true,
		Passkeys: []WebAuthnCredView{
			{ID: "pk1", Kind: "passkey", Name: "MacBook", CreatedAt: "2026-11-23T00:00:00Z"},
		},
		SecurityKeys: []WebAuthnCredView{
			{ID: "sk1", Kind: "webauthn", Name: "YubiKey", CreatedAt: "2026-11-23T00:00:00Z", CloneWarning: true},
		},
		IdentWebAuthnCreds: []WebAuthnCredView{
			{ID: "pk1", Kind: "passkey", Name: "MacBook", CreatedAt: "2026-11-23T00:00:00Z"},
			{ID: "sk1", Kind: "webauthn", Name: "YubiKey", CreatedAt: "2026-11-23T00:00:00Z", CloneWarning: true},
		},
		Ident: &AdminUser{
			ID:     "u1",
			State:  "active",
			Email:  "u@example.com",
			Traits: map[string]any{"email": "u@example.com", "name": "User"},
		},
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

	for _, th := range themes {
		d.Theme = th.Name
		for _, page := range pages {
			rr := httptest.NewRecorder()
			r.Render(rr, page, d)
			if rr.Code != http.StatusOK {
				t.Fatalf("theme %q page %q failed: status=%d body=%s", th.Name, page, rr.Code, rr.Body.String())
			}
			if !strings.Contains(rr.Body.String(), "</html>") {
				t.Fatalf("theme %q page %q incomplete HTML", th.Name, page)
			}
			if page == "settings.html" && (!strings.Contains(rr.Body.String(), "data:image/png;base64,AAAA") || strings.Contains(rr.Body.String(), "ZgotmplZ")) {
				t.Fatalf("theme %q settings.html did not render TOTP QR data URI safely", th.Name)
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
