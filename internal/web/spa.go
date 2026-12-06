package web

import (
	"html"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"
)

var spaAssetContentTypes = map[string]string{
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".map":   "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".webp":  "image/webp",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
}

func (s *Server) handleSPARoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/welcome" {
		http.NotFound(w, r)
		return
	}
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login"), http.StatusSeeOther)
		return
	}
	s.serveSPAIndex(w, r)
}

func (s *Server) handleSPAAuthenticated(w http.ResponseWriter, r *http.Request) {
	sess, user := s.currentSession(r)
	if sess == nil || user == nil {
		http.Redirect(w, r, s.Cfg.UIURL("/login?return_to="+url.QueryEscape(s.currentPathWithQuery(r))), http.StatusSeeOther)
		return
	}
	s.serveSPAIndex(w, r)
}

func (s *Server) serveSPAIndex(w http.ResponseWriter, r *http.Request) {
	if s.WebDistFS == nil {
		http.Error(w, "SPA assets not available", http.StatusServiceUnavailable)
		return
	}
	raw, err := fs.ReadFile(s.WebDistFS, "index.html")
	if err != nil {
		http.Error(w, "SPA index.html missing (build web/ first)", http.StatusServiceUnavailable)
		return
	}

	page := string(raw)
	assetPrefix := s.Cfg.BasePath + "/app-assets/"
	page = strings.ReplaceAll(page, "./assets/", assetPrefix)
	page = strings.ReplaceAll(page, `"/assets/`, `"`+assetPrefix)

	faviconSVG := s.UI.PortalAssetURL(s.Cfg.BasePath, "favicon.svg")
	faviconICO := s.UI.PortalAssetURL(s.Cfg.BasePath, "favicon.ico")
	page = strings.ReplaceAll(page, `href="./favicon.svg"`, `href="`+html.EscapeString(faviconSVG)+`"`)
	page = strings.ReplaceAll(page, `href="/favicon.svg"`, `href="`+html.EscapeString(faviconSVG)+`"`)

	var headTags []string
	if nonce := s.cspNonce(r); nonce != "" {
		escapedNonce := html.EscapeString(nonce)
		headTags = append(headTags, `<meta name="csp-nonce" content="`+escapedNonce+`">`)
		page = strings.ReplaceAll(page, `<script type="module"`, `<script nonce="`+escapedNonce+`" type="module"`)
	}
	headTags = append(headTags, `<meta name="ianua-base" content="`+html.EscapeString(s.Cfg.BasePath)+`">`)
	if !strings.Contains(strings.ToLower(page), `rel="icon"`) && !strings.Contains(strings.ToLower(page), `rel='icon'`) {
		headTags = append(headTags, `<link rel="icon" type="image/svg+xml" href="`+html.EscapeString(faviconSVG)+`">`)
	}
	headTags = append(headTags, `<link rel="icon" sizes="32x32" href="`+html.EscapeString(faviconICO)+`">`)
	if r != nil {
		b := s.branding(r.Context())
		if b.Version != "" {
			headTags = append(headTags, `<link rel="stylesheet" href="`+html.EscapeString(s.Cfg.BasePath+"/branding.css?v="+b.Version)+`">`)
		}
	}
	injected := strings.Join(headTags, "\n  ")
	if strings.Contains(page, "<head>") {
		page = strings.Replace(page, "<head>", "<head>\n  "+injected, 1)
	} else {
		page = injected + "\n" + page
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, must-revalidate")
	_, _ = w.Write([]byte(page))
}

func (s *Server) handleSPAAsset(w http.ResponseWriter, r *http.Request) {
	if s.WebDistFS == nil {
		http.NotFound(w, r)
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/app-assets/")
	rel = path.Clean("/" + rel)[1:]
	if rel == "" || rel == "." || strings.Contains(rel, "..") {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(s.WebDistFS, path.Join("assets", rel))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ct := spaAssetContentTypes[strings.ToLower(path.Ext(rel))]
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(data)
}
