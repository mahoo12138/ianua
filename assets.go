package main

// assets.go —— 管理后台的静态资源
//
// 后台用的 MDUI（ESM 构建）与本项目的设计令牌、样式、交互脚本都在这里。
// 全部 embed 进二进制、自包含托管，**不走 CDN**：后台是自托管服务的管理面，
// 不该因为 unpkg 不可达就变成一排点了没反应的按钮。
//
// 缓存策略：内容哈希做 ETag + 协商缓存（Cache-Control: no-cache）。
// 与主题资源（handleThemeAsset）的 immutable + ?v= 指纹不同：
// 这里文件小、请求少，协商缓存足够，且升级后不必改任何 URL。

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
)

//go:embed all:static
var embedStatic embed.FS

// staticFS 正式运行 = embed；IANUA_DEV=1 时换成磁盘（见 main.go），改样式刷新即见
var staticFS fs.FS = embedStatic

var assetContentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
}

// handleAdminAssets 把 /admin-assets/<path> 映射到 static/admin/<path>
func handleAdminAssets(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/admin-assets/")
	rel = path.Clean("/" + rel)[1:]
	if rel == "" || rel == "." || strings.Contains(rel, "..") {
		http.NotFound(w, r)
		return
	}

	data, err := fs.ReadFile(staticFS, "static/admin/"+rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == etag {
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
