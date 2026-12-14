// ianua —— 单二进制、单 SQLite 统一身份与 OIDC 提供方（IdP）
//
// 纯 Go 静态编译（CGO_ENABLED=0），内置多套登录页主题与管理后台，
// 支持通过 CUSTOM_TEMPLATES_DIR 运行时免重编译覆写主题、页面与邮件模板。
package main

import (
	"context"
	"errors"
	"flag"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ianua/internal/auth"
	"ianua/internal/captcha"
	"ianua/internal/config"
	icrypto "ianua/internal/crypto"
	"ianua/internal/mail"
	iooidc "ianua/internal/oidc"
	"ianua/internal/s3"
	"ianua/internal/safenet"
	"ianua/internal/store"
	"ianua/internal/ui"
	"ianua/internal/web"
)

var version = "dev"

func main() {
	if len(os.Args) >= 2 && !strings.HasPrefix(os.Args[1], "-") {
		os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
	}

	health := flag.Bool("health", false, "probe local /healthz and exit")
	showVersion := flag.Bool("version", false, "print build version and exit")
	flag.Parse()

	if *showVersion {
		os.Stdout.WriteString(version + "\n")
		os.Exit(0)
	}

	if *health {
		listen := os.Getenv("LISTEN_ADDR")
		if listen == "" {
			listen = ":3000"
		}
		os.Exit(probe(listen))
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("配置错误: %v", err)
	}
	icrypto.SetArgon2Concurrency(cfg.Argon2MaxConcurrency)

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("初始化数据库失败 (%s): %v", cfg.DBPath, err)
	}
	defer st.Close()

	if cfg.DevMode {
		log.Printf("开发模式: 模板与静态资源从磁盘实时加载 (templates/ 与 static/)")
	}
	if cfg.TrustProxy && len(cfg.TrustedProxyCIDRs) == 0 {
		log.Printf("安全提示: 已开启 TRUST_PROXY=true 但未设置 TRUSTED_PROXY_CIDRS，将仅信任最右侧代理追加 IP；生产环境建议配置 TRUSTED_PROXY_CIDRS 白名单")
	}

	renderer, err := ui.NewRenderer(ui.Options{
		EmbedTemplates: EmbedTemplates,
		EmbedStatic:    EmbedStatic,
		CustomDir:      cfg.CustomTemplatesDir,
		DevMode:        cfg.DevMode,
		BasePath:       cfg.BasePath,
		SiteName:       cfg.SiteName,
	})
	if err != nil {
		log.Fatalf("加载模板失败: %v", err)
	}

	outboundPolicy := safenet.NewPolicy(cfg.OutboundAllowCIDRs)

	mailer := mail.New(cfg.SMTPURI, cfg.SMTPFrom, cfg.SiteName, st, renderer)
	mailer.DialFunc = outboundPolicy.NewDialer(10 * time.Second).DialContext
	authSvc := auth.NewService(cfg, st, mailer)
	authSvc.ReconcileOwner(context.Background())

	oidcProv, oidcStore, err := iooidc.NewProvider(context.Background(), cfg, st, authSvc.EmailVerificationEnabled)
	if err != nil {
		log.Fatalf("初始化 OIDC Provider 失败: %v", err)
	}

	capVerifier := captcha.New(cfg.GatechaAPIKey, cfg.GatechaPublicURL, cfg.GatechaInternalURL)
	capVerifier.HTTPClient = outboundPolicy.NewHTTPClient(15 * time.Second)
	s3Client := s3.New(cfg.S3Endpoint, cfg.S3Bucket, cfg.S3Region, cfg.S3AccessKey, cfg.S3SecretKey, cfg.S3PublicURL)
	s3Client.HTTPClient = outboundPolicy.NewHTTPClient(30 * time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st.StartCleanupLoop(ctx, 10*time.Minute)

	// SIGHUP reloads external custom templates atomically without restarting the process.
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				if err := renderer.Reload(); err != nil {
					log.Printf("SIGHUP 模板重载失败（已保留旧版）: %v", err)
				} else {
					log.Printf("SIGHUP 模板重载完成")
				}
			}
		}
	}()

	var webDistFS fs.FS
	if cfg.DevMode {
		webDistFS = os.DirFS("web/dist")
	} else {
		sub, err := fs.Sub(EmbedWebDist, "web/dist")
		if err != nil {
			log.Fatalf("加载 SPA 静态资源失败: %v", err)
		}
		webDistFS = sub
	}

	webSrv := &web.Server{
		Cfg:          cfg,
		Store:        st,
		Auth:         authSvc,
		Captcha:      capVerifier,
		S3:           s3Client,
		UI:           renderer,
		WebDistFS:    webDistFS,
		OIDCProvider: oidcProv,
		OIDCStorage:  oidcStore,
	}
	webSrv.ApplyRuntimeConfig(context.Background())
	srvHandler := webSrv.Handler()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	stopCh := make(chan os.Signal, 1)
	signal.Notify(stopCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stopCh
		log.Printf("正在优雅停机...")
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	log.Printf("ianua listening on %s (site=%s%s issuer=%s db=%s)",
		cfg.ListenAddr, cfg.PublicBaseURL, cfg.BasePath, cfg.OIDCIssuer, cfg.DBPath)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}

func probe(listenAddr string) int {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		port = "3000"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &http.Client{Timeout: 3 * time.Second}
	r, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
