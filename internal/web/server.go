package web

import (
	"io/fs"
	"sync"

	"github.com/zitadel/oidc/v3/pkg/op"
	"ianua/internal/auth"
	"ianua/internal/captcha"
	"ianua/internal/config"
	iooidc "ianua/internal/oidc"
	is3 "ianua/internal/s3"
	"ianua/internal/store"
	"ianua/internal/ui"
)

// Server wires all HTTP handlers (OIDC endpoints, portal UI, SPA, and API).
type Server struct {
	Cfg          *config.Config
	Store        *store.Store
	Auth         *auth.Service
	Captcha      *captcha.Verifier
	S3           *is3.Client
	UI           *ui.Renderer
	WebDistFS    fs.FS
	OIDCProvider *op.Provider
	OIDCStorage  *iooidc.Storage

	backupMu sync.Mutex
}
