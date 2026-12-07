package powersync

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
)

const (
	DefaultJWKSPath   = "/.well-known/jwks.json"
	DefaultTokenPath  = "/api/powersync/token"
	DefaultUploadPath = "/api/powersync/upload"
	DefaultAPIPrefix  = "/api/v1"
)

// Config configures the Laravel for Go PowerSync companion package.
type Config struct {
	// Signer mints/verifies PowerSync JWTs (HS256Signer or RS256Signer).
	Signer Signer
	// Authenticate resolves the calling Principal on token, upload, and /api/v1 routes.
	Authenticate Authenticator
	// BeforeMint runs before minting a PowerSync token (e.g. device-limit enforcement).
	BeforeMint TokenMintHook
	// CRUD optionally overrides the CRUDDispatcher used for PUT/PATCH/DELETE batches.
	CRUD *CRUDDispatcher
	// Receipts optionally persists idempotency receipts for queued mutation uploads.
	Receipts ReceiptStore
	// TxHook wraps write-batch CRUD and mutator method execution in a DB transaction.
	TxHook TxHook
	// OnMethodCommitted runs after a mutator method transaction commits.
	OnMethodCommitted func(ctx context.Context, principal Principal, method string, args json.RawMessage)

	// JWKSPath is the bare route serving public RSA JWKS (default: "/.well-known/jwks.json").
	JWKSPath string
	// DisableJWKS prevents auto-mounting the JWKS endpoint.
	DisableJWKS bool
	// JWKSCacheControl sets Cache-Control on the JWKS endpoint (default: "public, max-age=300").
	JWKSCacheControl string

	// TokenPath is the route serving PowerSync JWT minting (default: "/api/powersync/token").
	TokenPath string
	// DisableTokenRoute prevents auto-mounting TokenPath.
	DisableTokenRoute bool

	// UploadPath is the route serving PowerSync CRUD / queued call uploads (default: "/api/powersync/upload").
	UploadPath string
	// DisableUploadRoute prevents auto-mounting UploadPath.
	DisableUploadRoute bool

	// APIPrefix is the prefix for /api/v1 and /api/v1/{method} (default: "/api/v1").
	APIPrefix string
	// DisableAPIRoutes prevents auto-mounting the /api/v1/{method} router.
	DisableAPIRoutes bool

	// ExpectedUserHeaders overrides the headers verified against Principal.UserID (409 on mismatch).
	ExpectedUserHeaders []string
	// MaxBodyBytes caps incoming request body size (default: 4 MiB).
	MaxBodyBytes int64
	// Realm sets the WWW-Authenticate Bearer realm (default: "powersync").
	Realm string

	// RegisterMethods is an optional callback invoked during Register to wire
	// /api/v1/{method} handlers and CRUD table handlers.
	RegisterMethods func(s *Service)
}

// Service bundles the configured Signer, Router, and CRUDDispatcher for runtime
// use and Laravel DI retrieval via powersync.From(ctx).
type Service struct {
	Signer Signer
	Router *Router
	CRUD   *CRUDDispatcher
}

// Package integrates PowerSync JWT minting, JWKS publishing, write-batch CRUD
// dispatch, and /api/v1/{method} replay into a Laravel for Go application.
type Package struct {
	configure []func(cfg *Config)
	service   *Service
}

// New returns a Laravel for Go package for PowerSync.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure}
}

// Service returns the initialized *Service after Register has run.
func (p *Package) Service() *Service {
	return p.service
}

// Register registers *Service in the Laravel container and mounts the enabled
// PowerSync endpoints on Bare routes so paths remain exact regardless of /api prefixes.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := Config{
		JWKSPath:         DefaultJWKSPath,
		JWKSCacheControl: DefaultJWKSCacheControl,
		TokenPath:        DefaultTokenPath,
		UploadPath:       DefaultUploadPath,
		APIPrefix:        DefaultAPIPrefix,
		MaxBodyBytes:     DefaultMaxBodyBytes,
		Realm:            "powersync",
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	cfg.JWKSPath = normalizeRoutePath(cfg.JWKSPath, DefaultJWKSPath)
	cfg.TokenPath = normalizeRoutePath(cfg.TokenPath, DefaultTokenPath)
	cfg.UploadPath = normalizeRoutePath(cfg.UploadPath, DefaultUploadPath)
	cfg.APIPrefix = normalizeRoutePath(cfg.APIPrefix, DefaultAPIPrefix)

	router := NewRouter(RouterConfig{
		Authenticate:        cfg.Authenticate,
		CRUD:                cfg.CRUD,
		Receipts:            cfg.Receipts,
		TxHook:              cfg.TxHook,
		OnMethodCommitted:   cfg.OnMethodCommitted,
		ExpectedUserHeaders: cfg.ExpectedUserHeaders,
		MaxBodyBytes:        cfg.MaxBodyBytes,
		Realm:               cfg.Realm,
		APIPrefix:           cfg.APIPrefix,
	})

	svc := &Service{
		Signer: cfg.Signer,
		Router: router,
		CRUD:   router.CRUD(),
	}
	if cfg.RegisterMethods != nil {
		cfg.RegisterMethods(svc)
	}
	p.service = svc

	app.Services(svc)

	app.Bare(func(route *routing.Router, _ *config.Config) {
		if !cfg.DisableJWKS && cfg.Signer != nil {
			route.Handle(cfg.JWKSPath, JWKSHandler(cfg.Signer, cfg.JWKSCacheControl)).Name("powersync.jwks")
		}
		if !cfg.DisableTokenRoute && cfg.Signer != nil {
			route.Handle(cfg.TokenPath, TokenHandler(TokenHandlerConfig{
				Signer:       cfg.Signer,
				Authenticate: cfg.Authenticate,
				BeforeMint:   cfg.BeforeMint,
				Realm:        cfg.Realm,
			})).Name("powersync.token")
		}
		if !cfg.DisableUploadRoute {
			route.Handle(cfg.UploadPath, router.UploadHandler()).Name("powersync.upload")
		}
		if !cfg.DisableAPIRoutes {
			apiHandler := router.APIHandler()
			route.Handle(cfg.APIPrefix, apiHandler).Name("powersync.api.index")
			route.Handle(cfg.APIPrefix+"/{method...}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiHandler.ServeHTTP(w, r)
			})).Name("powersync.api.method")
		}
	})

	return nil
}

// From retrieves the registered *Service from a Laravel context.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

func normalizeRoutePath(val, fallback string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	if len(trimmed) > 1 {
		trimmed = strings.TrimRight(trimmed, "/")
	}
	return trimmed
}
