# laravel-go-powersync

Clean Go companion for **PowerSync Service** and PowerSync client SDKs (Web, Swift/GRDB, Kotlin, Expo/React Native, Flutter), built for [Laravel for Go](https://go.laravel.com) (`v0.2.0`) and standalone `net/http` apps.

Port Node/TypeScript PowerSync backends to Go while keeping every existing web, iOS, Android, and extension client untouched.

## Features

- **HS256 & RS256 JWT minting + verification** — zero third-party JWT dependencies, strict algorithm pinning (blocks `alg=none` and HS256/RS256 key confusion), key rotation (`AddVerificationKey` / `AddPublicKey`), custom `token_parameters.*` sync-rule claims, and `ServiceYAMLKey()` helper for self-hosted `service.yaml`.
- **`/.well-known/jwks.json` handler** — RFC 7517 public RSA JWKS endpoint with `Cache-Control` headers (never leaks symmetric HS256 secrets).
- **`GET /api/powersync/token` handler** — authenticates session/Bearer callers, supports `BeforeMint` hooks (e.g., per-user device caps or dynamic sync parameters), and replies with `Cache-Control: no-store`.
- **`/api/v1/{method}` write-batch replay router** — strongly typed `HandleMethod[In, Out]` procedures, `GET /api/v1` method catalog, API-key exposure gating, `409 user_mismatch` cross-tab protection, and `POST /api/powersync/upload` idempotent queued mutation replay (`ReceiptStore` with SHA-256 argument fingerprinting).
- **Typed `PUT` / `PATCH` / `DELETE` CRUD dispatcher** — `RegisterTable[Row]` table handlers, automatic support for `table`/`type`, `data`/`opData`, `batch`/`crud`/`transactions`/array client payloads, automatic `api_calls` queue replay, atomic `TxHook` database transaction wrapping, and strictly post-commit hooks.

## Installation

```bash
go get github.com/kitze/laravel-go-powersync@v0.1.0
```

Requires Go `1.27+`.

## Quick Start (Laravel for Go)

```go
package main

import (
	"context"
	"net/http"

	powersync "github.com/kitze/laravel-go-powersync"
	laravel "go.laravel.com"
)

type Todo struct {
	Title string `json:"title"`
	Done  bool   `json:"done"`
}

func main() {
	// Use RS256Signer (with /.well-known/jwks.json) or HS256Signer (with service.yaml secret).
	privKey, _ := powersync.GenerateRS256Key(2048)
	signer, _ := powersync.NewRS256Signer(privKey, powersync.SignerConfig{
		KeyID:    "ps-2026",
		Audience: []string{"powersync"},
		Endpoint: "https://sync.example.com",
	})

	pkg := powersync.New(func(cfg *powersync.Config) {
		cfg.Signer = signer
		cfg.Receipts = powersync.NewMemoryReceiptStore()
		cfg.Authenticate = func(ctx context.Context, r *http.Request) (powersync.Principal, bool, error) {
			tok, ok := powersync.ExtractBearerToken(r)
			if !ok {
				return powersync.Principal{}, false, nil
			}
			// Replace with your session/token lookup.
			return powersync.Principal{UserID: tok}, true, nil
		}
		cfg.TxHook = func(ctx context.Context, fn func(ctx context.Context) error) error {
			// Wrap with pgx.Tx or *sql.Tx in production.
			return fn(ctx)
		}
		cfg.RegisterMethods = func(s *powersync.Service) {
			// 1. Register /api/v1/{method} write-replay procedures:
			powersync.HandleMethod(s.Router, "todos.create", powersync.MethodKindMutator,
				func(ctx context.Context, p powersync.Principal, in Todo) (map[string]any, error) {
					return map[string]any{"ok": true, "owner": p.UserID, "title": in.Title}, nil
				},
			)

			// 2. Register typed PUT / PATCH / DELETE CRUD table handlers:
			powersync.RegisterTable(s.CRUD, "todos", powersync.TypedTableHandlers[Todo]{
				OnPut: func(ctx context.Context, p powersync.Principal, id string, row Todo) error {
					return nil
				},
				OnPatch: func(ctx context.Context, p powersync.Principal, id string, patch Todo) error {
					return nil
				},
				OnDelete: func(ctx context.Context, p powersync.Principal, id string) error {
					return nil
				},
			})
		}
	})

	_, _ = laravel.New(laravel.Options{
		Packages: []laravel.Package{pkg},
	})
}
```

## PowerSync Service Configuration

### Option A: RS256 with `/.well-known/jwks.json`

```yaml
client_auth:
  jwks_uri: https://api.example.com/.well-known/jwks.json
  audience: ["powersync"]
```

### Option B: HS256 with shared secret (`PS_JWT_SECRET_B64URL`)

```go
signer, err := powersync.NewHS256SignerFromBase64URL(os.Getenv("PS_JWT_SECRET_B64URL"), powersync.SignerConfig{
	KeyID:    "zts",
	Audience: []string{"zts-powersync"},
})
```

```yaml
client_auth:
  jwks:
    keys:
      - kty: oct
        alg: HS256
        kid: zts
        k: !env PS_JWT_SECRET_B64URL
  audience: ["zts-powersync"]
```

## API Overview

| Component | Purpose |
| --- | --- |
| `NewHS256Signer` / `NewHS256SignerFromBase64URL` | Mint & verify HS256 PowerSync JWTs with optional secret rotation |
| `NewRS256Signer` / `NewRS256SignerFromPEM` / `GenerateRS256Key` | Mint & verify RS256 PowerSync JWTs with multi-key JWKS rotation |
| `JWKSHandler(signer)` | Serves `GET /.well-known/jwks.json` (public RSA keys only) |
| `TokenHandler(cfg)` | Serves `GET /api/powersync/token` with `Cache-Control: no-store` & `BeforeMint` hook |
| `NewRouter(cfg)` / `HandleMethod[In, Out]` | Serves `GET /api/v1`, `POST /api/v1/{method}`, `POST /api/v1/_batch`, `POST /api/powersync/upload` |
| `NewCRUDDispatcher()` / `RegisterTable[T]` | Typed `PUT`/`PATCH`/`DELETE` write-batch dispatcher with `TxHook` & `PostCommitHook` |
| `New(configure...)` / `From(ctx)` | Laravel for Go `v0.2.0` package registration and DI lookup |

## License

MIT — Copyright (c) 2026 Kitze.
