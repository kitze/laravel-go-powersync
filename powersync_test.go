package powersync_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	powersync "github.com/kitze/laravel-go-powersync"
	laravel "go.laravel.com"
	"go.laravel.com/config"
)

func TestHS256SignerMintVerifyRotationAndServiceYAML(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	secret := []byte("super-secret-powersync-hmac-key-32b")
	b64Secret := base64.RawURLEncoding.EncodeToString(secret)

	signer, err := powersync.NewHS256SignerFromBase64URL(b64Secret, powersync.SignerConfig{
		KeyID:    "zts",
		Audience: []string{"zts-powersync"},
		Issuer:   "https://api.example.com",
		Endpoint: "https://sync.example.com",
		TTL:      time.Hour,
		Now:      func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewHS256SignerFromBase64URL: %v", err)
	}

	// Symmetric signer must NEVER leak secrets on public JWKS.
	if got := signer.PublicJWKS(); len(got.Keys) != 0 {
		t.Fatalf("expected empty public JWKS for HS256, got %+v", got)
	}
	svcJWK := signer.ServiceYAMLKey()
	if svcJWK.Kty != "oct" || svcJWK.Alg != "HS256" || svcJWK.Kid != "zts" || svcJWK.K != b64Secret {
		t.Fatalf("unexpected ServiceYAMLKey: %+v", svcJWK)
	}

	reply, err := signer.Mint("user_42",
		powersync.WithJWTID("jti_1"),
		powersync.WithParameters(map[string]any{
			"workspace_id": "ws_99",
			"sub":          "attacker_override_ignored",
		}),
	)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if reply.ExpiresAt != fixedNow.Add(time.Hour).Unix()*1000 {
		t.Fatalf("unexpected ExpiresAt ms: got %d", reply.ExpiresAt)
	}
	if reply.Endpoint != "https://sync.example.com" {
		t.Fatalf("unexpected Endpoint: %q", reply.Endpoint)
	}

	claims, err := signer.Verify(reply.Token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Subject != "user_42" {
		t.Fatalf("subject mismatch: got %q", claims.Subject)
	}
	if !claims.Audience.Contains("zts-powersync") || claims.Issuer != "https://api.example.com" || claims.ID != "jti_1" {
		t.Fatalf("claims mismatch: %+v", claims)
	}
	if claims.Parameters["workspace_id"] != "ws_99" {
		t.Fatalf("custom parameter missing: %+v", claims.Parameters)
	}

	// Secret rotation: verify token minted by old key registered via AddVerificationKey.
	oldSigner, err := powersync.NewHS256Signer([]byte("old-secret-before-rotation-32bytes"), powersync.SignerConfig{
		KeyID:    "zts-v0",
		Audience: []string{"zts-powersync"},
		Issuer:   "https://api.example.com",
		Now:      func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("oldSigner: %v", err)
	}
	oldReply, err := oldSigner.Mint("user_old")
	if err != nil {
		t.Fatalf("oldSigner.Mint: %v", err)
	}
	if _, err := signer.Verify(oldReply.Token); !errors.Is(err, powersync.ErrUnknownKeyID) {
		t.Fatalf("expected ErrUnknownKeyID before rotation key added, got %v", err)
	}
	if err := signer.AddVerificationKey("zts-v0", []byte("old-secret-before-rotation-32bytes")); err != nil {
		t.Fatalf("AddVerificationKey: %v", err)
	}
	rotClaims, err := signer.Verify(oldReply.Token)
	if err != nil || rotClaims.Subject != "user_old" {
		t.Fatalf("rotation Verify failed: claims=%+v err=%v", rotClaims, err)
	}
}

func TestRS256SignerJWKSAndSecurityRejections(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	priv1, err := powersync.GenerateRS256Key(2048)
	if err != nil {
		t.Fatalf("GenerateRS256Key: %v", err)
	}
	priv2, err := powersync.GenerateRS256Key(2048)
	if err != nil {
		t.Fatalf("GenerateRS256Key 2: %v", err)
	}

	// Verify PKCS#8 PEM round-trip.
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(priv1)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})

	signer, err := powersync.NewRS256SignerFromPEM(pemBytes, powersync.SignerConfig{
		KeyID:    "rsa-2026-12",
		Audience: []string{"powersync"},
		TTL:      30 * time.Minute,
		Now:      func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewRS256SignerFromPEM: %v", err)
	}
	if err := signer.AddPublicKey("rsa-2026-11", &priv2.PublicKey); err != nil {
		t.Fatalf("AddPublicKey: %v", err)
	}

	reply, err := signer.Mint("user_rsa")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	claims, err := signer.Verify(reply.Token)
	if err != nil || claims.Subject != "user_rsa" {
		t.Fatalf("Verify RS256: claims=%+v err=%v", claims, err)
	}

	// JWKS HTTP endpoint returns both keys and parses back to matching RSA keys.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	powersync.JWKSHandler(signer).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("JWKS status = %d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != powersync.DefaultJWKSCacheControl {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	var jwks powersync.JWKS
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil {
		t.Fatalf("unmarshal JWKS: %v", err)
	}
	if len(jwks.Keys) != 2 || jwks.Keys[0].Kid != "rsa-2026-12" || jwks.Keys[1].Kid != "rsa-2026-11" {
		t.Fatalf("unexpected JWKS keys: %+v", jwks.Keys)
	}
	parsedPub, err := powersync.ParseRSAPublicKeyFromJWK(jwks.Keys[0])
	if err != nil {
		t.Fatalf("ParseRSAPublicKeyFromJWK: %v", err)
	}
	if parsedPub.N.Cmp(priv1.PublicKey.N) != 0 || parsedPub.E != priv1.PublicKey.E {
		t.Fatal("parsed JWK RSA public key does not match original")
	}

	// Reject POST on JWKS.
	postRec := httptest.NewRecorder()
	powersync.JWKSHandler(signer).ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/.well-known/jwks.json", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST JWKS, got %d", postRec.Code)
	}

	// Security: reject alg=none, alg confusion (HS256 token passed to RS256), tampered sig, expired token.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user_rsa","aud":"powersync","exp":1900000000}`))
	if _, err := signer.Verify(noneHeader + "." + nonePayload + ".sig"); !errors.Is(err, powersync.ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm for alg=none, got %v", err)
	}

	hs, err := powersync.NewHS256Signer([]byte("some-secret-that-is-at-least-32b"), powersync.SignerConfig{
		KeyID:    "rsa-2026-12",
		Audience: []string{"powersync"},
		Now:      func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewHS256Signer: %v", err)
	}
	hsTok, _ := hs.Mint("user_rsa")
	if _, err := signer.Verify(hsTok.Token); !errors.Is(err, powersync.ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm on HS256->RS256 confusion, got %v", err)
	}

	tampered := reply.Token[:len(reply.Token)-2] + "AA"
	if tampered == reply.Token {
		tampered = reply.Token[:len(reply.Token)-2] + "BB"
	}
	if _, err := signer.Verify(tampered); !errors.Is(err, powersync.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered token, got %v", err)
	}

	expiredSigner, _ := powersync.NewRS256Signer(priv1, powersync.SignerConfig{
		KeyID:     "rsa-2026-12",
		Audience:  []string{"powersync"},
		ClockSkew: time.Second,
		Now:       func() time.Time { return fixedNow.Add(2 * time.Hour) },
	})
	if _, err := expiredSigner.Verify(reply.Token); !errors.Is(err, powersync.ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}

func TestTokenHandlerAuthAndBeforeMintHook(t *testing.T) {
	t.Parallel()

	signer, err := powersync.NewHS256Signer([]byte("token-handler-secret-32-bytes-ok"), powersync.SignerConfig{
		Audience: []string{"zts-powersync"},
		Endpoint: "https://sync.test",
	})
	if err != nil {
		t.Fatalf("NewHS256Signer: %v", err)
	}
	handler := powersync.TokenHandler(powersync.TokenHandlerConfig{
		Signer: signer,
		Authenticate: func(_ context.Context, r *http.Request) (powersync.Principal, bool, error) {
			tok, ok := powersync.ExtractBearerToken(r)
			if !ok || tok != "valid-bearer" {
				return powersync.Principal{}, false, nil
			}
			return powersync.Principal{UserID: "usr_1"}, true, nil
		},
		BeforeMint: func(_ context.Context, r *http.Request, p powersync.Principal) ([]powersync.MintOption, error) {
			if r.Header.Get("X-Device-Id") == "blocked-device" {
				return nil, powersync.NewAPIError(http.StatusForbidden, "limit_reached", "Free accounts sync on 2 devices").
					WithDetails(map[string]any{"limit": "devices", "max": 2})
			}
			return []powersync.MintOption{
				powersync.WithParameters(map[string]any{"tier": "pro"}),
			}, nil
		},
	})

	// Unauthenticated -> 401 + WWW-Authenticate
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/powersync/token", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("expected 401 with Bearer challenge, got %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// Device limit blocked -> 403 custom payload
	req := httptest.NewRequest(http.MethodGet, "/api/powersync/token", nil)
	req.Header.Set("Authorization", "Bearer valid-bearer")
	req.Header.Set("X-Device-Id", "blocked-device")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "limit_reached") {
		t.Fatalf("expected 403 limit_reached, got %d %s", rec.Code, rec.Body.String())
	}

	// Success -> 200 + Cache-Control: no-store + verifiable JWT with custom claim
	req = httptest.NewRequest(http.MethodGet, "/api/powersync/token", nil)
	req.Header.Set("Authorization", "Bearer valid-bearer")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 200 no-store, got %d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	var reply powersync.TokenReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatalf("decode reply: %v", err)
	}
	claims, err := signer.Verify(reply.Token)
	if err != nil || claims.Subject != "usr_1" || claims.Parameters["tier"] != "pro" {
		t.Fatalf("unexpected minted claims: %+v err=%v", claims, err)
	}
}

func TestCRUDDispatcherTypedOpsTransactionAndRollback(t *testing.T) {
	t.Parallel()

	type Todo struct {
		Title string `json:"title"`
		Done  *bool  `json:"done,omitempty"`
	}

	type txKey struct{}
	var txCommitted atomic.Bool
	var postCommitCalled atomic.Int32
	store := map[string]Todo{}
	var pending map[string]Todo

	dispatcher := powersync.NewCRUDDispatcher().
		WithTxHook(func(ctx context.Context, fn func(ctx context.Context) error) error {
			pending = make(map[string]Todo, len(store))
			for k, v := range store {
				pending[k] = v
			}
			if err := fn(context.WithValue(ctx, txKey{}, true)); err != nil {
				pending = nil // rollback
				return err
			}
			store = pending
			txCommitted.Store(true)
			return nil
		}).
		WithPostCommitHook(func(_ context.Context, _ powersync.Principal, _ powersync.CrudBatch) {
			if !txCommitted.Load() {
				t.Error("postCommit ran before transaction committed!")
			}
			postCommitCalled.Add(1)
		})

	powersync.RegisterTable(dispatcher, "todos", powersync.TypedTableHandlers[Todo]{
		OnPut: func(ctx context.Context, _ powersync.Principal, id string, row Todo) error {
			if ctx.Value(txKey{}) != true {
				return errors.New("missing tx context")
			}
			if row.Title == "FORBIDDEN" {
				return powersync.NewAPIError(http.StatusBadRequest, "invalid_title", "forbidden title")
			}
			pending[id] = row
			return nil
		},
		OnPatch: func(_ context.Context, _ powersync.Principal, id string, patch Todo) error {
			cur := pending[id]
			if patch.Title != "" {
				cur.Title = patch.Title
			}
			if patch.Done != nil {
				cur.Done = patch.Done
			}
			pending[id] = cur
			return nil
		},
		OnDelete: func(_ context.Context, _ powersync.Principal, id string) error {
			delete(pending, id)
			return nil
		},
	})

	// Test mixed client field aliases (type/opData/tx_id & table/data/transaction_id).
	batchJSON := []byte(`{
		"tx_id": 7,
		"crud": [
			{"id": "t1", "op": "PUT", "type": "todos", "opData": {"title": "Buy milk"}},
			{"id": "t2", "op": "put", "table": "todos", "data": {"title": "Temp item"}},
			{"id": "t1", "op": "PATCH", "table": "todos", "data": {"done": true}},
			{"id": "t2", "op": "DELETE", "table": "todos"}
		]
	}`)
	batch, err := powersync.DecodeCrudBatch(batchJSON)
	if err != nil {
		t.Fatalf("DecodeCrudBatch: %v", err)
	}
	res, err := dispatcher.Apply(context.Background(), powersync.Principal{UserID: "u1"}, batch)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.OK || res.Processed != 4 || res.TxID == nil || *res.TxID != 7 {
		t.Fatalf("unexpected BatchResult: %+v", res)
	}
	if postCommitCalled.Load() != 1 {
		t.Fatalf("expected postCommitCalled=1, got %d", postCommitCalled.Load())
	}
	if len(store) != 1 || store["t1"].Title != "Buy milk" || store["t1"].Done == nil || !*store["t1"].Done {
		t.Fatalf("unexpected store state: %+v", store)
	}

	// Failing second op rolls back first op and does NOT fire postCommit.
	txCommitted.Store(false)
	failBatch, err := powersync.DecodeCrudBatch([]byte(`[
		{"id": "t3", "op": "PUT", "table": "todos", "data": {"title": "Should roll back"}},
		{"id": "t4", "op": "PUT", "table": "todos", "data": {"title": "FORBIDDEN"}}
	]`))
	if err != nil {
		t.Fatalf("DecodeCrudBatch failBatch: %v", err)
	}
	_, err = dispatcher.Apply(context.Background(), powersync.Principal{UserID: "u1"}, failBatch)
	if err == nil {
		t.Fatal("expected rollback error, got nil")
	}
	if _, leaked := store["t3"]; leaked {
		t.Fatal("rolled-back write t3 leaked into store!")
	}
	if postCommitCalled.Load() != 1 {
		t.Fatalf("postCommit fired on rolled-back batch: %d", postCommitCalled.Load())
	}
}

func TestMethodRouterUserMismatchIdempotencyAndAPICallsReplay(t *testing.T) {
	t.Parallel()

	receipts := powersync.NewMemoryReceiptStore()
	var createExecs atomic.Int32
	var committedEvents atomic.Int32

	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, r *http.Request) (powersync.Principal, bool, error) {
			switch r.Header.Get("X-Test-Auth") {
			case "user_a":
				return powersync.Principal{UserID: "user_a"}, true, nil
			case "apikey_a":
				return powersync.Principal{UserID: "user_a", IsAPIKey: true}, true, nil
			default:
				return powersync.Principal{}, false, nil
			}
		},
		Receipts: receipts,
		OnMethodCommitted: func(_ context.Context, _ powersync.Principal, _ string, _ json.RawMessage) {
			committedEvents.Add(1)
		},
	})

	type createTodoIn struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	}
	type createTodoOut struct {
		ID    string `json:"id"`
		Owner string `json:"owner"`
		Count int32  `json:"count"`
	}

	powersync.HandleMethod(rt, "todos.create", powersync.MethodKindMutator,
		func(_ context.Context, p powersync.Principal, in createTodoIn) (createTodoOut, error) {
			if strings.TrimSpace(in.Title) == "" {
				return createTodoOut{}, powersync.NewAPIError(http.StatusBadRequest, "empty_title", "title is required")
			}
			n := createExecs.Add(1)
			return createTodoOut{ID: in.ID, Owner: p.UserID, Count: n}, nil
		},
		func(spec *powersync.MethodSpec) {
			spec.Description = "Create a todo item"
		},
	)

	powersync.HandleMethod(rt, "internal.reset", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, _ struct{}) (map[string]bool, error) {
			return map[string]bool{"ok": true}, nil
		},
		func(spec *powersync.MethodSpec) {
			spec.ExposeAPIKey = false
		},
	)

	apiHandler := rt.APIHandler()
	uploadHandler := rt.UploadHandler()

	// 1. GET /api/v1 lists methods, hiding non-API-key methods for API-key callers.
	req := httptest.NewRequest(http.MethodGet, "/api/v1", nil)
	req.Header.Set("X-Test-Auth", "apikey_a")
	rec := httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1 status=%d", rec.Code)
	}
	var list []powersync.MethodInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 1 || list[0].Name != "todos.create" {
		t.Fatalf("expected only todos.create for API key, got %+v", list)
	}

	// 2. API key calling internal.reset -> 403.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/internal.reset", strings.NewReader(`{}`))
	req.Header.Set("X-Test-Auth", "apikey_a")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for hidden API key method, got %d", rec.Code)
	}

	// 3. Expected user mismatch -> 409 user_mismatch.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/todos.create", strings.NewReader(`{"id":"1","title":"Hi"}`))
	req.Header.Set("X-Test-Auth", "user_a")
	req.Header.Set("X-Kanso-Expected-User", "user_b")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), powersync.UserMismatchCode) {
		t.Fatalf("expected 409 user_mismatch, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Direct POST /api/v1/todos.create succeeds.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/todos.create", strings.NewReader(`{"id":"1","title":"Ship Go"}`))
	req.Header.Set("X-Test-Auth", "user_a")
	req.Header.Set("X-Kanso-Expected-User", "user_a")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || createExecs.Load() != 1 {
		t.Fatalf("direct method call failed: status=%d execs=%d body=%s", rec.Code, createExecs.Load(), rec.Body.String())
	}

	// 5. Idempotent POST /api/powersync/upload executes once and replays cached outcome on retry (even with different JSON key order).
	callBody1 := `{"id":"call-uuid-1","name":"todos.create","args":{"id":"2","title":"Offline write"}}`
	callBody2 := `{"id":"call-uuid-1","name":"todos.create","args":{"title":"Offline write","id":"2"}}`
	for i, body := range []string{callBody1, callBody2} {
		req = httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(body))
		req.Header.Set("X-Test-Auth", "user_a")
		rec = httptest.NewRecorder()
		uploadHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload[%d] status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	if createExecs.Load() != 2 {
		t.Fatalf("idempotent upload executed twice! expected execs=2, got %d", createExecs.Load())
	}

	// Reusing same call ID with DIFFERENT args returns receipt_conflict.
	conflictBody := `{"id":"call-uuid-1","name":"todos.create","args":{"id":"2","title":"TAMPERED"}}`
	req = httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(conflictBody))
	req.Header.Set("X-Test-Auth", "user_a")
	rec = httptest.NewRecorder()
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "receipt_conflict") {
		t.Fatalf("expected receipt_conflict outcome, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. PowerSync api_calls CRUD batch (with string-encoded SQLite args) automatically replays into todos.create!
	crudAPICall := `{"batch":[{"id":"row_9","op":"PUT","table":"api_calls","data":{"name":"todos.create","args":"{\"id\":\"9\",\"title\":\"From SQLite queue\"}"}}]}`
	req = httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(crudAPICall))
	req.Header.Set("X-Test-Auth", "user_a")
	rec = httptest.NewRecorder()
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || createExecs.Load() != 3 {
		t.Fatalf("api_calls batch replay failed: status=%d execs=%d body=%s", rec.Code, createExecs.Load(), rec.Body.String())
	}

	// 7. Unknown method returns 404.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/does.not.exist", strings.NewReader(`{}`))
	req.Header.Set("X-Test-Auth", "user_a")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown method, got %d", rec.Code)
	}
}

func TestSameOriginWebHelper(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/todos.create", nil)
	req.Header.Set("X-Zts-Client", "web")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if !powersync.IsSameOriginWebRequest(req, "", "") {
		t.Fatal("expected same-origin web request to pass")
	}

	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if powersync.IsSameOriginWebRequest(req, "", "") {
		t.Fatal("expected cross-site request to be rejected")
	}
}

func TestConcurrencySafety(t *testing.T) {
	t.Parallel()

	priv, err := powersync.GenerateRS256Key(2048)
	if err != nil {
		t.Fatalf("GenerateRS256Key: %v", err)
	}
	signer, _ := powersync.NewRS256Signer(priv, powersync.SignerConfig{
		KeyID:    "k1",
		Audience: []string{"ps"},
	})
	receipts := powersync.NewMemoryReceiptStore()

	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			reply, err := signer.Mint("user_" + string(rune('a'+(id%26))))
			if err != nil {
				t.Errorf("concurrent Mint: %v", err)
				return
			}
			if _, err := signer.Verify(reply.Token); err != nil {
				t.Errorf("concurrent Verify: %v", err)
			}
			_ = signer.PublicJWKS()
			_ = receipts.Put(context.Background(), powersync.MutationReceipt{
				ID:          "r",
				OwnerID:     "u",
				Fingerprint: "fp",
				Outcome:     json.RawMessage(`{"ok":true}`),
			})
			_, _, _ = receipts.Get(context.Background(), "r")
		}(i)
	}
	wg.Wait()
}

func TestLaravelPackageIntegration(t *testing.T) {
	t.Parallel()

	priv, err := powersync.GenerateRS256Key(2048)
	if err != nil {
		t.Fatalf("GenerateRS256Key: %v", err)
	}
	signer, err := powersync.NewRS256Signer(priv, powersync.SignerConfig{
		KeyID:    "laravel-ps-1",
		Audience: []string{"zts-powersync"},
		Endpoint: "https://sync.example.com",
	})
	if err != nil {
		t.Fatalf("NewRS256Signer: %v", err)
	}

	pkg := powersync.New(func(cfg *powersync.Config) {
		cfg.Signer = signer
		cfg.Receipts = powersync.NewMemoryReceiptStore()
		cfg.Authenticate = func(_ context.Context, r *http.Request) (powersync.Principal, bool, error) {
			if tok, ok := powersync.ExtractBearerToken(r); ok && tok == "tok_123" {
				return powersync.Principal{UserID: "usr_laravel"}, true, nil
			}
			return powersync.Principal{}, false, nil
		}
		cfg.RegisterMethods = func(s *powersync.Service) {
			type pingIn struct {
				Msg string `json:"msg"`
			}
			powersync.HandleMethod(s.Router, "notes.create", powersync.MethodKindMutator,
				func(_ context.Context, p powersync.Principal, in pingIn) (map[string]string, error) {
					return map[string]string{"owner": p.UserID, "msg": in.Msg}, nil
				},
			)
			powersync.RegisterTable(s.CRUD, "notes", powersync.TypedTableHandlers[pingIn]{
				OnPut: func(_ context.Context, _ powersync.Principal, _ string, _ pingIn) error { return nil },
			})
		}
	})

	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})
	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   config.FromEnv(env),
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// 1. /.well-known/jwks.json works unauthenticated.
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/.well-known/jwks.json", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "laravel-ps-1") {
		t.Fatalf("JWKS route failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. GET /api/powersync/token mints verifiable RS256 JWT.
	tokReq := httptest.NewRequest(http.MethodGet, "http://localhost/api/powersync/token", nil)
	tokReq.Header.Set("Authorization", "Bearer tok_123")
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, tokReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("token route failed: %d %s", rec.Code, rec.Body.String())
	}
	var tokReply powersync.TokenReply
	if err := json.Unmarshal(rec.Body.Bytes(), &tokReply); err != nil {
		t.Fatalf("decode token reply: %v", err)
	}
	if _, err := signer.Verify(tokReply.Token); err != nil {
		t.Fatalf("verify minted token: %v", err)
	}

	// 3. POST /api/v1/notes.create routes through Laravel to the typed handler.
	methodReq := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/notes.create", bytes.NewBufferString(`{"msg":"hello"}`))
	methodReq.Header.Set("Authorization", "Bearer tok_123")
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, methodReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "usr_laravel") {
		t.Fatalf("method route failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. POST /api/powersync/upload dispatches typed CRUD PUT batch.
	crudReq := httptest.NewRequest(http.MethodPost, "http://localhost/api/powersync/upload", bytes.NewBufferString(`{"batch":[{"id":"n1","op":"PUT","table":"notes","data":{"msg":"synced"}}]}`))
	crudReq.Header.Set("Authorization", "Bearer tok_123")
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, crudReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"processed":1`) {
		t.Fatalf("upload route failed: %d %s", rec.Code, rec.Body.String())
	}

	if pkg.Service() == nil || pkg.Service().Signer != signer {
		t.Fatal("pkg.Service() did not expose registered service")
	}
}

func TestClaimsValidationAndEdgeCases(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	signer, err := powersync.NewHS256Signer([]byte("secret-key-edges-at-least-32byte"), powersync.SignerConfig{
		KeyID:     "k",
		Audience:  []string{"aud-a"},
		Issuer:    "iss-a",
		ClockSkew: time.Second,
		Now:       func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewHS256Signer: %v", err)
	}

	if _, err := signer.Mint("   "); !errors.Is(err, powersync.ErrEmptySubject) {
		t.Fatalf("expected ErrEmptySubject, got %v", err)
	}

	// NotBefore in future -> ErrTokenNotYetValid.
	nbfTok, err := signer.Mint("u1", powersync.WithNotBefore(fixedNow.Add(10*time.Minute)))
	if err != nil {
		t.Fatalf("Mint nbf: %v", err)
	}
	if _, err := signer.Verify(nbfTok.Token); !errors.Is(err, powersync.ErrTokenNotYetValid) {
		t.Fatalf("expected ErrTokenNotYetValid, got %v", err)
	}

	// Wrong audience -> ErrInvalidAudience.
	audTok, _ := signer.Mint("u1", powersync.WithAudience("aud-wrong"))
	if _, err := signer.Verify(audTok.Token); !errors.Is(err, powersync.ErrInvalidAudience) {
		t.Fatalf("expected ErrInvalidAudience, got %v", err)
	}

	// Wrong issuer -> ErrInvalidIssuer.
	issTok, _ := signer.Mint("u1", powersync.WithIssuer("iss-wrong"))
	if _, err := signer.Verify(issTok.Token); !errors.Is(err, powersync.ErrInvalidIssuer) {
		t.Fatalf("expected ErrInvalidIssuer, got %v", err)
	}
}

func TestCRUDDispatcherGuardsAndQueuedBatchEndpoint(t *testing.T) {
	t.Parallel()

	d := powersync.NewCRUDDispatcher().WithMaxBatchSize(2)
	d.RegisterOp("items", powersync.OpPut, func(_ context.Context, _ powersync.Principal, _ powersync.CrudEntry) error {
		return nil
	})

	// Unknown table -> 400
	_, err := d.Apply(context.Background(), powersync.Principal{UserID: "u1"}, powersync.CrudBatch{
		Batch: []powersync.CrudEntry{{ID: "1", Op: powersync.OpPut, Table: "unknown"}},
	})
	var apiErr *powersync.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != "unknown_table" {
		t.Fatalf("expected 400 unknown_table, got %v", err)
	}

	// Unsupported op -> 405
	_, err = d.Apply(context.Background(), powersync.Principal{UserID: "u1"}, powersync.CrudBatch{
		Batch: []powersync.CrudEntry{{ID: "1", Op: powersync.OpDelete, Table: "items"}},
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusMethodNotAllowed || apiErr.Code != "unsupported_op" {
		t.Fatalf("expected 405 unsupported_op, got %v", err)
	}

	// Batch too large -> 413
	_, err = d.Apply(context.Background(), powersync.Principal{UserID: "u1"}, powersync.CrudBatch{
		Batch: []powersync.CrudEntry{
			{ID: "1", Op: powersync.OpPut, Table: "items"},
			{ID: "2", Op: powersync.OpPut, Table: "items"},
			{ID: "3", Op: powersync.OpPut, Table: "items"},
		},
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 batch_too_large, got %v", err)
	}

	// Fallback handler catches unknown tables when configured.
	var fallbackSeen string
	d.WithFallback(func(_ context.Context, _ powersync.Principal, e powersync.CrudEntry) error {
		fallbackSeen = e.Table
		return nil
	})
	if _, err := d.Apply(context.Background(), powersync.Principal{UserID: "u1"}, powersync.CrudBatch{
		Batch: []powersync.CrudEntry{{ID: "1", Op: powersync.OpPut, Table: "dynamic_table"}},
	}); err != nil || fallbackSeen != "dynamic_table" {
		t.Fatalf("fallback failed: seen=%q err=%v", fallbackSeen, err)
	}

	// POST /api/v1/_batch executes multiple idempotent queued calls.
	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		Receipts: powersync.NewMemoryReceiptStore(),
	})
	var calls atomic.Int32
	powersync.HandleMethod(rt, "counter.inc", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, _ struct{}) (int32, error) {
			return calls.Add(1), nil
		},
	)
	batchBody := `{"calls":[{"id":"c1","name":"counter.inc","args":{}},{"id":"c1","name":"counter.inc","args":{}},{"id":"c2","name":"counter.inc","args":{}}]}`
	rec := httptest.NewRecorder()
	rt.APIHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/_batch", strings.NewReader(batchBody)))
	if rec.Code != http.StatusOK || calls.Load() != 2 {
		t.Fatalf("_batch failed: code=%d calls=%d body=%s", rec.Code, calls.Load(), rec.Body.String())
	}
}

func TestHS256SecretMinimumLengthEnforced(t *testing.T) {
	t.Parallel()

	validSecret := bytes.Repeat([]byte("a"), powersync.MinHS256SecretBytes)
	signer, err := powersync.NewHS256Signer(validSecret, powersync.SignerConfig{KeyID: "k-valid"})
	if err != nil {
		t.Fatalf("32-byte secret should succeed: %v", err)
	}

	for _, length := range []int{0, 1, 16, 31} {
		short := bytes.Repeat([]byte("x"), length)
		if _, err := powersync.NewHS256Signer(short, powersync.SignerConfig{}); !errors.Is(err, powersync.ErrWeakSigningSecret) {
			t.Fatalf("NewHS256Signer(len=%d): got %v, want ErrWeakSigningSecret", length, err)
		}
		b64Short := base64.RawURLEncoding.EncodeToString(short)
		if _, err := powersync.NewHS256SignerFromBase64URL(b64Short, powersync.SignerConfig{}); !errors.Is(err, powersync.ErrWeakSigningSecret) {
			t.Fatalf("NewHS256SignerFromBase64URL(len=%d): got %v, want ErrWeakSigningSecret", length, err)
		}
		if err := signer.AddVerificationKey("old", short); !errors.Is(err, powersync.ErrWeakSigningSecret) {
			t.Fatalf("AddVerificationKey(len=%d): got %v, want ErrWeakSigningSecret", length, err)
		}
		if err := signer.AddVerificationKeyWithExpiry("old", short, time.Now().Add(time.Hour)); !errors.Is(err, powersync.ErrWeakSigningSecret) {
			t.Fatalf("AddVerificationKeyWithExpiry(len=%d): got %v, want ErrWeakSigningSecret", length, err)
		}
	}

	if _, err := powersync.NewHS256SignerFromBase64URL(base64.RawURLEncoding.EncodeToString(validSecret), powersync.SignerConfig{}); err != nil {
		t.Fatalf("32-byte base64url secret should succeed: %v", err)
	}
}

func TestRetiredVerificationKeyExpiryAudienceAndReservedParams(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	oldSecret := bytes.Repeat([]byte("1"), 32)
	newSecret := bytes.Repeat([]byte("2"), 32)

	oldSigner, err := powersync.NewHS256Signer(oldSecret, powersync.SignerConfig{
		KeyID:    "k-old",
		Audience: []string{"aud-a", "aud-b"},
		Issuer:   "https://issuer.example",
		TTL:      2 * time.Hour,
		Now:      clock,
	})
	if err != nil {
		t.Fatalf("oldSigner: %v", err)
	}
	newSigner, err := powersync.NewHS256Signer(newSecret, powersync.SignerConfig{
		KeyID:    "k-new",
		Audience: []string{"aud-b"},
		Issuer:   "https://issuer.example",
		TTL:      2 * time.Hour,
		Now:      clock,
	})
	if err != nil {
		t.Fatalf("newSigner: %v", err)
	}

	if err := newSigner.AddVerificationKeyWithExpiry("k-old", oldSecret, now.Add(30*time.Minute)); err != nil {
		t.Fatalf("AddVerificationKeyWithExpiry: %v", err)
	}

	// Token minted with old key and reserved claim tampering in WithParameters.
	tok, err := oldSigner.Mint("user_real", powersync.WithParameters(map[string]any{
		"tenant_id": "t_1",
		"sub":       "evil",
		"SUB":       "evil_upper",
		"aud":       "evil_aud",
		"Aud":       "evil_mixed",
		"iss":       "evil_iss",
		"exp":       9999999999,
		"iat":       1,
		"nbf":       1,
		"jti":       "evil_jti",
		" ":         "blank",
	}))
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	// Before expiry: old key verifies and multi-audience array matches "aud-b", reserved claims stripped.
	claims, err := newSigner.Verify(tok.Token)
	if err != nil {
		t.Fatalf("Verify before retired key expiry: %v", err)
	}
	if claims.Subject != "user_real" {
		t.Fatalf("subject overridden: %q", claims.Subject)
	}
	if claims.Parameters["tenant_id"] != "t_1" {
		t.Fatalf("expected tenant_id preserved, got %+v", claims.Parameters)
	}
	for _, forbidden := range []string{"sub", "SUB", "aud", "Aud", "iss", "exp", "iat", "nbf", "jti", " "} {
		if _, leaked := claims.Parameters[forbidden]; leaked {
			t.Fatalf("reserved claim %q leaked into Parameters: %+v", forbidden, claims.Parameters)
		}
	}

	// Missing audience fails closed when verifier requires Audience.
	noAudSigner, err := powersync.NewHS256Signer(newSecret, powersync.SignerConfig{
		KeyID:  "k-new",
		Issuer: "https://issuer.example",
		Now:    clock,
	})
	if err != nil {
		t.Fatalf("noAudSigner: %v", err)
	}
	noAudTok, err := noAudSigner.Mint("user_no_aud")
	if err != nil {
		t.Fatalf("Mint noAud: %v", err)
	}
	if _, err := newSigner.Verify(noAudTok.Token); !errors.Is(err, powersync.ErrInvalidAudience) {
		t.Fatalf("missing aud should fail with ErrInvalidAudience, got %v", err)
	}

	// Advance past retired key expiry (30m) while token itself is still unexpired (2h TTL).
	advance(31 * time.Minute)
	_, err = newSigner.Verify(tok.Token)
	if !errors.Is(err, powersync.ErrKeyExpired) || !errors.Is(err, powersync.ErrUnknownKeyID) {
		t.Fatalf("expected ErrKeyExpired/ErrUnknownKeyID after retired key expiry, got %v", err)
	}

	// RS256 rotated public key also honors expiry in Verify and PublicJWKS.
	priv1, err := powersync.GenerateRS256Key(2048)
	if err != nil {
		t.Fatalf("GenerateRS256Key 1: %v", err)
	}
	priv2, err := powersync.GenerateRS256Key(2048)
	if err != nil {
		t.Fatalf("GenerateRS256Key 2: %v", err)
	}
	rsaOld, _ := powersync.NewRS256Signer(priv1, powersync.SignerConfig{KeyID: "rsa-old", TTL: 2 * time.Hour, Now: clock})
	rsaNew, _ := powersync.NewRS256Signer(priv2, powersync.SignerConfig{KeyID: "rsa-new", TTL: 2 * time.Hour, Now: clock})
	if err := rsaNew.AddPublicKeyWithExpiry("rsa-old", &priv1.PublicKey, clock().Add(15*time.Minute)); err != nil {
		t.Fatalf("AddPublicKeyWithExpiry: %v", err)
	}
	rsaTok, err := rsaOld.Mint("user_rsa")
	if err != nil {
		t.Fatalf("rsaOld.Mint: %v", err)
	}
	if len(rsaNew.PublicJWKS().Keys) != 2 {
		t.Fatalf("expected 2 keys before expiry, got %d", len(rsaNew.PublicJWKS().Keys))
	}
	if _, err := rsaNew.Verify(rsaTok.Token); err != nil {
		t.Fatalf("rsaNew.Verify before expiry: %v", err)
	}
	advance(16 * time.Minute)
	if len(rsaNew.PublicJWKS().Keys) != 1 || rsaNew.PublicJWKS().Keys[0].Kid != "rsa-new" {
		t.Fatalf("expired rotation key should be excluded from PublicJWKS, got %+v", rsaNew.PublicJWKS().Keys)
	}
	if _, err := rsaNew.Verify(rsaTok.Token); !errors.Is(err, powersync.ErrKeyExpired) {
		t.Fatalf("expected ErrKeyExpired for expired RS256 rotation key, got %v", err)
	}
}
