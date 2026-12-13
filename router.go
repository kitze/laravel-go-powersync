package powersync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
)

const (
	// DefaultMaxBodyBytes caps incoming JSON upload and RPC request bodies (4 MiB).
	DefaultMaxBodyBytes int64 = 4 * 1024 * 1024

	// DefaultWebClientHeader matches Kitze's PowerSync web connector header.
	DefaultWebClientHeader = "X-Zts-Client"
	// DefaultWebClientValue is the header value sent by same-origin web apps.
	DefaultWebClientValue = "web"

	// UserMismatchCode is returned in 409 responses when a client's expected
	// user header disagrees with the authenticated session user.
	UserMismatchCode = "user_mismatch"
)

// DefaultExpectedUserHeaders lists the client headers checked against
// Principal.UserID to prevent cross-tab offline writes from landing in the
// wrong user's account.
var DefaultExpectedUserHeaders = []string{
	"X-PowerSync-Expected-User",
	"X-Expected-User",
	"X-Kanso-Expected-User",
	"X-Zts-User-Id",
}

// Principal identifies the authenticated caller of PowerSync token and upload
// endpoints.
type Principal struct {
	UserID   string
	IsAPIKey bool
	Meta     map[string]any
}

// Authenticator resolves the calling Principal from an HTTP request.
// Return (Principal{}, false, nil) for unauthenticated requests, or a non-nil
// error for unexpected auth backend failures.
type Authenticator func(ctx context.Context, r *http.Request) (Principal, bool, error)

// APIError is a structured HTTP error response understood by PowerSync client
// upload retry policies (400 permanent reject, 401 pause sync, 409 user
// mismatch, 429/5xx transient retry).
type APIError struct {
	Status  int            `json:"-"`
	Code    string         `json:"code,omitempty"`
	Message string         `json:"error"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return fmt.Sprintf("powersync (%d %s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("powersync (%d): %s", e.Status, e.Message)
}

// NewAPIError builds an APIError with an HTTP status code, machine code, and message.
func NewAPIError(status int, code, message string) *APIError {
	return &APIError{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

// WithDetails attaches optional structured metadata to an APIError.
func (e *APIError) WithDetails(details map[string]any) *APIError {
	e.Details = details
	return e
}

// IsSameOriginWebRequest reports whether r carries the custom web-client header
// and a same-origin Sec-Fetch-Site header (blocking cross-site CSRF on cookie
// authenticated endpoints).
func IsSameOriginWebRequest(r *http.Request, headerName, headerValue string) bool {
	if headerName == "" {
		headerName = DefaultWebClientHeader
	}
	if headerValue == "" {
		headerValue = DefaultWebClientValue
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get(headerName)), headerValue) {
		return false
	}
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if site == "same-origin" {
		return true
	}
	// Allow explicit same-origin Origin match when Sec-Fetch-Site is absent
	// (e.g. non-browser test clients or older WebViews).
	if site == "" {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			return true
		}
		if u, err := url.Parse(origin); err == nil && strings.EqualFold(u.Host, r.Host) {
			return true
		}
	}
	return false
}

// ExtractBearerToken extracts the bearer token from the Authorization header.
func ExtractBearerToken(r *http.Request) (string, bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	return tok, tok != ""
}

// TokenMintHook allows an app to enforce per-user sync device limits or inject
// dynamic MintOptions (like token_parameters) before minting a PowerSync JWT.
// Return an *APIError to reject the request with a custom status/payload.
type TokenMintHook func(ctx context.Context, r *http.Request, principal Principal) ([]MintOption, error)

// TokenHandlerConfig configures GET /api/powersync/token.
type TokenHandlerConfig struct {
	Signer       Signer
	Authenticate Authenticator
	BeforeMint   TokenMintHook
	Realm        string
}

// TokenHandler returns an http.Handler for GET /api/powersync/token that
// authenticates the caller and mints a short-lived PowerSync JWT with
// Cache-Control: no-store.
func TokenHandler(cfg TokenHandlerConfig) http.Handler {
	realm := strings.TrimSpace(cfg.Realm)
	if realm == "" {
		realm = "powersync"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
			return
		}
		if cfg.Signer == nil {
			writeJSONError(w, http.StatusInternalServerError, "signer_unconfigured", "powersync signer is not configured", nil)
			return
		}
		if cfg.Authenticate == nil {
			writeUnauthorized(w, realm)
			return
		}
		principal, ok, err := cfg.Authenticate(r.Context(), r)
		if err != nil {
			writeError(w, err)
			return
		}
		if !ok || strings.TrimSpace(principal.UserID) == "" {
			writeUnauthorized(w, realm)
			return
		}
		var opts []MintOption
		if cfg.BeforeMint != nil {
			extra, err := cfg.BeforeMint(r.Context(), r, principal)
			if err != nil {
				writeError(w, err)
				return
			}
			opts = append(opts, extra...)
		}
		reply, err := cfg.Signer.Mint(principal.UserID, opts...)
		if err != nil {
			writeError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, reply)
	})
}

// MethodKind distinguishes mutating RPC methods from read-only query methods.
type MethodKind string

const (
	MethodKindMutator MethodKind = "mutator"
	MethodKindQuery   MethodKind = "query"
)

// MethodFunc executes a named /api/v1/{method} call with raw JSON arguments.
type MethodFunc func(ctx context.Context, principal Principal, args json.RawMessage) (any, error)

// MethodSpec describes a registered /api/v1/{method} endpoint.
type MethodSpec struct {
	Name         string
	Kind         MethodKind
	Description  string
	ExposeAPIKey bool
	InputSchema  map[string]any
	OutputSchema map[string]any
	Handler      MethodFunc
}

// MethodInfo is returned by GET /api/v1 when listing registered methods.
type MethodInfo struct {
	Name         string         `json:"name"`
	Kind         MethodKind     `json:"kind"`
	Description  string         `json:"description,omitempty"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
}

// QueuedCall models a single offline mutation call uploaded from a PowerSync
// client (`{id, name, args}` or an `api_calls` table CRUD entry).
type QueuedCall struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

// CallOutcome is returned for idempotent queued mutation uploads.
type CallOutcome struct {
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
	Code   string `json:"code,omitempty"`
}

// MutationReceipt records an already-applied queued mutation so network retries
// are strictly idempotent.
type MutationReceipt struct {
	ID          string          `json:"id"`
	OwnerID     string          `json:"owner_id"`
	Fingerprint string          `json:"fingerprint"`
	Outcome     json.RawMessage `json:"outcome"`
}

// ReceiptStore persists idempotency receipts for replayed offline calls.
// Implementations backed by PostgreSQL should run Get/Put inside the same
// database transaction (with pg_advisory_xact_lock on receiptID) via TxHook.
type ReceiptStore interface {
	Get(ctx context.Context, receiptID string) (*MutationReceipt, bool, error)
	Put(ctx context.Context, receipt MutationReceipt) error
}

// MemoryReceiptStore is a concurrency-safe in-memory ReceiptStore for tests
// and single-instance deployments.
type MemoryReceiptStore struct {
	mu       sync.RWMutex
	receipts map[string]MutationReceipt

	lockMu   sync.Mutex
	keyLocks map[string]*receiptKeyLock
}

type receiptKeyLock struct {
	ch   chan struct{}
	refs int
}

// NewMemoryReceiptStore returns a new MemoryReceiptStore.
func NewMemoryReceiptStore() *MemoryReceiptStore {
	return &MemoryReceiptStore{
		receipts: make(map[string]MutationReceipt),
		keyLocks: make(map[string]*receiptKeyLock),
	}
}

func (s *MemoryReceiptStore) Get(_ context.Context, receiptID string) (*MutationReceipt, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.receipts[receiptID]
	if !ok {
		return nil, false, nil
	}
	cp := r
	cp.Outcome = append([]byte(nil), r.Outcome...)
	return &cp, true, nil
}

func (s *MemoryReceiptStore) Put(_ context.Context, receipt MutationReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.receipts == nil {
		s.receipts = make(map[string]MutationReceipt)
	}
	cp := receipt
	cp.Outcome = append([]byte(nil), receipt.Outcome...)
	s.receipts[receipt.ID] = cp
	return nil
}

func (s *MemoryReceiptStore) commitStaged(staged map[string]MutationReceipt) {
	if len(staged) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.receipts == nil {
		s.receipts = make(map[string]MutationReceipt)
	}
	for id, receipt := range staged {
		cp := receipt
		cp.Outcome = append([]byte(nil), receipt.Outcome...)
		s.receipts[id] = cp
	}
}

func (s *MemoryReceiptStore) lockIDs(ctx context.Context, ids []string) (func(), error) {
	if len(ids) == 0 {
		return func() {}, nil
	}
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != "" {
			unique = append(unique, id)
		}
	}
	if len(unique) == 0 {
		return func() {}, nil
	}
	sort.Strings(unique)
	dedup := unique[:0]
	for _, id := range unique {
		if len(dedup) == 0 || dedup[len(dedup)-1] != id {
			dedup = append(dedup, id)
		}
	}

	acquired := make([]string, 0, len(dedup))
	for _, id := range dedup {
		if err := s.lockOne(ctx, id); err != nil {
			for i := len(acquired) - 1; i >= 0; i-- {
				s.unlockOne(acquired[i])
			}
			return nil, err
		}
		acquired = append(acquired, id)
	}
	return func() {
		for i := len(acquired) - 1; i >= 0; i-- {
			s.unlockOne(acquired[i])
		}
	}, nil
}

func (s *MemoryReceiptStore) lockOne(ctx context.Context, id string) error {
	s.lockMu.Lock()
	if s.keyLocks == nil {
		s.keyLocks = make(map[string]*receiptKeyLock)
	}
	entry, ok := s.keyLocks[id]
	if !ok {
		entry = &receiptKeyLock{ch: make(chan struct{}, 1)}
		s.keyLocks[id] = entry
	}
	entry.refs++
	s.lockMu.Unlock()

	select {
	case entry.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		s.lockMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(s.keyLocks, id)
		}
		s.lockMu.Unlock()
		return ctx.Err()
	}
}

func (s *MemoryReceiptStore) unlockOne(id string) {
	s.lockMu.Lock()
	entry := s.keyLocks[id]
	s.lockMu.Unlock()
	if entry == nil {
		return
	}
	<-entry.ch
	s.lockMu.Lock()
	entry.refs--
	if entry.refs == 0 {
		delete(s.keyLocks, id)
	}
	s.lockMu.Unlock()
}

type stagedReceiptStore struct {
	base   *MemoryReceiptStore
	staged map[string]MutationReceipt
}

func (s *stagedReceiptStore) Get(ctx context.Context, receiptID string) (*MutationReceipt, bool, error) {
	if r, ok := s.staged[receiptID]; ok {
		cp := r
		cp.Outcome = append([]byte(nil), r.Outcome...)
		return &cp, true, nil
	}
	return s.base.Get(ctx, receiptID)
}

func (s *stagedReceiptStore) Put(_ context.Context, receipt MutationReceipt) error {
	cp := receipt
	cp.Outcome = append([]byte(nil), receipt.Outcome...)
	s.staged[receipt.ID] = cp
	return nil
}

type permanentCallError struct {
	outcome CallOutcome
	apiErr  *APIError
}

func (e *permanentCallError) Error() string {
	return e.apiErr.Error()
}

func (e *permanentCallError) Unwrap() error {
	return e.apiErr
}

// RouterConfig configures a write-batch & /api/v1/{method} Router.
type RouterConfig struct {
	Authenticate        Authenticator
	CRUD                *CRUDDispatcher
	Receipts            ReceiptStore
	TxHook              TxHook
	OnMethodCommitted   func(ctx context.Context, principal Principal, method string, args json.RawMessage)
	ExpectedUserHeaders []string
	MaxBodyBytes        int64
	Realm               string
	APIPrefix           string
}

// Router serves:
//   - GET  /api/v1                (method discovery index)
//   - POST /api/v1/{method}       (single method call / write replay)
//   - POST /api/v1/_batch         (multi-call replay batch)
//   - POST /api/powersync/upload  (idempotent queued mutation OR raw CRUD PUT/PATCH/DELETE batch)
type Router struct {
	cfg     RouterConfig
	mu      sync.RWMutex
	methods map[string]MethodSpec
	crud    *CRUDDispatcher
}

// NewRouter creates a PowerSync write-batch and method replay Router.
func NewRouter(cfg RouterConfig) *Router {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if len(cfg.ExpectedUserHeaders) == 0 {
		cfg.ExpectedUserHeaders = append([]string(nil), DefaultExpectedUserHeaders...)
	}
	if strings.TrimSpace(cfg.Realm) == "" {
		cfg.Realm = "powersync"
	}
	if strings.TrimSpace(cfg.APIPrefix) == "" {
		cfg.APIPrefix = "/api/v1"
	}
	cfg.APIPrefix = "/" + strings.Trim(cfg.APIPrefix, "/")
	crud := cfg.CRUD
	if crud == nil {
		crud = NewCRUDDispatcher()
		if cfg.TxHook != nil {
			crud.WithTxHook(cfg.TxHook)
		}
	}
	return &Router{
		cfg:     cfg,
		methods: make(map[string]MethodSpec),
		crud:    crud,
	}
}

// CRUD returns the underlying CRUDDispatcher for registering table PUT/PATCH/DELETE handlers.
func (rt *Router) CRUD() *CRUDDispatcher {
	return rt.crud
}

// RegisterMethod registers a /api/v1/{method} handler.
func (rt *Router) RegisterMethod(spec MethodSpec) {
	name := strings.TrimSpace(spec.Name)
	if name == "" || spec.Handler == nil {
		return
	}
	if spec.Kind == "" {
		spec.Kind = MethodKindMutator
	}
	spec.Name = name
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.methods[name] = spec
}

// HandleMethod registers a strongly typed /api/v1/{method} handler whose JSON
// input is decoded into In and whose return value Out is encoded as JSON.
func HandleMethod[In any, Out any](
	rt *Router,
	name string,
	kind MethodKind,
	fn func(ctx context.Context, principal Principal, in In) (Out, error),
	opts ...func(*MethodSpec),
) {
	spec := MethodSpec{
		Name:         name,
		Kind:         kind,
		ExposeAPIKey: true,
		Handler: func(ctx context.Context, principal Principal, raw json.RawMessage) (any, error) {
			var in In
			trimmed := strings.TrimSpace(string(raw))
			if trimmed != "" && trimmed != "null" {
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, NewAPIError(http.StatusBadRequest, "invalid_input", fmt.Sprintf("invalid input for %s: %v", name, err))
				}
			}
			return fn(ctx, principal, in)
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&spec)
		}
	}
	rt.RegisterMethod(spec)
}

// ListMethods returns sorted method metadata (filtered by apiKey when true).
func (rt *Router) ListMethods(apiKeyOnly bool) []MethodInfo {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	names := make([]string, 0, len(rt.methods))
	for name, spec := range rt.methods {
		if apiKeyOnly && !spec.ExposeAPIKey {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]MethodInfo, 0, len(names))
	for _, name := range names {
		spec := rt.methods[name]
		out = append(out, MethodInfo{
			Name:         spec.Name,
			Kind:         spec.Kind,
			Description:  spec.Description,
			InputSchema:  spec.InputSchema,
			OutputSchema: spec.OutputSchema,
		})
	}
	return out
}

// APIHandler returns an http.Handler serving GET {prefix} and POST {prefix}/{method}.
func (rt *Router) APIHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, rt.cfg.APIPrefix)
		rel = strings.Trim(rel, "/")
		if rel == "" {
			rt.serveMethodIndex(w, r)
			return
		}
		if rel == "_batch" {
			rt.serveQueuedBatch(w, r)
			return
		}
		rt.ServeMethod(w, r, rel)
	})
}

// ServeMethod handles a single POST /api/v1/{method} invocation.
func (rt *Router) ServeMethod(w http.ResponseWriter, r *http.Request, methodName string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
		return
	}
	principal, ok := rt.authenticateAndGuardUser(w, r)
	if !ok {
		return
	}
	spec, exists := rt.getMethod(methodName)
	if !exists {
		writeJSONError(w, http.StatusNotFound, "unknown_method", fmt.Sprintf("unknown method: %s", methodName), nil)
		return
	}
	if principal.IsAPIKey && !spec.ExposeAPIKey {
		writeJSONError(w, http.StatusForbidden, "method_forbidden", fmt.Sprintf("%s is not available to API keys", methodName), nil)
		return
	}
	args, err := readJSONArgs(r, rt.cfg.MaxBodyBytes)
	if err != nil {
		writeError(w, err)
		return
	}

	var encoded []byte
	exec := func(txCtx context.Context) error {
		encoded = nil
		result, callErr := spec.Handler(txCtx, principal, args)
		if callErr != nil {
			return callErr
		}
		var marshalErr error
		encoded, marshalErr = json.Marshal(result)
		if marshalErr != nil {
			return fmt.Errorf("powersync: encode method result: %w", marshalErr)
		}
		return nil
	}
	if rt.cfg.TxHook != nil && spec.Kind == MethodKindMutator {
		err = rt.cfg.TxHook(r.Context(), exec)
	} else {
		err = exec(r.Context())
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if rt.cfg.OnMethodCommitted != nil && spec.Kind == MethodKindMutator {
		rt.cfg.OnMethodCommitted(r.Context(), principal, spec.Name, args)
	}
	writeRawJSON(w, http.StatusOK, encoded)
}

// UploadHandler returns an http.Handler for POST /api/powersync/upload.
// It transparently handles BOTH:
//  1. Idempotent queued method replay (`{"id":"...","name":"todos.create","args":{...}}`)
//     matching PowerSync `api_calls` connector uploads with receipt deduplication.
//  2. Raw PowerSync CRUD write batches (`{"batch":[...]}` / `{"crud":[...]}` / `[...]`)
//     dispatched through CRUDDispatcher (and forwarding `api_calls` PUT rows to
//     registered methods automatically if no explicit `api_calls` table handler is set).
func (rt *Router) UploadHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
			return
		}
		principal, ok := rt.authenticateAndGuardUser(w, r)
		if !ok {
			return
		}
		body, err := readBoundedBody(r, rt.cfg.MaxBodyBytes)
		if err != nil {
			writeError(w, err)
			return
		}
		if len(strings.TrimSpace(string(body))) == 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid_json", "empty request body", nil)
			return
		}

		// Detect single queued call shape: {"id": "...", "name": "...", "args": {...}}.
		if isSingleQueuedCall(body) {
			rt.serveIdempotentCall(w, r, principal, body)
			return
		}

		// Otherwise decode as a PowerSync CRUD write batch.
		batch, err := DecodeCrudBatch(body)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_upload", err.Error(), nil)
			return
		}
		res, err := rt.ApplyCrudBatch(r.Context(), principal, batch)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
}

// ApplyCrudBatch dispatches a CrudBatch through CRUDDispatcher. If an entry
// targets table "api_calls" with OpPut and no custom "api_calls" table handler
// is registered, it automatically replays the embedded {name, args} call
// against the method router inside the same transaction.
func (rt *Router) ApplyCrudBatch(ctx context.Context, principal Principal, batch CrudBatch) (BatchResult, error) {
	rt.crud.mu.RLock()
	_, hasCustomAPICalls := rt.crud.tables["api_calls"]
	rt.crud.mu.RUnlock()

	if !hasCustomAPICalls && batchHasAPICalls(batch) {
		return rt.applyMixedBatch(ctx, principal, batch)
	}
	return rt.crud.applyWithFallbackTxHook(ctx, principal, batch, rt.cfg.TxHook)
}

func (rt *Router) applyMixedBatch(ctx context.Context, principal Principal, batch CrudBatch) (BatchResult, error) {
	rt.crud.mu.RLock()
	maxSize := rt.crud.maxBatchSize
	txHook := rt.crud.txHook
	postCommit := rt.crud.onCommitted
	rt.crud.mu.RUnlock()
	if txHook == nil {
		txHook = rt.cfg.TxHook
	}
	if maxSize > 0 && len(batch.Batch) > maxSize {
		return BatchResult{}, NewAPIError(http.StatusRequestEntityTooLarge, "batch_too_large", fmt.Sprintf("crud batch exceeds max size %d", maxSize))
	}

	memStore, isMemStore := rt.cfg.Receipts.(*MemoryReceiptStore)
	if isMemStore {
		var receiptIDs []string
		for _, entry := range batch.Batch {
			if isAPICallEntry(entry) {
				if id := strings.TrimSpace(entry.ID); id != "" {
					receiptIDs = append(receiptIDs, principal.UserID+":"+id)
				}
			}
		}
		unlock, err := memStore.lockIDs(ctx, receiptIDs)
		if err != nil {
			return BatchResult{}, err
		}
		defer unlock()
	}

	processed := 0
	var committedCalls []QueuedCall
	var staged *stagedReceiptStore
	run := func(txCtx context.Context) error {
		processed = 0
		committedCalls = committedCalls[:0]
		store := rt.cfg.Receipts
		if isMemStore {
			staged = &stagedReceiptStore{
				base:   memStore,
				staged: make(map[string]MutationReceipt),
			}
			store = staged
		}
		for idx, entry := range batch.Batch {
			if isAPICallEntry(entry) {
				call, err := parseAPICallEntry(entry)
				if err != nil {
					return NewAPIError(http.StatusBadRequest, "invalid_api_call", err.Error())
				}
				outcome, didCommit, err := rt.executeIdempotentInTx(txCtx, store, principal, call)
				if err != nil {
					var apiErr *APIError
					if errors.As(err, &apiErr) {
						return apiErr
					}
					return err
				}
				if !outcome.OK {
					return outcomeToAPIError(outcome)
				}
				if didCommit {
					committedCalls = append(committedCalls, call)
				}
				processed++
				continue
			}
			if err := rt.crud.dispatchOne(txCtx, principal, entry); err != nil {
				var apiErr *APIError
				if errors.As(err, &apiErr) {
					return apiErr
				}
				return fmt.Errorf("powersync: crud op[%d] %s %s(%s): %w", idx, entry.Op, entry.Table, entry.ID, err)
			}
			processed++
		}
		return nil
	}

	var err error
	if txHook != nil {
		err = txHook(ctx, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return BatchResult{}, err
	}
	if isMemStore && staged != nil {
		memStore.commitStaged(staged.staged)
	}
	if postCommit != nil {
		postCommit(ctx, principal, batch)
	}
	if rt.cfg.OnMethodCommitted != nil {
		for _, c := range committedCalls {
			rt.cfg.OnMethodCommitted(ctx, principal, c.Name, c.Args)
		}
	}
	return BatchResult{
		OK:        true,
		Processed: processed,
		TxID:      batch.TransactionID,
	}, nil
}

func (rt *Router) serveMethodIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
		return
	}
	principal, ok := rt.authenticateAndGuardUser(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, rt.ListMethods(principal.IsAPIKey))
}

func (rt *Router) serveQueuedBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", nil)
		return
	}
	principal, ok := rt.authenticateAndGuardUser(w, r)
	if !ok {
		return
	}
	body, err := readBoundedBody(r, rt.cfg.MaxBodyBytes)
	if err != nil {
		writeError(w, err)
		return
	}
	var env struct {
		Calls []QueuedCall `json:"calls"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", "invalid batch payload", nil)
		return
	}
	if env.Calls == nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_batch", "calls is required", nil)
		return
	}
	for i := range env.Calls {
		call := &env.Calls[i]
		call.ID = strings.TrimSpace(call.ID)
		call.Name = strings.TrimSpace(call.Name)
		if call.ID == "" || call.Name == "" {
			writeJSONError(w, http.StatusBadRequest, "invalid_call", fmt.Sprintf("call[%d] requires id and name", i), nil)
			return
		}
	}

	memStore, isMemStore := rt.cfg.Receipts.(*MemoryReceiptStore)
	if isMemStore {
		receiptIDs := make([]string, 0, len(env.Calls))
		for _, call := range env.Calls {
			receiptIDs = append(receiptIDs, principal.UserID+":"+call.ID)
		}
		unlock, lockErr := memStore.lockIDs(r.Context(), receiptIDs)
		if lockErr != nil {
			writeError(w, lockErr)
			return
		}
		defer unlock()
	}

	var outcomes []CallOutcome
	var committed []QueuedCall
	var encoded []byte
	var staged *stagedReceiptStore

	run := func(txCtx context.Context) error {
		outcomes = make([]CallOutcome, len(env.Calls))
		committed = committed[:0]
		encoded = nil
		store := rt.cfg.Receipts
		if isMemStore {
			staged = &stagedReceiptStore{
				base:   memStore,
				staged: make(map[string]MutationReceipt),
			}
			store = staged
		}
		for i, call := range env.Calls {
			outcome, didCommit, callErr := rt.executeIdempotentInTx(txCtx, store, principal, call)
			if callErr != nil {
				return callErr
			}
			outcomes[i] = outcome
			if didCommit {
				committed = append(committed, call)
			}
		}
		var marshalErr error
		encoded, marshalErr = json.Marshal(map[string]any{"outcomes": outcomes})
		if marshalErr != nil {
			return fmt.Errorf("powersync: encode batch outcomes: %w", marshalErr)
		}
		return nil
	}

	if rt.cfg.TxHook != nil {
		err = rt.cfg.TxHook(r.Context(), run)
	} else {
		err = run(r.Context())
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if isMemStore && staged != nil {
		memStore.commitStaged(staged.staged)
	}
	if rt.cfg.OnMethodCommitted != nil {
		for _, c := range committed {
			rt.cfg.OnMethodCommitted(r.Context(), principal, c.Name, c.Args)
		}
	}
	writeRawJSON(w, http.StatusOK, encoded)
}

func (rt *Router) serveIdempotentCall(w http.ResponseWriter, r *http.Request, principal Principal, body []byte) {
	var call QueuedCall
	if err := json.Unmarshal(body, &call); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_upload", "upload requires non-empty id and name", nil)
		return
	}
	call.ID = strings.TrimSpace(call.ID)
	call.Name = strings.TrimSpace(call.Name)
	if call.ID == "" || call.Name == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_upload", "upload requires non-empty id and name", nil)
		return
	}

	memStore, isMemStore := rt.cfg.Receipts.(*MemoryReceiptStore)
	if isMemStore {
		unlock, lockErr := memStore.lockIDs(r.Context(), []string{principal.UserID + ":" + call.ID})
		if lockErr != nil {
			writeError(w, lockErr)
			return
		}
		defer unlock()
	}

	var outcome CallOutcome
	var didCommit bool
	var encoded []byte
	var staged *stagedReceiptStore
	run := func(txCtx context.Context) error {
		outcome = CallOutcome{}
		didCommit = false
		encoded = nil
		store := rt.cfg.Receipts
		if isMemStore {
			staged = &stagedReceiptStore{
				base:   memStore,
				staged: make(map[string]MutationReceipt),
			}
			store = staged
		}
		var err error
		outcome, didCommit, err = rt.executeIdempotentInTx(txCtx, store, principal, call)
		if err != nil {
			return err
		}
		encoded, err = json.Marshal(map[string]any{"outcome": outcome})
		if err != nil {
			return fmt.Errorf("powersync: encode call outcome: %w", err)
		}
		return nil
	}
	var err error
	if rt.cfg.TxHook != nil {
		err = rt.cfg.TxHook(r.Context(), run)
	} else {
		err = run(r.Context())
	}
	if err != nil {
		var permErr *permanentCallError
		if errors.As(err, &permErr) {
			writeJSON(w, http.StatusOK, map[string]any{"outcome": permErr.outcome})
			return
		}
		writeError(w, err)
		return
	}
	if isMemStore && staged != nil {
		memStore.commitStaged(staged.staged)
	}
	if didCommit && rt.cfg.OnMethodCommitted != nil {
		rt.cfg.OnMethodCommitted(r.Context(), principal, call.Name, call.Args)
	}
	writeRawJSON(w, http.StatusOK, encoded)
}

func (rt *Router) executeIdempotentInTx(ctx context.Context, store ReceiptStore, principal Principal, call QueuedCall) (CallOutcome, bool, error) {
	spec, exists := rt.getMethod(call.Name)
	if !exists || spec.Kind != MethodKindMutator {
		return CallOutcome{
			OK:    false,
			Code:  "unknown_method",
			Error: "Upload requires a registered mutation",
		}, false, nil
	}
	if principal.IsAPIKey && !spec.ExposeAPIKey {
		return CallOutcome{
			OK:    false,
			Code:  "method_forbidden",
			Error: fmt.Sprintf("%s is not available to API keys", call.Name),
		}, false, nil
	}
	args := normalizeJSONArgs(call.Args)
	fp := fingerprintCall(call.Name, args)
	receiptID := principal.UserID + ":" + call.ID

	if store != nil && call.ID != "" {
		existing, found, err := store.Get(ctx, receiptID)
		if err != nil {
			return CallOutcome{}, false, err
		}
		if found {
			if existing.Fingerprint != fp {
				return CallOutcome{
					OK:    false,
					Code:  "receipt_conflict",
					Error: "Upload id was reused with different arguments",
				}, false, nil
			}
			var saved CallOutcome
			dec := json.NewDecoder(bytes.NewReader(existing.Outcome))
			dec.UseNumber()
			if err := dec.Decode(&saved); err != nil {
				return CallOutcome{}, false, fmt.Errorf("powersync: decode stored receipt: %w", err)
			}
			return saved, false, nil
		}
	}

	res, err := spec.Handler(ctx, principal, args)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != http.StatusTooManyRequests {
			return CallOutcome{}, false, &permanentCallError{
				outcome: CallOutcome{OK: false, Code: apiErr.Code, Error: apiErr.Message},
				apiErr:  apiErr,
			}
		}
		return CallOutcome{}, false, err
	}

	outcome := CallOutcome{OK: true, Result: res}
	encoded, err := json.Marshal(outcome)
	if err != nil {
		return CallOutcome{}, false, fmt.Errorf("powersync: encode call outcome: %w", err)
	}

	if store != nil && call.ID != "" {
		if err := store.Put(ctx, MutationReceipt{
			ID:          receiptID,
			OwnerID:     principal.UserID,
			Fingerprint: fp,
			Outcome:     encoded,
		}); err != nil {
			return CallOutcome{}, false, err
		}
	}
	return outcome, true, nil
}

func outcomeToAPIError(outcome CallOutcome) *APIError {
	status := http.StatusBadRequest
	switch outcome.Code {
	case "unknown_method":
		status = http.StatusNotFound
	case "method_forbidden":
		status = http.StatusForbidden
	case "receipt_conflict":
		status = http.StatusConflict
	}
	return NewAPIError(status, outcome.Code, outcome.Error)
}

func (rt *Router) authenticateAndGuardUser(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	if rt.cfg.Authenticate == nil {
		writeUnauthorized(w, rt.cfg.Realm)
		return Principal{}, false
	}
	principal, ok, err := rt.cfg.Authenticate(r.Context(), r)
	if err != nil {
		writeError(w, err)
		return Principal{}, false
	}
	if !ok || strings.TrimSpace(principal.UserID) == "" {
		writeUnauthorized(w, rt.cfg.Realm)
		return Principal{}, false
	}
	for _, hdr := range rt.cfg.ExpectedUserHeaders {
		if expected := strings.TrimSpace(r.Header.Get(hdr)); expected != "" && expected != principal.UserID {
			writeJSONError(
				w,
				http.StatusConflict,
				UserMismatchCode,
				"signed in as a different user",
				map[string]any{"code": UserMismatchCode},
			)
			return Principal{}, false
		}
	}
	return principal, true
}

func (rt *Router) getMethod(name string) (MethodSpec, bool) {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	spec, ok := rt.methods[name]
	return spec, ok
}

func isAPICallEntry(e CrudEntry) bool {
	if strings.TrimSpace(e.Table) != "api_calls" {
		return false
	}
	op, err := ParseOp(string(e.Op))
	return err == nil && op == OpPut
}

func batchHasAPICalls(batch CrudBatch) bool {
	for _, e := range batch.Batch {
		if isAPICallEntry(e) {
			return true
		}
	}
	return false
}

func parseAPICallEntry(entry CrudEntry) (QueuedCall, error) {
	var wire struct {
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	}
	if err := entry.DecodeData(&wire); err != nil {
		return QueuedCall{}, fmt.Errorf("invalid api_calls opData: %w", err)
	}
	wire.Name = strings.TrimSpace(wire.Name)
	if wire.Name == "" {
		return QueuedCall{}, errors.New("api_calls entry missing name")
	}
	// PowerSync SQLite stores args as a JSON-encoded string column in api_calls.
	args := wire.Args
	var asString string
	if len(args) > 0 && json.Unmarshal(args, &asString) == nil {
		if strings.TrimSpace(asString) == "" {
			args = json.RawMessage("{}")
		} else if json.Valid([]byte(asString)) {
			args = json.RawMessage(asString)
		} else {
			return QueuedCall{}, errors.New("api_calls args string is not valid json")
		}
	}
	return QueuedCall{
		ID:   strings.TrimSpace(entry.ID),
		Name: wire.Name,
		Args: normalizeJSONArgs(args),
	}, nil
}

func isSingleQueuedCall(body []byte) bool {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(body, &probe); err != nil {
		return false
	}
	_, hasID := probe["id"]
	_, hasName := probe["name"]
	_, hasBatch := probe["batch"]
	_, hasCrud := probe["crud"]
	_, hasOps := probe["ops"]
	_, hasTxs := probe["transactions"]
	return hasID && hasName && !hasBatch && !hasCrud && !hasOps && !hasTxs
}

func normalizeJSONArgs(raw json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return json.RawMessage("{}")
	}
	return raw
}

func fingerprintCall(name string, args json.RawMessage) string {
	var canonical any
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	if err := dec.Decode(&canonical); err != nil {
		canonical = string(args)
	}
	payload, _ := json.Marshal(struct {
		Name string `json:"name"`
		Args any    `json:"args"`
	}{Name: name, Args: canonical})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func readBoundedBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	lr := io.LimitReader(r.Body, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, NewAPIError(http.StatusBadRequest, "body_read_error", "failed to read request body")
	}
	if int64(len(data)) > limit {
		return nil, NewAPIError(http.StatusRequestEntityTooLarge, "payload_too_large", fmt.Sprintf("request body exceeds %d bytes", limit))
	}
	return data, nil
}

func readJSONArgs(r *http.Request, limit int64) (json.RawMessage, error) {
	data, err := readBoundedBody(r, limit)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return json.RawMessage("{}"), nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return nil, NewAPIError(http.StatusBadRequest, "invalid_json", "request body must be a JSON object")
	}
	return json.RawMessage(trimmed), nil
}

func writeUnauthorized(w http.ResponseWriter, realm string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s"`, realm))
	writeJSONError(w, http.StatusUnauthorized, "unauthorized", "unauthorized", nil)
}

func writeError(w http.ResponseWriter, err error) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		status := apiErr.Status
		if status <= 0 {
			status = http.StatusInternalServerError
		}
		writeJSONError(w, status, apiErr.Code, apiErr.Message, apiErr.Details)
		return
	}
	writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error(), nil)
}

func writeJSONError(w http.ResponseWriter, status int, code, message string, details map[string]any) {
	payload := map[string]any{
		"error": message,
	}
	if code != "" {
		payload["code"] = code
	}
	if len(details) > 0 {
		payload["details"] = details
	}
	writeJSON(w, status, payload)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(w, `{"error":"json encode error"}`, http.StatusInternalServerError)
		return
	}
	writeRawJSON(w, status, body)
}

func writeRawJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
