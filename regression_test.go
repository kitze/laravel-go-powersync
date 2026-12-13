package powersync_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	powersync "github.com/kitze/laravel-go-powersync"
)

func TestCustomCRUDDispatcherInheritsRouterTxHookWithoutMutation(t *testing.T) {
	t.Parallel()

	committed := map[string]string{}
	var pending map[string]string
	var postCommitCalls atomic.Int32

	customCRUD := powersync.NewCRUDDispatcher().WithPostCommitHook(func(_ context.Context, _ powersync.Principal, _ powersync.CrudBatch) {
		postCommitCalls.Add(1)
	})
	customCRUD.RegisterOp("items", powersync.OpPut, func(_ context.Context, _ powersync.Principal, e powersync.CrudEntry) error {
		if e.ID == "bad" {
			return powersync.NewAPIError(http.StatusUnprocessableEntity, "bad_item", "cannot save bad item")
		}
		if pending != nil {
			pending[e.ID] = "written"
		} else {
			committed[e.ID] = "written"
		}
		return nil
	})

	var txCount atomic.Int32
	rt := powersync.NewRouter(powersync.RouterConfig{
		CRUD: customCRUD,
		TxHook: func(ctx context.Context, fn func(ctx context.Context) error) error {
			txCount.Add(1)
			pending = make(map[string]string, len(committed))
			for k, v := range committed {
				pending[k] = v
			}
			if err := fn(ctx); err != nil {
				pending = nil
				return err
			}
			committed = pending
			pending = nil
			return nil
		},
	})

	batch := powersync.CrudBatch{
		Batch: []powersync.CrudEntry{
			{ID: "first", Op: powersync.OpPut, Table: "items"},
			{ID: "bad", Op: powersync.OpPut, Table: "items"},
		},
	}
	if _, err := rt.ApplyCrudBatch(context.Background(), powersync.Principal{UserID: "u1"}, batch); err == nil {
		t.Fatal("expected error from failing second op")
	}
	if txCount.Load() != 1 {
		t.Fatalf("expected router TxHook to wrap custom CRUD batch, txCount=%d", txCount.Load())
	}
	if _, ok := committed["first"]; ok {
		t.Fatal("first write leaked despite router TxHook rollback")
	}
	if postCommitCalls.Load() != 0 {
		t.Fatalf("postCommit fired on rolled-back batch: %d", postCommitCalls.Load())
	}

	// Verify supplied customCRUD was NOT mutated with router's TxHook.
	okBatch := powersync.CrudBatch{
		Batch: []powersync.CrudEntry{{ID: "direct", Op: powersync.OpPut, Table: "items"}},
	}
	if _, err := customCRUD.Apply(context.Background(), powersync.Principal{UserID: "u1"}, okBatch); err != nil {
		t.Fatalf("direct customCRUD.Apply: %v", err)
	}
	if txCount.Load() != 1 {
		t.Fatalf("customCRUD should not have been mutated with router TxHook, txCount=%d", txCount.Load())
	}
}

func TestQueuedMutationAPIErrorRollsBackTransaction(t *testing.T) {
	t.Parallel()

	committed := map[string]bool{}
	var pending map[string]bool
	var commitHooks atomic.Int32

	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		Receipts: powersync.NewMemoryReceiptStore(),
		TxHook: func(ctx context.Context, fn func(ctx context.Context) error) error {
			pending = make(map[string]bool, len(committed))
			for k, v := range committed {
				pending[k] = v
			}
			if err := fn(ctx); err != nil {
				pending = nil
				return err
			}
			committed = pending
			pending = nil
			return nil
		},
		OnMethodCommitted: func(_ context.Context, _ powersync.Principal, _ string, _ json.RawMessage) {
			commitHooks.Add(1)
		},
	})

	powersync.HandleMethod(rt, "orders.create", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, in struct {
			ID   string `json:"id"`
			Fail bool   `json:"fail"`
		}) (map[string]string, error) {
			pending[in.ID] = true
			if in.Fail {
				return nil, powersync.NewAPIError(http.StatusUnprocessableEntity, "invalid_order", "validation failed")
			}
			return map[string]string{"id": in.ID}, nil
		},
	)

	// Single queued upload returning 422 APIError after writing must roll back.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(`{"id":"c1","name":"orders.create","args":{"id":"o1","fail":true}}`))
	rt.UploadHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":false`) || !strings.Contains(rec.Body.String(), "invalid_order") {
		t.Fatalf("expected 200 permanent outcome after rollback, got %d %s", rec.Code, rec.Body.String())
	}
	if committed["o1"] {
		t.Fatal("partial transactional write leaked on 422 APIError!")
	}
	if commitHooks.Load() != 0 {
		t.Fatalf("OnMethodCommitted fired after rolled-back 422: %d", commitHooks.Load())
	}

	// _batch where first call writes and second returns 422 must roll back both.
	rec = httptest.NewRecorder()
	batchBody := `{"calls":[{"id":"b1","name":"orders.create","args":{"id":"o2","fail":false}},{"id":"b2","name":"orders.create","args":{"id":"o3","fail":true}}]}`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/_batch", strings.NewReader(batchBody))
	rt.APIHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on rolled-back _batch, got %d %s", rec.Code, rec.Body.String())
	}
	if committed["o2"] || committed["o3"] {
		t.Fatalf("rolled-back _batch writes leaked: %+v", committed)
	}
	if commitHooks.Load() != 0 {
		t.Fatalf("OnMethodCommitted fired on rolled-back _batch: %d", commitHooks.Load())
	}
}

func TestAPICallsReplayUsesReceiptsAndRejectsQueryMethods(t *testing.T) {
	t.Parallel()

	receipts := powersync.NewMemoryReceiptStore()
	var mutExecs, queryExecs, commitNotifs atomic.Int32

	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		Receipts: receipts,
		OnMethodCommitted: func(_ context.Context, _ powersync.Principal, _ string, _ json.RawMessage) {
			commitNotifs.Add(1)
		},
	})

	powersync.HandleMethod(rt, "tasks.add", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, in struct {
			Title string `json:"title"`
		}) (map[string]any, error) {
			return map[string]any{"n": mutExecs.Add(1), "title": in.Title}, nil
		},
	)
	powersync.HandleMethod(rt, "tasks.list", powersync.MethodKindQuery,
		func(_ context.Context, _ powersync.Principal, _ struct{}) ([]string, error) {
			queryExecs.Add(1)
			return []string{"a"}, nil
		},
	)

	// Submit the exact same api_calls CRUD batch twice -> executes once, commits once.
	body := `{"batch":[{"id":"call-100","op":"PUT","table":"api_calls","data":{"name":"tasks.add","args":{"title":"ship"}}}]}`
	for i := range 2 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(body))
		rt.UploadHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d failed: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if mutExecs.Load() != 1 || commitNotifs.Load() != 1 {
		t.Fatalf("expected 1 execution and 1 commit notification, got execs=%d notifs=%d", mutExecs.Load(), commitNotifs.Load())
	}

	// Submitting a query method via api_calls must fail without invoking query or commit hook.
	queryBody := `{"batch":[{"id":"q-1","op":"PUT","table":"api_calls","data":{"name":"tasks.list","args":{}}}]}`
	rec := httptest.NewRecorder()
	rt.UploadHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(queryBody)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 rejecting query via api_calls, got %d %s", rec.Code, rec.Body.String())
	}
	if queryExecs.Load() != 0 || commitNotifs.Load() != 1 {
		t.Fatalf("query should not execute via api_calls: queryExecs=%d commitNotifs=%d", queryExecs.Load(), commitNotifs.Load())
	}

	// Programmatic ApplyCrudBatch with lowercase/padded Op(" put ") must normalize and replay.
	progBatch := powersync.CrudBatch{
		Batch: []powersync.CrudEntry{
			{
				ID:    "call-prog-1",
				Op:    powersync.Op(" put "),
				Table: "api_calls",
				Data:  json.RawMessage(`{"name":"tasks.add","args":{"title":"programmatic"}}`),
			},
		},
	}
	res, err := rt.ApplyCrudBatch(context.Background(), powersync.Principal{UserID: "u1"}, progBatch)
	if err != nil || !res.OK || res.Processed != 1 {
		t.Fatalf("programmatic api_calls failed: res=%+v err=%v", res, err)
	}
	if mutExecs.Load() != 2 {
		t.Fatalf("expected mutExecs=2 after programmatic replay, got %d", mutExecs.Load())
	}
}

func TestMemoryReceiptStoreConcurrentDeliveryAtomicAndRollbackSafe(t *testing.T) {
	t.Parallel()

	receipts := powersync.NewMemoryReceiptStore()
	var execs atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})

	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		Receipts: receipts,
	})
	powersync.HandleMethod(rt, "pay.charge", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, _ struct{}) (int32, error) {
			n := execs.Add(1)
			if n == 1 {
				close(entered)
				<-release
			}
			return n, nil
		},
	)

	payload := `{"id":"same-id","name":"pay.charge","args":{}}`
	responses := make([]string, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		rt.UploadHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(payload)))
		responses[0] = rec.Body.String()
	}()

	<-entered // first request is inside handler
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		rt.UploadHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(payload)))
		responses[1] = rec.Body.String()
	}()

	// Give second goroutine a brief moment to block on the per-ID lock.
	time.Sleep(15 * time.Millisecond)
	close(release)
	wg.Wait()

	if execs.Load() != 1 {
		t.Fatalf("concurrent duplicate delivery executed %d times, want 1", execs.Load())
	}
	if responses[0] != responses[1] || !strings.Contains(responses[0], `"result":1`) {
		t.Fatalf("concurrent responses diverged: %q vs %q", responses[0], responses[1])
	}

	// Rollback safety: later op failure and commit failure must NOT retain in-memory receipt.
	var commitFail atomic.Bool
	var rollbackExecs atomic.Int32
	rbReceipts := powersync.NewMemoryReceiptStore()
	rbRT := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		Receipts: rbReceipts,
		TxHook: func(ctx context.Context, fn func(ctx context.Context) error) error {
			if err := fn(ctx); err != nil {
				return err
			}
			if commitFail.Load() {
				return errors.New("simulated commit failure")
			}
			return nil
		},
	})
	powersync.HandleMethod(rbRT, "step.run", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, in struct {
			Fail bool `json:"fail"`
		}) (int32, error) {
			if in.Fail {
				return 0, errors.New("boom")
			}
			return rollbackExecs.Add(1), nil
		},
	)

	// 1. Later op in _batch fails -> first op receipt must NOT persist.
	rec := httptest.NewRecorder()
	rbRT.APIHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/_batch",
		strings.NewReader(`{"calls":[{"id":"step-1","name":"step.run","args":{}},{"id":"step-2","name":"step.run","args":{"fail":true}}]}`)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on failing batch, got %d", rec.Code)
	}
	if _, found, _ := rbReceipts.Get(context.Background(), "u1:step-1"); found {
		t.Fatal("receipt for rolled-back first call persisted in MemoryReceiptStore")
	}

	// 2. Commit itself fails -> receipt must NOT persist; retry actually executes.
	commitFail.Store(true)
	rec = httptest.NewRecorder()
	rbRT.UploadHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/powersync/upload",
		strings.NewReader(`{"id":"step-1","name":"step.run","args":{}}`)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on commit failure, got %d", rec.Code)
	}
	if _, found, _ := rbReceipts.Get(context.Background(), "u1:step-1"); found {
		t.Fatal("receipt survived commit failure in MemoryReceiptStore")
	}

	commitFail.Store(false)
	before := rollbackExecs.Load()
	rec = httptest.NewRecorder()
	rbRT.UploadHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/powersync/upload",
		strings.NewReader(`{"id":"step-1","name":"step.run","args":{}}`)))
	if rec.Code != http.StatusOK || rollbackExecs.Load() != before+1 {
		t.Fatalf("retry after rollback did not re-execute: code=%d execs=%d before=%d", rec.Code, rollbackExecs.Load(), before)
	}
}

func TestQueuedBatchValidationAndLargeIntegerPrecision(t *testing.T) {
	t.Parallel()

	var execs atomic.Int32
	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		Receipts: powersync.NewMemoryReceiptStore(),
	})
	powersync.HandleMethod(rt, "ids.echo", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, in struct {
			BigID int64 `json:"big_id"`
		}) (map[string]int64, error) {
			execs.Add(1)
			return map[string]int64{"big_id": in.BigID}, nil
		},
	)

	// Invalid _batch payloads must be rejected with 400 and zero executions.
	invalidBodies := []struct {
		name string
		body string
	}{
		{"missing_calls", `{}`},
		{"null_calls", `{"calls":null}`},
		{"blank_id", `{"calls":[{"id":"  ","name":"ids.echo","args":{}}]}`},
		{"blank_name", `{"calls":[{"id":"c1","name":"  ","args":{}}]}`},
		{"second_invalid", `{"calls":[{"id":"c1","name":"ids.echo","args":{}},{"id":"","name":"ids.echo","args":{}}]}`},
	}
	for _, tc := range invalidBodies {
		rec := httptest.NewRecorder()
		rt.APIHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/_batch", strings.NewReader(tc.body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}
	if execs.Load() != 0 {
		t.Fatalf("invalid batch payloads executed handler %d times", execs.Load())
	}

	// Large int64 precision (> 2^53) in replay result AND fingerprint conflict detection.
	req1 := `{"id":"big-1","name":"ids.echo","args":{"big_id":9007199254740993}}`
	rec1 := httptest.NewRecorder()
	rt.UploadHandler().ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(req1)))
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "9007199254740993") {
		t.Fatalf("first big_id response wrong: %d %s", rec1.Code, rec1.Body.String())
	}

	// Replay returns exact same integer (not rounded to 9007199254740992).
	rec2 := httptest.NewRecorder()
	rt.UploadHandler().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(req1)))
	if rec2.Code != http.StatusOK || rec2.Body.String() != rec1.Body.String() {
		t.Fatalf("replayed big_id differed: first=%s replay=%s", rec1.Body.String(), rec2.Body.String())
	}

	// Adjacent 64-bit integer with same receipt ID must trigger receipt_conflict.
	reqConflict := `{"id":"big-1","name":"ids.echo","args":{"big_id":9007199254740992}}`
	rec3 := httptest.NewRecorder()
	rt.UploadHandler().ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "/api/powersync/upload", strings.NewReader(reqConflict)))
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "receipt_conflict") {
		t.Fatalf("expected receipt_conflict for adjacent >2^53 int, got %d %s", rec3.Code, rec3.Body.String())
	}
}

func TestUnserializableResultRollsBackBeforeCommit(t *testing.T) {
	t.Parallel()

	committed := false
	var commitHooks atomic.Int32
	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		TxHook: func(ctx context.Context, fn func(ctx context.Context) error) error {
			localWrite := false
			if err := fn(context.WithValue(ctx, struct{}{}, &localWrite)); err != nil {
				return err
			}
			committed = localWrite
			return nil
		},
		OnMethodCommitted: func(_ context.Context, _ powersync.Principal, _ string, _ json.RawMessage) {
			commitHooks.Add(1)
		},
	})
	powersync.HandleMethod(rt, "bad.nan", powersync.MethodKindMutator,
		func(ctx context.Context, _ powersync.Principal, _ struct{}) (float64, error) {
			if ptr, ok := ctx.Value(struct{}{}).(*bool); ok {
				*ptr = true
			}
			return math.NaN(), nil
		},
	)

	rec := httptest.NewRecorder()
	rt.APIHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/bad.nan", strings.NewReader(`{}`)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on NaN response, got %d %s", rec.Code, rec.Body.String())
	}
	if committed {
		t.Fatal("transaction committed despite unserializable result")
	}
	if commitHooks.Load() != 0 {
		t.Fatalf("OnMethodCommitted fired despite unserializable result: %d", commitHooks.Load())
	}
}

func TestDecodeCrudBatchStrictEnvelopesAndNestedTxID(t *testing.T) {
	t.Parallel()

	// Valid nested tx_id, transaction_id, and entry precedence.
	payload := `{
		"transactions": [
			{"tx_id": 11, "crud": [{"id":"a","op":"PUT","table":"t"}]},
			{"transaction_id": 22, "batch": [
				{"id":"b","op":"PUT","table":"t"},
				{"id":"c","op":"PUT","table":"t","tx_id":99}
			]}
		]
	}`
	batch, err := powersync.DecodeCrudBatch([]byte(payload))
	if err != nil {
		t.Fatalf("DecodeCrudBatch valid nested: %v", err)
	}
	if len(batch.Batch) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(batch.Batch))
	}
	if batch.Batch[0].TransactionID == nil || *batch.Batch[0].TransactionID != 11 {
		t.Fatalf("entry 0 expected tx_id=11, got %v", batch.Batch[0].TransactionID)
	}
	if batch.Batch[1].TransactionID == nil || *batch.Batch[1].TransactionID != 22 {
		t.Fatalf("entry 1 expected transaction_id=22, got %v", batch.Batch[1].TransactionID)
	}
	if batch.Batch[2].TransactionID == nil || *batch.Batch[2].TransactionID != 99 {
		t.Fatalf("entry 2 expected own tx_id=99, got %v", batch.Batch[2].TransactionID)
	}

	// Explicit empty arrays succeed.
	for _, empty := range []string{`{"batch":[]}`, `{"transactions":[]}`, `{"transactions":[{"crud":[]}]}`} {
		b, err := powersync.DecodeCrudBatch([]byte(empty))
		if err != nil || len(b.Batch) != 0 {
			t.Fatalf("empty envelope %s failed: b=%+v err=%v", empty, b, err)
		}
	}

	// Malformed or conflicting envelopes must be rejected.
	badPayloads := []string{
		`{"batch":[],"crud":[{"id":"1","op":"PUT","table":"t"}]}`,
		`{"transactions":[{"crud":[{"id":"1","op":"PUT","table":"t"}]},{"unknown":[]}]}`,
		`{"transactions":[{"crud":[],"batch":[]}]}`,
	}
	for _, bad := range badPayloads {
		if _, err := powersync.DecodeCrudBatch([]byte(bad)); err == nil {
			t.Fatalf("expected error for malformed envelope %s", bad)
		}
	}
}

func TestTransactionRetriesResetAttemptState(t *testing.T) {
	t.Parallel()

	retryHook := func(ctx context.Context, fn func(ctx context.Context) error) error {
		// Simulate first attempt running to completion, then serialization retry.
		if err := fn(ctx); err != nil {
			return err
		}
		return fn(ctx)
	}

	// 1. CRUDDispatcher.Apply
	d := powersync.NewCRUDDispatcher().WithTxHook(retryHook)
	d.RegisterOp("items", powersync.OpPut, func(_ context.Context, _ powersync.Principal, _ powersync.CrudEntry) error {
		return nil
	})
	res, err := d.Apply(context.Background(), powersync.Principal{UserID: "u1"}, powersync.CrudBatch{
		Batch: []powersync.CrudEntry{
			{ID: "1", Op: powersync.OpPut, Table: "items"},
			{ID: "2", Op: powersync.OpPut, Table: "items"},
		},
	})
	if err != nil || res.Processed != 2 {
		t.Fatalf("CRUDDispatcher retry processed=%d want 2, err=%v", res.Processed, err)
	}

	// 2. applyMixedBatch + _batch
	var mixedCommits atomic.Int32
	rt := powersync.NewRouter(powersync.RouterConfig{
		Authenticate: func(_ context.Context, _ *http.Request) (powersync.Principal, bool, error) {
			return powersync.Principal{UserID: "u1"}, true, nil
		},
		Receipts: powersync.NewMemoryReceiptStore(),
		TxHook:   retryHook,
		OnMethodCommitted: func(_ context.Context, _ powersync.Principal, _ string, _ json.RawMessage) {
			mixedCommits.Add(1)
		},
	})
	powersync.HandleMethod(rt, "noop.mut", powersync.MethodKindMutator,
		func(_ context.Context, _ powersync.Principal, _ struct{}) (bool, error) {
			return true, nil
		},
	)

	mixedRes, err := rt.ApplyCrudBatch(context.Background(), powersync.Principal{UserID: "u1"}, powersync.CrudBatch{
		Batch: []powersync.CrudEntry{
			{ID: "m1", Op: powersync.OpPut, Table: "api_calls", Data: json.RawMessage(`{"name":"noop.mut","args":{}}`)},
		},
	})
	if err != nil || mixedRes.Processed != 1 || mixedCommits.Load() != 1 {
		t.Fatalf("mixed retry failed: processed=%d commits=%d err=%v", mixedRes.Processed, mixedCommits.Load(), err)
	}

	rec := httptest.NewRecorder()
	rt.APIHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/_batch",
		strings.NewReader(`{"calls":[{"id":"rb-1","name":"noop.mut","args":{}}]}`)))
	if rec.Code != http.StatusOK || mixedCommits.Load() != 2 {
		t.Fatalf("_batch retry failed: code=%d commits=%d body=%s", rec.Code, mixedCommits.Load(), rec.Body.String())
	}
}

func TestJWTCustomParametersPreserveLargeIntegers(t *testing.T) {
	t.Parallel()

	signer, err := powersync.NewHS256Signer([]byte("0123456789abcdef0123456789abcdef"), powersync.SignerConfig{
		KeyID:    "k1",
		Audience: []string{"ps"},
	})
	if err != nil {
		t.Fatalf("NewHS256Signer: %v", err)
	}

	const bigInt int64 = 9007199254740993
	reply, err := signer.Mint("u1", powersync.WithParameters(map[string]any{
		"org_id": bigInt,
		"nested": map[string]any{"seq": bigInt},
		"ids":    []int64{bigInt, bigInt + 2},
	}))
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	claims, err := signer.Verify(reply.Token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	orgNum, ok := claims.Parameters["org_id"].(json.Number)
	if !ok || orgNum.String() != "9007199254740993" {
		t.Fatalf("org_id precision lost: %#v (%T)", claims.Parameters["org_id"], claims.Parameters["org_id"])
	}
	nested, ok := claims.Parameters["nested"].(map[string]any)
	if !ok || nested["seq"] != json.Number("9007199254740993") {
		t.Fatalf("nested seq precision lost: %#v", claims.Parameters["nested"])
	}
	ids, ok := claims.Parameters["ids"].([]any)
	if !ok || len(ids) != 2 || ids[0] != json.Number("9007199254740993") || ids[1] != json.Number("9007199254740995") {
		t.Fatalf("ids precision lost: %#v", claims.Parameters["ids"])
	}
}
