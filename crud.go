package powersync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Op is a PowerSync client CRUD operation type.
type Op string

const (
	// OpPut inserts or replaces a row (PowerSync UpdateType.PUT).
	OpPut Op = "PUT"
	// OpPatch partially updates a row (PowerSync UpdateType.PATCH).
	OpPatch Op = "PATCH"
	// OpDelete deletes a row by ID (PowerSync UpdateType.DELETE).
	OpDelete Op = "DELETE"
)

// ParseOp normalizes and validates a PowerSync CRUD operation string.
func ParseOp(raw string) (Op, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "PUT":
		return OpPut, nil
	case "PATCH":
		return OpPatch, nil
	case "DELETE":
		return OpDelete, nil
	default:
		return "", fmt.Errorf("powersync: unsupported crud op %q", raw)
	}
}

// CrudEntry models a single operation emitted by PowerSync's local SQLite
// `ps_crud` queue across web, Swift, Kotlin, Expo, and Flutter SDKs.
//
// SDKs serialize slightly different field aliases (`table` vs `type`, `data` vs
// `opData`, `transaction_id` vs `tx_id`); CrudEntry accepts all of them
// transparently during JSON unmarshaling.
type CrudEntry struct {
	ID            string          `json:"id"`
	Op            Op              `json:"op"`
	Table         string          `json:"table"`
	Data          json.RawMessage `json:"data,omitempty"`
	TransactionID *int64          `json:"transaction_id,omitempty"`
	ClientID      *int64          `json:"client_id,omitempty"`
	Metadata      json.RawMessage `json:"metadata,omitempty"`
}

func (e *CrudEntry) UnmarshalJSON(raw []byte) error {
	var wire struct {
		ID            string          `json:"id"`
		Op            string          `json:"op"`
		Table         string          `json:"table"`
		Type          string          `json:"type"`
		Data          json.RawMessage `json:"data"`
		OpData        json.RawMessage `json:"opData"`
		TransactionID *int64          `json:"transaction_id"`
		TxID          *int64          `json:"tx_id"`
		ClientID      *int64          `json:"client_id"`
		Metadata      json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	op, err := ParseOp(wire.Op)
	if err != nil {
		return err
	}
	table := strings.TrimSpace(wire.Table)
	if table == "" {
		table = strings.TrimSpace(wire.Type)
	}
	if table == "" {
		return errors.New("powersync: crud entry missing table/type")
	}
	data := wire.Data
	if len(data) == 0 {
		data = wire.OpData
	}
	txID := wire.TransactionID
	if txID == nil {
		txID = wire.TxID
	}
	*e = CrudEntry{
		ID:            strings.TrimSpace(wire.ID),
		Op:            op,
		Table:         table,
		Data:          data,
		TransactionID: txID,
		ClientID:      wire.ClientID,
		Metadata:      wire.Metadata,
	}
	return nil
}

// DecodeData unmarshals entry.Data into dst. When entry.Data is empty or null,
// DecodeData is a no-op and returns nil.
func (e CrudEntry) DecodeData(dst any) error {
	trimmed := strings.TrimSpace(string(e.Data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.Unmarshal(e.Data, dst)
}

// CrudBatch is a batch of CRUD entries uploaded from a PowerSync client.
type CrudBatch struct {
	TransactionID *int64      `json:"transaction_id,omitempty"`
	Batch         []CrudEntry `json:"batch"`
}

// DecodeCrudBatch parses a client upload body supporting all common PowerSync
// client shapes:
//   - {"batch": [...]}
//   - {"crud": [...]}
//   - {"ops": [...]}
//   - {"transactions": [{"crud": [...]}, ...]}
//   - bare JSON array [...]
func DecodeCrudBatch(body []byte) (CrudBatch, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return CrudBatch{}, errors.New("powersync: empty crud batch body")
	}
	if strings.HasPrefix(trimmed, "[") {
		var entries []CrudEntry
		if err := json.Unmarshal(body, &entries); err != nil {
			return CrudBatch{}, fmt.Errorf("powersync: decode crud array: %w", err)
		}
		return CrudBatch{Batch: entries}, nil
	}
	var env struct {
		TransactionID *int64      `json:"transaction_id"`
		TxID          *int64      `json:"tx_id"`
		Batch         []CrudEntry `json:"batch"`
		Crud          []CrudEntry `json:"crud"`
		Ops           []CrudEntry `json:"ops"`
		Transactions  []struct {
			TransactionID *int64      `json:"transaction_id"`
			TxID          *int64      `json:"tx_id"`
			Crud          []CrudEntry `json:"crud"`
			Batch         []CrudEntry `json:"batch"`
		} `json:"transactions"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return CrudBatch{}, fmt.Errorf("powersync: decode crud batch: %w", err)
	}
	txID := env.TransactionID
	if txID == nil {
		txID = env.TxID
	}

	collectionCount := 0
	if env.Batch != nil {
		collectionCount++
	}
	if env.Crud != nil {
		collectionCount++
	}
	if env.Ops != nil {
		collectionCount++
	}
	if env.Transactions != nil {
		collectionCount++
	}
	if collectionCount == 0 {
		return CrudBatch{}, errors.New("powersync: crud payload missing batch/crud/ops/transactions field")
	}
	if collectionCount > 1 {
		return CrudBatch{}, errors.New("powersync: crud payload must specify only one of batch, crud, ops, or transactions")
	}

	switch {
	case env.Batch != nil:
		return CrudBatch{TransactionID: txID, Batch: env.Batch}, nil
	case env.Crud != nil:
		return CrudBatch{TransactionID: txID, Batch: env.Crud}, nil
	case env.Ops != nil:
		return CrudBatch{TransactionID: txID, Batch: env.Ops}, nil
	default:
		merged := make([]CrudEntry, 0)
		for i, tx := range env.Transactions {
			hasCrud := tx.Crud != nil
			hasBatch := tx.Batch != nil
			if !hasCrud && !hasBatch {
				return CrudBatch{}, fmt.Errorf("powersync: transactions[%d] missing crud or batch field", i)
			}
			if hasCrud && hasBatch {
				return CrudBatch{}, fmt.Errorf("powersync: transactions[%d] must specify only one of crud or batch", i)
			}
			items := tx.Crud
			if hasBatch {
				items = tx.Batch
			}
			nestedID := tx.TransactionID
			if nestedID == nil {
				nestedID = tx.TxID
			}
			for _, item := range items {
				if item.TransactionID == nil && nestedID != nil {
					item.TransactionID = nestedID
				}
				merged = append(merged, item)
			}
		}
		return CrudBatch{TransactionID: txID, Batch: merged}, nil
	}
}

// TxHook runs fn inside a database transaction (for example pgx.Tx or *sql.Tx)
// and passes the transaction-bearing context to fn. If fn returns a non-nil error,
// the hook MUST roll back and return that error.
type TxHook func(ctx context.Context, fn func(ctx context.Context) error) error

// PostCommitHook runs AFTER TxHook commits cleanly (never inside an uncommitted
// transaction and never when the batch fails or rolls back).
type PostCommitHook func(ctx context.Context, principal Principal, batch CrudBatch)

// EntryHandler handles a single raw CrudEntry inside the active transaction.
type EntryHandler func(ctx context.Context, principal Principal, entry CrudEntry) error

// TableHandlers binds optional PUT, PATCH, and DELETE handlers for a table.
type TableHandlers struct {
	OnPut    EntryHandler
	OnPatch  EntryHandler
	OnDelete EntryHandler
}

// TypedTableHandlers binds strongly typed PUT, PATCH, and DELETE callbacks for
// a synced table row struct T.
type TypedTableHandlers[T any] struct {
	OnPut    func(ctx context.Context, principal Principal, id string, row T) error
	OnPatch  func(ctx context.Context, principal Principal, id string, patch T) error
	OnDelete func(ctx context.Context, principal Principal, id string) error
}

// BatchResult summarizes a processed CRUD upload batch.
type BatchResult struct {
	OK        bool   `json:"ok"`
	Processed int    `json:"processed"`
	Skipped   int    `json:"skipped,omitempty"`
	TxID      *int64 `json:"transaction_id,omitempty"`
}

// CRUDDispatcher routes PowerSync PUT/PATCH/DELETE write-batch operations by
// table and wraps execution in an optional atomic TxHook.
type CRUDDispatcher struct {
	mu           sync.RWMutex
	tables       map[string]TableHandlers
	fallback     EntryHandler
	txHook       TxHook
	onCommitted  PostCommitHook
	maxBatchSize int
}

// NewCRUDDispatcher creates an empty CRUDDispatcher.
func NewCRUDDispatcher() *CRUDDispatcher {
	return &CRUDDispatcher{
		tables:       make(map[string]TableHandlers),
		maxBatchSize: 500,
	}
}

// WithTxHook configures the transaction wrapper invoked around each applied
// CrudBatch.
func (d *CRUDDispatcher) WithTxHook(hook TxHook) *CRUDDispatcher {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.txHook = hook
	return d
}

// WithPostCommitHook registers a hook called strictly after TxHook succeeds.
func (d *CRUDDispatcher) WithPostCommitHook(hook PostCommitHook) *CRUDDispatcher {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onCommitted = hook
	return d
}

// WithMaxBatchSize caps the maximum number of operations accepted in one batch.
func (d *CRUDDispatcher) WithMaxBatchSize(limit int) *CRUDDispatcher {
	if limit > 0 {
		d.mu.Lock()
		d.maxBatchSize = limit
		d.mu.Unlock()
	}
	return d
}

// WithFallback registers a catch-all handler for unregistered tables. When nil
// (default), unknown tables are rejected with HTTP 400 (unknown_table).
func (d *CRUDDispatcher) WithFallback(fn EntryHandler) *CRUDDispatcher {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fallback = fn
	return d
}

// RegisterTableHandlers registers raw PUT/PATCH/DELETE handlers for table.
func (d *CRUDDispatcher) RegisterTableHandlers(table string, handlers TableHandlers) {
	table = strings.TrimSpace(table)
	if table == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tables[table] = handlers
}

// RegisterOp registers a single operation handler (OpPut, OpPatch, or OpDelete)
// for table without overwriting handlers registered for other operations.
func (d *CRUDDispatcher) RegisterOp(table string, op Op, fn EntryHandler) {
	table = strings.TrimSpace(table)
	if table == "" || fn == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.tables[table]
	switch op {
	case OpPut:
		h.OnPut = fn
	case OpPatch:
		h.OnPatch = fn
	case OpDelete:
		h.OnDelete = fn
	}
	d.tables[table] = h
}

// RegisterTable registers strongly typed PUT, PATCH, and DELETE handlers for a
// synced table. JSON payloads in entry.Data are automatically decoded into T.
func RegisterTable[T any](d *CRUDDispatcher, table string, handlers TypedTableHandlers[T]) {
	var raw TableHandlers
	if handlers.OnPut != nil {
		raw.OnPut = func(ctx context.Context, principal Principal, entry CrudEntry) error {
			var row T
			if err := entry.DecodeData(&row); err != nil {
				return NewAPIError(http.StatusBadRequest, "invalid_payload", fmt.Sprintf("invalid PUT payload for %s: %v", table, err))
			}
			return handlers.OnPut(ctx, principal, entry.ID, row)
		}
	}
	if handlers.OnPatch != nil {
		raw.OnPatch = func(ctx context.Context, principal Principal, entry CrudEntry) error {
			var patch T
			if err := entry.DecodeData(&patch); err != nil {
				return NewAPIError(http.StatusBadRequest, "invalid_payload", fmt.Sprintf("invalid PATCH payload for %s: %v", table, err))
			}
			return handlers.OnPatch(ctx, principal, entry.ID, patch)
		}
	}
	if handlers.OnDelete != nil {
		raw.OnDelete = func(ctx context.Context, principal Principal, entry CrudEntry) error {
			return handlers.OnDelete(ctx, principal, entry.ID)
		}
	}
	d.RegisterTableHandlers(table, raw)
}

// Apply executes all operations in batch in order, inside TxHook if configured.
func (d *CRUDDispatcher) Apply(ctx context.Context, principal Principal, batch CrudBatch) (BatchResult, error) {
	return d.applyWithFallbackTxHook(ctx, principal, batch, nil)
}

func (d *CRUDDispatcher) applyWithFallbackTxHook(ctx context.Context, principal Principal, batch CrudBatch, fallbackTxHook TxHook) (BatchResult, error) {
	d.mu.RLock()
	maxSize := d.maxBatchSize
	txHook := d.txHook
	postCommit := d.onCommitted
	d.mu.RUnlock()
	if txHook == nil {
		txHook = fallbackTxHook
	}

	if maxSize > 0 && len(batch.Batch) > maxSize {
		return BatchResult{}, NewAPIError(
			http.StatusRequestEntityTooLarge,
			"batch_too_large",
			fmt.Sprintf("crud batch exceeds max size %d", maxSize),
		)
	}

	processed := 0
	run := func(txCtx context.Context) error {
		processed = 0
		for idx, entry := range batch.Batch {
			if err := d.dispatchOne(txCtx, principal, entry); err != nil {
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
	if postCommit != nil {
		postCommit(ctx, principal, batch)
	}
	return BatchResult{
		OK:        true,
		Processed: processed,
		TxID:      batch.TransactionID,
	}, nil
}

func (d *CRUDDispatcher) dispatchOne(ctx context.Context, principal Principal, entry CrudEntry) error {
	op, err := ParseOp(string(entry.Op))
	if err != nil {
		return NewAPIError(http.StatusBadRequest, "invalid_op", err.Error())
	}
	entry.Op = op
	entry.Table = strings.TrimSpace(entry.Table)

	d.mu.RLock()
	tableHandlers, ok := d.tables[entry.Table]
	fallback := d.fallback
	d.mu.RUnlock()

	if !ok {
		if fallback != nil {
			return fallback(ctx, principal, entry)
		}
		return NewAPIError(http.StatusBadRequest, "unknown_table", fmt.Sprintf("unknown synced table: %s", entry.Table))
	}

	var fn EntryHandler
	switch op {
	case OpPut:
		fn = tableHandlers.OnPut
	case OpPatch:
		fn = tableHandlers.OnPatch
	case OpDelete:
		fn = tableHandlers.OnDelete
	}
	if fn == nil {
		return NewAPIError(http.StatusMethodNotAllowed, "unsupported_op", fmt.Sprintf("%s is not supported on table %s", op, entry.Table))
	}
	return fn(ctx, principal, entry)
}
