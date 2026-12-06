// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
)

// OnCommitFunc is a callback executed only after the outermost enclosing
// transaction commits successfully.
type OnCommitFunc func(ctx context.Context) error

type txContextKey struct{}

type txOptions struct {
	isolation sql.IsolationLevel
	readOnly  bool
	savepoint bool
	durable   bool
}

// TxOption configures a call to DB.Atomic or DB.Begin.
type TxOption func(*txOptions)

// WithIsolation sets the SQL transaction isolation level for an outermost transaction.
func WithIsolation(level sql.IsolationLevel) TxOption {
	return func(o *txOptions) {
		o.isolation = level
	}
}

// WithReadOnly marks an outermost transaction as read-only.
func WithReadOnly() TxOption {
	return func(o *txOptions) {
		o.readOnly = true
	}
}

// WithoutSavepoint disables savepoint creation for a nested Atomic block,
// mirroring Django's atomic(savepoint=False). If the nested block fails, the
// enclosing transaction is marked as requiring rollback.
func WithoutSavepoint() TxOption {
	return func(o *txOptions) {
		o.savepoint = false
	}
}

// WithDurable ensures the Atomic block starts a new outermost transaction,
// returning ErrDurableInTransaction if called inside an existing transaction.
// Mirrors Django's atomic(durable=True).
func WithDurable() TxOption {
	return func(o *txOptions) {
		o.durable = true
	}
}

type txFrame struct {
	savepointName string
	hasSavepoint  bool
	hooks         []OnCommitFunc
}

type txState struct {
	mu            sync.Mutex
	db            *DB
	tx            *sql.Tx
	nextSP        int
	frames        []*txFrame
	needsRollback bool
	closed        bool
}

// TxHandle represents a manually controlled transaction or nested savepoint
// started via DB.Begin, primarily useful for test rollback isolation.
type TxHandle struct {
	state     *txState
	frame     *txFrame
	outermost bool
	outerCtx  context.Context
	done      bool
}

// Atomic executes fn inside a database transaction.
//
// If ctx already carries an active transaction for d, Atomic opens a nested
// SQL SAVEPOINT (unless WithoutSavepoint is passed): returning an error or
// panicking rolls back only to the savepoint and discards OnCommit hooks
// registered inside the nested block; returning nil releases the savepoint and
// promotes its OnCommit hooks to the parent transaction.
//
// OnCommit hooks fire strictly in registration order and ONLY after the
// outermost transaction commits cleanly.
func (d *DB) Atomic(ctx context.Context, fn func(ctx context.Context) error, opts ...TxOption) (retErr error) {
	if d == nil || d.writeDB == nil {
		return ErrNilDB
	}
	if ctx == nil {
		ctx = context.Background()
	}

	txCtx, handle, err := d.Begin(ctx, opts...)
	if err != nil {
		return err
	}

	panicked := true
	defer func() {
		if panicked {
			_ = handle.Rollback()
		}
	}()

	err = fn(txCtx)
	panicked = false

	if err != nil {
		rbErr := handle.Rollback()
		if rbErr != nil {
			return errors.Join(err, rbErr)
		}
		return err
	}

	return handle.Commit()
}

// Begin starts an outermost transaction or nested savepoint attached to the
// returned context. Callers must finish the handle with either Commit or Rollback.
func (d *DB) Begin(ctx context.Context, opts ...TxOption) (context.Context, *TxHandle, error) {
	if d == nil || d.writeDB == nil {
		return nil, nil, ErrNilDB
	}
	if ctx == nil {
		ctx = context.Background()
	}

	o := txOptions{savepoint: true}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	if existing := d.txStateFromContext(ctx); existing != nil {
		if o.durable {
			return nil, nil, ErrDurableInTransaction
		}

		existing.mu.Lock()
		if existing.closed {
			existing.mu.Unlock()
			return nil, nil, ErrTransactionClosed
		}

		frame := &txFrame{hasSavepoint: o.savepoint && !existing.needsRollback}
		if frame.hasSavepoint {
			existing.nextSP++
			frame.savepointName = fmt.Sprintf("bf_sp_%d", existing.nextSP)
		}
		existing.mu.Unlock()

		if frame.hasSavepoint {
			if _, err := existing.tx.ExecContext(ctx, "SAVEPOINT "+frame.savepointName); err != nil {
				return nil, nil, fmt.Errorf("creating savepoint %s: %w", frame.savepointName, err)
			}
		}

		existing.mu.Lock()
		existing.frames = append(existing.frames, frame)
		existing.mu.Unlock()

		return ctx, &TxHandle{
			state:     existing,
			frame:     frame,
			outermost: false,
			outerCtx:  ctx,
		}, nil
	}

	sqlOpts := &sql.TxOptions{
		Isolation: o.isolation,
		ReadOnly:  o.readOnly,
	}
	sqlTx, err := d.writeDB.BeginTx(ctx, sqlOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("beginning transaction: %w", err)
	}

	rootFrame := &txFrame{}
	st := &txState{
		db:     d,
		tx:     sqlTx,
		frames: []*txFrame{rootFrame},
	}
	txCtx := context.WithValue(ctx, txContextKey{}, st)

	return txCtx, &TxHandle{
		state:     st,
		frame:     rootFrame,
		outermost: true,
		outerCtx:  ctx,
	}, nil
}

// Commit commits the outermost transaction (and runs all promoted OnCommit
// hooks) or releases a nested savepoint (promoting its hooks to the parent frame).
func (h *TxHandle) Commit() error {
	if h == nil || h.done {
		return nil
	}
	h.done = true

	st := h.state
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return ErrTransactionClosed
	}

	if !h.outermost {
		popped := popFrame(st, h.frame)
		needsRB := st.needsRollback
		st.mu.Unlock()

		if needsRB {
			if popped != nil && popped.hasSavepoint {
				_ = rollbackAndReleaseSavepoint(context.WithoutCancel(h.outerCtx), st.tx, popped.savepointName)
			}
			return ErrTransactionRollbackNeeded
		}

		if popped != nil && popped.hasSavepoint {
			if _, err := st.tx.ExecContext(h.outerCtx, "RELEASE SAVEPOINT "+popped.savepointName); err != nil {
				_ = rollbackAndReleaseSavepoint(context.WithoutCancel(h.outerCtx), st.tx, popped.savepointName)
				return fmt.Errorf("releasing savepoint %s: %w", popped.savepointName, err)
			}
		}

		// Promote hooks to the parent frame; they still wait for outermost commit.
		if popped != nil && len(popped.hooks) > 0 {
			st.mu.Lock()
			if len(st.frames) > 0 {
				parent := st.frames[len(st.frames)-1]
				parent.hooks = append(parent.hooks, popped.hooks...)
			}
			st.mu.Unlock()
		}
		return nil
	}

	// Outermost commit.
	needsRB := st.needsRollback
	var hooks []OnCommitFunc
	if !needsRB && len(st.frames) > 0 {
		for _, f := range st.frames {
			hooks = append(hooks, f.hooks...)
		}
	}
	st.frames = nil
	st.closed = true
	st.mu.Unlock()

	if needsRB {
		rbErr := st.tx.Rollback()
		if rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			return errors.Join(ErrTransactionRollbackNeeded, fmt.Errorf("rolling back transaction: %w", rbErr))
		}
		return ErrTransactionRollbackNeeded
	}

	if err := st.tx.Commit(); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}

	if len(hooks) == 0 {
		return nil
	}

	// Run hooks outside the committed transaction using the outer context.
	var hookErrs []error
	for _, hook := range hooks {
		if hook == nil {
			continue
		}
		if err := hook(h.outerCtx); err != nil {
			hookErrs = append(hookErrs, err)
		}
	}
	if len(hookErrs) > 0 {
		return fmt.Errorf("%w: %w", ErrOnCommitHook, errors.Join(hookErrs...))
	}
	return nil
}

// Rollback rolls back the outermost transaction or nested savepoint and
// discards any OnCommit hooks registered inside this frame.
func (h *TxHandle) Rollback() error {
	if h == nil || h.done {
		return nil
	}
	h.done = true

	st := h.state
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}

	if !h.outermost {
		popped := popFrame(st, h.frame)
		if popped == nil || !popped.hasSavepoint {
			st.needsRollback = true
			st.mu.Unlock()
			return nil
		}
		st.mu.Unlock()

		// Use WithoutCancel so savepoint cleanup completes even if ctx was canceled.
		if err := rollbackAndReleaseSavepoint(context.WithoutCancel(h.outerCtx), st.tx, popped.savepointName); err != nil {
			st.mu.Lock()
			st.needsRollback = true
			st.mu.Unlock()
			return err
		}
		return nil
	}

	st.frames = nil
	st.closed = true
	st.mu.Unlock()

	if err := st.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return fmt.Errorf("rolling back transaction: %w", err)
	}
	return nil
}

// OnCommit registers fn to run after the outermost active transaction in ctx
// commits. If ctx is not inside an active transaction, fn executes immediately.
// If the enclosing transaction or savepoint rolls back, fn is never called.
func OnCommit(ctx context.Context, fn OnCommitFunc) error {
	if fn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	st, ok := ctx.Value(txContextKey{}).(*txState)
	if !ok || st == nil {
		return fn(ctx)
	}

	st.mu.Lock()
	if st.closed || len(st.frames) == 0 {
		st.mu.Unlock()
		return fn(ctx)
	}
	top := st.frames[len(st.frames)-1]
	top.hooks = append(top.hooks, fn)
	st.mu.Unlock()
	return nil
}

// OnCommit is a convenience method delegating to the package-level OnCommit.
func (d *DB) OnCommit(ctx context.Context, fn OnCommitFunc) error {
	return OnCommit(ctx, fn)
}

// InTransaction reports whether ctx carries an active (unclosed) transaction.
func InTransaction(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	st, ok := ctx.Value(txContextKey{}).(*txState)
	if !ok || st == nil {
		return false
	}
	st.mu.Lock()
	active := !st.closed
	st.mu.Unlock()
	return active
}

// InTransaction reports whether ctx carries an active transaction for d.
func (d *DB) InTransaction(ctx context.Context) bool {
	return d.txStateFromContext(ctx) != nil
}

func (d *DB) txStateFromContext(ctx context.Context) *txState {
	if ctx == nil {
		return nil
	}
	st, ok := ctx.Value(txContextKey{}).(*txState)
	if !ok || st == nil || st.db != d {
		return nil
	}
	st.mu.Lock()
	closed := st.closed
	st.mu.Unlock()
	if closed {
		return nil
	}
	return st
}

func (d *DB) activeTx(ctx context.Context) *sql.Tx {
	st := d.txStateFromContext(ctx)
	if st == nil {
		return nil
	}
	return st.tx
}

func popFrame(st *txState, target *txFrame) *txFrame {
	for i := len(st.frames) - 1; i >= 0; i-- {
		if st.frames[i] == target {
			popped := st.frames[i]
			st.frames = st.frames[:i]
			return popped
		}
	}
	return nil
}

func rollbackAndReleaseSavepoint(ctx context.Context, tx *sql.Tx, name string) error {
	if _, err := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT "+name); err != nil {
		return fmt.Errorf("rolling back savepoint %s: %w", name, err)
	}
	if _, err := tx.ExecContext(ctx, "RELEASE SAVEPOINT "+name); err != nil {
		return fmt.Errorf("releasing savepoint %s after rollback: %w", name, err)
	}
	return nil
}
