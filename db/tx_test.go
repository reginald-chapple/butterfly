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

package db_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/db"
)

func setupItemsDB(t *testing.T) *db.DB {
	t.Helper()
	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	_, err = database.ExecContext(t.Context(), `CREATE TABLE items (name TEXT PRIMARY KEY)`)
	require.NoError(t, err)
	return database
}

func itemNames(t *testing.T, ctx context.Context, database *db.DB) []string {
	t.Helper()
	rows, err := database.QueryContext(ctx, `SELECT name FROM items ORDER BY name`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	var names []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		names = append(names, name)
	}
	require.NoError(t, rows.Err())
	return names
}

func TestAtomic_CommitAndRollback(t *testing.T) {
	t.Parallel()

	t.Run("commits writes and fires OnCommit hooks in FIFO order", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		var events []string
		err := database.Atomic(ctx, func(txCtx context.Context) error {
			assert.True(t, database.InTransaction(txCtx))
			assert.True(t, db.InTransaction(txCtx))

			_, err := database.ExecContext(txCtx, `INSERT INTO items (name) VALUES (?)`, "alpha")
			require.NoError(t, err)

			require.NoError(t, db.OnCommit(txCtx, func(hookCtx context.Context) error {
				assert.False(t, database.InTransaction(hookCtx), "hook must run outside committed tx")
				events = append(events, "first")
				return nil
			}))
			require.NoError(t, db.OnCommit(txCtx, func(_ context.Context) error {
				events = append(events, "second")
				return nil
			}))

			assert.Empty(t, events, "hooks must not run before commit")
			return nil
		})

		require.NoError(t, err)
		assert.Equal(t, []string{"alpha"}, itemNames(t, ctx, database))
		assert.Equal(t, []string{"first", "second"}, events)
	})

	t.Run("rolls back writes and suppresses OnCommit hooks on error", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		boom := errors.New("boom")
		hookCalled := false

		err := database.Atomic(ctx, func(txCtx context.Context) error {
			_, err := database.ExecContext(txCtx, `INSERT INTO items (name) VALUES (?)`, "will-rollback")
			require.NoError(t, err)

			require.NoError(t, db.OnCommit(txCtx, func(_ context.Context) error {
				hookCalled = true
				return nil
			}))
			return boom
		})

		require.ErrorIs(t, err, boom)
		assert.Empty(t, itemNames(t, ctx, database))
		assert.False(t, hookCalled, "OnCommit hook must be suppressed on rollback")
	})

	t.Run("rolls back writes and suppresses hooks on panic then re-panics", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		hookCalled := false
		assert.PanicsWithValue(t, "unexpected panic", func() {
			_ = database.Atomic(ctx, func(txCtx context.Context) error {
				_, err := database.ExecContext(txCtx, `INSERT INTO items (name) VALUES (?)`, "panic-row")
				require.NoError(t, err)
				require.NoError(t, db.OnCommit(txCtx, func(_ context.Context) error {
					hookCalled = true
					return nil
				}))
				panic("unexpected panic")
			})
		})

		assert.Empty(t, itemNames(t, ctx, database))
		assert.False(t, hookCalled)
	})
}

func TestAtomic_NestedSavepointsAndOnCommit(t *testing.T) {
	t.Parallel()

	t.Run("inner savepoint rollback keeps outer writes and discards only inner hooks", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		var fired []string
		err := database.Atomic(ctx, func(outerCtx context.Context) error {
			_, err := database.ExecContext(outerCtx, `INSERT INTO items (name) VALUES (?)`, "outer-1")
			require.NoError(t, err)
			require.NoError(t, db.OnCommit(outerCtx, func(_ context.Context) error {
				fired = append(fired, "outer-1")
				return nil
			}))

			// Inner savepoint fails and rolls back; outer handles the error.
			innerErr := database.Atomic(outerCtx, func(innerCtx context.Context) error {
				_, err := database.ExecContext(innerCtx, `INSERT INTO items (name) VALUES (?)`, "inner-failed")
				require.NoError(t, err)
				require.NoError(t, db.OnCommit(innerCtx, func(_ context.Context) error {
					fired = append(fired, "inner-failed-hook")
					return nil
				}))
				return errors.New("inner failure")
			})
			require.Error(t, innerErr)

			// Second inner savepoint succeeds; its hook waits for outermost commit.
			require.NoError(t, database.Atomic(outerCtx, func(innerCtx context.Context) error {
				_, err := database.ExecContext(innerCtx, `INSERT INTO items (name) VALUES (?)`, "inner-ok")
				require.NoError(t, err)
				require.NoError(t, db.OnCommit(innerCtx, func(_ context.Context) error {
					fired = append(fired, "inner-ok-hook")
					return nil
				}))
				assert.Empty(t, fired, "promoted hook must still wait for outermost commit")
				return nil
			}))

			assert.Empty(t, fired, "no hooks should run before outermost commit")
			return nil
		})

		require.NoError(t, err)
		assert.Equal(t, []string{"inner-ok", "outer-1"}, itemNames(t, ctx, database))
		assert.Equal(t, []string{"outer-1", "inner-ok-hook"}, fired)
	})

	t.Run("outer rollback suppresses hooks promoted from successful inner savepoint", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		var fired []string
		outerBoom := errors.New("outer abort")

		err := database.Atomic(ctx, func(outerCtx context.Context) error {
			require.NoError(t, database.Atomic(outerCtx, func(innerCtx context.Context) error {
				_, err := database.ExecContext(innerCtx, `INSERT INTO items (name) VALUES (?)`, "inner-committed-sp")
				require.NoError(t, err)
				return db.OnCommit(innerCtx, func(_ context.Context) error {
					fired = append(fired, "inner")
					return nil
				})
			}))
			return outerBoom
		})

		require.ErrorIs(t, err, outerBoom)
		assert.Empty(t, itemNames(t, ctx, database))
		assert.Empty(t, fired)
	})

	t.Run("durable option rejects nesting", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		err := database.Atomic(ctx, func(outerCtx context.Context) error {
			return database.Atomic(outerCtx, func(_ context.Context) error {
				return nil
			}, db.WithDurable())
		})
		require.ErrorIs(t, err, db.ErrDurableInTransaction)
	})

	t.Run("WithoutSavepoint failure forces outer transaction rollback", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		err := database.Atomic(ctx, func(outerCtx context.Context) error {
			_, err := database.ExecContext(outerCtx, `INSERT INTO items (name) VALUES (?)`, "outer")
			require.NoError(t, err)

			// Swallow inner non-savepoint error; outer commit must still reject and roll back.
			_ = database.Atomic(outerCtx, func(_ context.Context) error {
				return errors.New("inner non-savepoint failure")
			}, db.WithoutSavepoint())
			return nil
		})

		require.ErrorIs(t, err, db.ErrTransactionRollbackNeeded)
		assert.Empty(t, itemNames(t, ctx, database))
	})
}

func TestOnCommit_OutsideTransactionAndHookErrors(t *testing.T) {
	t.Parallel()

	t.Run("executes immediately when outside a transaction", func(t *testing.T) {
		t.Parallel()
		called := false
		err := db.OnCommit(t.Context(), func(_ context.Context) error {
			called = true
			return nil
		})
		require.NoError(t, err)
		assert.True(t, called)
	})

	t.Run("returns ErrOnCommitHook while preserving committed DB state", func(t *testing.T) {
		t.Parallel()
		database := setupItemsDB(t)
		ctx := t.Context()

		hookErr := errors.New("queue unavailable")
		err := database.Atomic(ctx, func(txCtx context.Context) error {
			_, err := database.ExecContext(txCtx, `INSERT INTO items (name) VALUES (?)`, "persisted")
			require.NoError(t, err)
			return db.OnCommit(txCtx, func(_ context.Context) error {
				return hookErr
			})
		})

		require.ErrorIs(t, err, db.ErrOnCommitHook)
		require.ErrorIs(t, err, hookErr)
		assert.Equal(t, []string{"persisted"}, itemNames(t, ctx, database))
	})
}
