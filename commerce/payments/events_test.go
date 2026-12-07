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

package payments_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/payments"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
)

func openMigratedEventsDB(t *testing.T, database *db.DB) *payments.EventStore {
	t.Helper()

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(payments.Migration()))

	runner := migrate.NewRunner(database, reg)
	_, err := runner.Up(t.Context())
	require.NoError(t, err)

	store, err := payments.NewEventStore(database)
	require.NoError(t, err)
	return store
}

func TestEventStore_RecordOnceAndRollback(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	store := openMigratedEventsDB(t, database)
	store.SetNowFunc(func() time.Time {
		return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	})

	// Validation errors.
	_, err = store.RecordOnce(t.Context(), "", "evt_1", payments.EventPaymentSucceeded)
	require.ErrorIs(t, err, payments.ErrInvalidInput)

	_, err = payments.NewEventStore(nil)
	require.ErrorIs(t, err, db.ErrNilDB)

	// First delivery succeeds with firstTime == true.
	first, err := store.RecordOnce(t.Context(), "stripe", "evt_1", payments.EventPaymentSucceeded)
	require.NoError(t, err)
	assert.True(t, first)

	// Duplicate delivery for same (provider, event_id) returns firstTime == false.
	dup, err := store.RecordOnce(t.Context(), "stripe", "evt_1", payments.EventPaymentSucceeded)
	require.NoError(t, err)
	assert.False(t, dup)

	// Same event_id under a different provider is distinct.
	otherProvider, err := store.RecordOnce(t.Context(), "dev", "evt_1", payments.EventPaymentSucceeded)
	require.NoError(t, err)
	assert.True(t, otherProvider)

	exists, err := store.Exists(t.Context(), "stripe", "evt_1")
	require.NoError(t, err)
	assert.True(t, exists)

	missing, err := store.Exists(t.Context(), "stripe", "evt_missing")
	require.NoError(t, err)
	assert.False(t, missing)

	// Rolling back an enclosing db.Atomic rolls back the event record so retries work.
	errSimulated := errors.New("simulated downstream failure")
	err = database.Atomic(t.Context(), func(txCtx context.Context) error {
		ok, recErr := store.RecordOnce(txCtx, "stripe", "evt_rollback", payments.EventPaymentSucceeded)
		require.NoError(t, recErr)
		require.True(t, ok)
		return errSimulated
	})
	require.ErrorIs(t, err, errSimulated)

	retryOK, err := store.RecordOnce(t.Context(), "stripe", "evt_rollback", payments.EventPaymentSucceeded)
	require.NoError(t, err)
	assert.True(t, retryOK)

	// Duplicate inside an active db.Atomic does not poison the transaction.
	err = database.Atomic(t.Context(), func(txCtx context.Context) error {
		ok, recErr := store.RecordOnce(txCtx, "stripe", "evt_rollback", payments.EventPaymentSucceeded)
		require.NoError(t, recErr)
		assert.False(t, ok)

		// Subsequent write inside the same transaction still succeeds.
		ok2, recErr2 := store.RecordOnce(txCtx, "stripe", "evt_after_dup", payments.EventPaymentSucceeded)
		require.NoError(t, recErr2)
		assert.True(t, ok2)
		return nil
	})
	require.NoError(t, err)
}

func TestEventStore_MigrationReversible(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(payments.Migration()))

	runner := migrate.NewRunner(database, reg)

	applied, err := runner.Up(t.Context())
	require.NoError(t, err)
	assert.Len(t, applied, 1)

	rolledBack, err := runner.Rollback(t.Context(), 1)
	require.NoError(t, err)
	assert.Len(t, rolledBack, 1)
}

func TestEventStore_ConcurrentRecordOnceSQLiteWAL(t *testing.T) {
	t.Parallel()

	dsn := filepath.Join(t.TempDir(), "events.sqlite")
	database, err := db.Open(t.Context(), config.DatabaseConfig{
		Driver:       string(db.DialectSQLite),
		DSN:          dsn,
		MaxOpenConns: 8,
		MaxIdleConns: 4,
		BusyTimeout:  5 * time.Second,
	})
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	store := openMigratedEventsDB(t, database)

	const workers = 24
	start := make(chan struct{})
	var (
		wg       sync.WaitGroup
		winners  atomic.Int64
		failures atomic.Int64
	)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			first, recErr := store.RecordOnce(t.Context(), "stripe", "evt_race_1", payments.EventPaymentSucceeded)
			if recErr != nil {
				failures.Add(1)
				t.Errorf("RecordOnce unexpected error: %v", recErr)
				return
			}
			if first {
				winners.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	assert.Zero(t, failures.Load())
	assert.Equal(t, int64(1), winners.Load(), "exactly one concurrent delivery must win RecordOnce")
}

func TestEventStore_PostgresParity(t *testing.T) {
	pgURL := os.Getenv("TEST_POSTGRES_URL")
	if pgURL == "" {
		t.Skip("TEST_POSTGRES_URL not set; skipping Postgres parity test")
	}

	database, err := db.Open(t.Context(), config.DatabaseConfig{
		Driver:       string(db.DialectPostgres),
		DSN:          pgURL,
		MaxOpenConns: 10,
		MaxIdleConns: 5,
	})
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	store := openMigratedEventsDB(t, database)
	eventID := "evt_pg_" + time.Now().UTC().Format("20060102150405.000000000")

	const workers = 16
	start := make(chan struct{})
	var (
		wg      sync.WaitGroup
		winners atomic.Int64
	)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			first, recErr := store.RecordOnce(t.Context(), "stripe", eventID, payments.EventPaymentSucceeded)
			require.NoError(t, recErr)
			if first {
				winners.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()
	assert.Equal(t, int64(1), winners.Load())

	// Verify duplicate inside an active Postgres transaction does not abort it.
	err = database.Atomic(t.Context(), func(txCtx context.Context) error {
		ok, recErr := store.RecordOnce(txCtx, "stripe", eventID, payments.EventPaymentSucceeded)
		require.NoError(t, recErr)
		assert.False(t, ok)

		exists, exErr := store.Exists(txCtx, "stripe", eventID)
		require.NoError(t, exErr)
		assert.True(t, exists)
		return nil
	})
	require.NoError(t, err)
}
