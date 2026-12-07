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

package holds_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/holds"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/tasks"
)

func openMigratedHoldsManager(t *testing.T, database *db.DB, opts ...holds.Option) *holds.Manager {
	t.Helper()

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(holds.Migration()))

	runner := migrate.NewRunner(database, reg)
	_, err := runner.Up(t.Context())
	require.NoError(t, err)

	mgr, err := holds.NewManager(database, opts...)
	require.NoError(t, err)
	return mgr
}

func TestMigration_Reversible(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(holds.Migration()))

	runner := migrate.NewRunner(database, reg)

	applied, err := runner.Up(t.Context())
	require.NoError(t, err)
	assert.Len(t, applied, 1)

	rolledBack, err := runner.Rollback(t.Context(), 1)
	require.NoError(t, err)
	assert.Len(t, rolledBack, 1)
}

func TestManager_AcquireCommitRelease(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	mgr := openMigratedHoldsManager(t, database, holds.WithClock(func() time.Time { return now }))

	// Nil DB rejected.
	_, err = holds.NewManager(nil)
	require.ErrorIs(t, err, db.ErrNilDB)

	// Input validation table.
	invalidInputs := []struct {
		name string
		in   holds.AcquireInput
	}{
		{
			name: "missing resource type",
			in:   holds.AcquireInput{ResourceKey: "sku-1", OwnerKey: "u1", Quantity: 1, TotalCapacity: 5, TTL: time.Minute},
		},
		{
			name: "missing resource key",
			in:   holds.AcquireInput{ResourceType: "sku", OwnerKey: "u1", Quantity: 1, TotalCapacity: 5, TTL: time.Minute},
		},
		{
			name: "missing owner key",
			in:   holds.AcquireInput{ResourceType: "sku", ResourceKey: "sku-1", Quantity: 1, TotalCapacity: 5, TTL: time.Minute},
		},
		{
			name: "zero quantity",
			in:   holds.AcquireInput{ResourceType: "sku", ResourceKey: "sku-1", OwnerKey: "u1", Quantity: 0, TotalCapacity: 5, TTL: time.Minute},
		},
		{
			name: "negative capacity",
			in:   holds.AcquireInput{ResourceType: "sku", ResourceKey: "sku-1", OwnerKey: "u1", Quantity: 1, TotalCapacity: -1, TTL: time.Minute},
		},
		{
			name: "zero ttl",
			in:   holds.AcquireInput{ResourceType: "sku", ResourceKey: "sku-1", OwnerKey: "u1", Quantity: 1, TotalCapacity: 5, TTL: 0},
		},
	}
	for _, tt := range invalidInputs {
		t.Run("validation/"+tt.name, func(t *testing.T) {
			_, acquireErr := mgr.Acquire(t.Context(), tt.in)
			require.ErrorIs(t, acquireErr, holds.ErrInvalidInput)
		})
	}

	// Acquire 3 of 5.
	h1, err := mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "tee-black-m",
		OwnerKey:      "order-1",
		Quantity:      3,
		TotalCapacity: 5,
		TTL:           15 * time.Minute,
	})
	require.NoError(t, err)
	assert.Equal(t, holds.StatusActive, h1.Status)
	assert.Equal(t, int64(3), h1.Quantity)
	assert.Equal(t, now.Add(15*time.Minute), h1.ExpiresAt)

	active, err := mgr.ActiveQuantity(t.Context(), "sku", "tee-black-m")
	require.NoError(t, err)
	assert.Equal(t, int64(3), active)

	// Requesting 3 more exceeds capacity of 5.
	_, err = mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "tee-black-m",
		OwnerKey:      "order-2",
		Quantity:      3,
		TotalCapacity: 5,
		TTL:           15 * time.Minute,
	})
	require.ErrorIs(t, err, holds.ErrInsufficientCapacity)

	// Requesting 2 succeeds, reaching exact capacity 5.
	h2, err := mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "tee-black-m",
		OwnerKey:      "order-2",
		Quantity:      2,
		TotalCapacity: 5,
		TTL:           15 * time.Minute,
	})
	require.NoError(t, err)

	active, err = mgr.ActiveQuantity(t.Context(), "sku", "tee-black-m")
	require.NoError(t, err)
	assert.Equal(t, int64(5), active)

	// Separate resource key is unaffected.
	otherActive, err := mgr.ActiveQuantity(t.Context(), "sku", "tee-white-m")
	require.NoError(t, err)
	assert.Equal(t, int64(0), otherActive)

	// Commit h1 -> committed; duplicate commit & release fail with ErrHoldNotActive.
	require.NoError(t, mgr.Commit(t.Context(), h1.ID))
	fetched1, err := mgr.Get(t.Context(), h1.ID)
	require.NoError(t, err)
	assert.Equal(t, holds.StatusCommitted, fetched1.Status)

	require.ErrorIs(t, mgr.Commit(t.Context(), h1.ID), holds.ErrHoldNotActive)
	require.ErrorIs(t, mgr.Release(t.Context(), h1.ID), holds.ErrHoldNotActive)

	// Release h2 -> released; second release is idempotent; commit fails with ErrHoldNotActive.
	require.NoError(t, mgr.Release(t.Context(), h2.ID))
	require.NoError(t, mgr.Release(t.Context(), h2.ID))
	require.ErrorIs(t, mgr.Commit(t.Context(), h2.ID), holds.ErrHoldNotActive)

	fetched2, err := mgr.Get(t.Context(), h2.ID)
	require.NoError(t, err)
	assert.Equal(t, holds.StatusReleased, fetched2.Status)

	// ActiveQuantity is now 0.
	active, err = mgr.ActiveQuantity(t.Context(), "sku", "tee-black-m")
	require.NoError(t, err)
	assert.Equal(t, int64(0), active)

	// Nonexistent hold returns ErrHoldNotFound.
	_, err = mgr.Get(t.Context(), "hld_missing")
	require.ErrorIs(t, err, holds.ErrHoldNotFound)
	require.ErrorIs(t, mgr.Commit(t.Context(), "hld_missing"), holds.ErrHoldNotFound)
	require.ErrorIs(t, mgr.Release(t.Context(), "hld_missing"), holds.ErrHoldNotFound)
}

func TestManager_ExpiryAndExpireStale(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	mgr := openMigratedHoldsManager(t, database)
	mgr.SetNowFunc(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})

	// Fill capacity of 3 with a 10-minute hold.
	h1, err := mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "mug-ceramic",
		OwnerKey:      "cart-1",
		Quantity:      3,
		TotalCapacity: 3,
		TTL:           10 * time.Minute,
	})
	require.NoError(t, err)

	// Before expiry, new acquisition is blocked.
	_, err = mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "mug-ceramic",
		OwnerKey:      "cart-2",
		Quantity:      1,
		TotalCapacity: 3,
		TTL:           10 * time.Minute,
	})
	require.ErrorIs(t, err, holds.ErrInsufficientCapacity)

	// Advance clock to exact expiration boundary (expires_at <= now).
	clockMu.Lock()
	now = now.Add(10 * time.Minute)
	clockMu.Unlock()

	// Expired hold does NOT block ActiveQuantity or new acquisitions even before ExpireStale runs.
	active, err := mgr.ActiveQuantity(t.Context(), "sku", "mug-ceramic")
	require.NoError(t, err)
	assert.Equal(t, int64(0), active)

	h2, err := mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "mug-ceramic",
		OwnerKey:      "cart-2",
		Quantity:      3,
		TotalCapacity: 3,
		TTL:           5 * time.Minute,
	})
	require.NoError(t, err)
	assert.Equal(t, holds.StatusActive, h2.Status)

	// Commit rejects expired hold h1 and marks it expired; Release on expired hold is idempotent.
	require.ErrorIs(t, mgr.Commit(t.Context(), h1.ID), holds.ErrHoldExpired)
	fetched1, err := mgr.Get(t.Context(), h1.ID)
	require.NoError(t, err)
	assert.Equal(t, holds.StatusExpired, fetched1.Status)
	require.NoError(t, mgr.Release(t.Context(), h1.ID))

	// Create a longer-lived hold on another SKU, advance 6 minutes so only h2 expires.
	h3, err := mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "slot",
		ResourceKey:   "barber-1:14:00",
		OwnerKey:      "booking-9",
		Quantity:      1,
		TotalCapacity: 1,
		TTL:           20 * time.Minute,
	})
	require.NoError(t, err)

	clockMu.Lock()
	now = now.Add(6 * time.Minute)
	clockMu.Unlock()

	expiredCount, err := mgr.ExpireStale(t.Context())
	require.NoError(t, err)
	assert.Equal(t, int64(1), expiredCount)

	fetched2, err := mgr.Get(t.Context(), h2.ID)
	require.NoError(t, err)
	assert.Equal(t, holds.StatusExpired, fetched2.Status)

	fetched3, err := mgr.Get(t.Context(), h3.ID)
	require.NoError(t, err)
	assert.Equal(t, holds.StatusActive, fetched3.Status)
}

func TestManager_OnCommitReaperTaskAndRollback(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	taskMgr, err := tasks.NewManager(tasks.NewMemoryBackend(), tasks.WithClock(clock))
	require.NoError(t, err)

	holdMgr := openMigratedHoldsManager(t, database, holds.WithClock(clock))
	require.NoError(t, holdMgr.RegisterTasks(taskMgr))

	// Acquiring inside a rolled-back transaction must NOT enqueue an expiration task.
	errAbort := errors.New("abort checkout")
	err = database.Atomic(t.Context(), func(txCtx context.Context) error {
		_, acqErr := holdMgr.Acquire(txCtx, holds.AcquireInput{
			ResourceType:  "sku",
			ResourceKey:   "hat-navy",
			OwnerKey:      "order-rb",
			Quantity:      1,
			TotalCapacity: 5,
			TTL:           10 * time.Minute,
		})
		require.NoError(t, acqErr)
		return errAbort
	})
	require.ErrorIs(t, err, errAbort)

	queued, err := taskMgr.List(t.Context(), tasks.ListFilter{Name: holds.ExpireTaskName})
	require.NoError(t, err)
	assert.Empty(t, queued)

	// Committed acquisition schedules commerce.holds.expire with RunAt == ExpiresAt.
	h, err := holdMgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "hat-navy",
		OwnerKey:      "order-ok",
		Quantity:      2,
		TotalCapacity: 5,
		TTL:           10 * time.Minute,
	})
	require.NoError(t, err)

	queued, err = taskMgr.List(t.Context(), tasks.ListFilter{Name: holds.ExpireTaskName})
	require.NoError(t, err)
	require.Len(t, queued, 1)
	assert.Equal(t, h.ExpiresAt, queued[0].RunAt)

	// Before expiry, worker does not run the future-scheduled task.
	worker := taskMgr.NewWorker(tasks.WorkerConfig{Concurrency: 1})
	ran, err := worker.RunOnce(t.Context())
	require.NoError(t, err)
	assert.False(t, ran)

	// Advance clock to ExpiresAt and run the reaper task -> hold transitions to expired.
	clockMu.Lock()
	now = now.Add(10 * time.Minute)
	clockMu.Unlock()

	ran, err = worker.RunOnce(t.Context())
	require.NoError(t, err)
	assert.True(t, ran)

	fetched, err := holdMgr.Get(t.Context(), h.ID)
	require.NoError(t, err)
	assert.Equal(t, holds.StatusExpired, fetched.Status)
}

func TestManager_ConcurrentAcquireSQLiteWAL(t *testing.T) {
	t.Parallel()

	dsn := filepath.Join(t.TempDir(), "holds.sqlite")
	database, err := db.Open(t.Context(), config.DatabaseConfig{
		Driver:       string(db.DialectSQLite),
		DSN:          dsn,
		MaxOpenConns: 10,
		MaxIdleConns: 5,
		BusyTimeout:  5 * time.Second,
	})
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	mgr := openMigratedHoldsManager(t, database)

	const (
		goroutines    = 10
		totalCapacity = 3
	)

	start := make(chan struct{})
	var (
		wg           sync.WaitGroup
		succeeded    atomic.Int64
		insufficient atomic.Int64
		unexpected   atomic.Int64
	)

	for i := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			_, acqErr := mgr.Acquire(t.Context(), holds.AcquireInput{
				ResourceType:  "sku",
				ResourceKey:   "limited-drop-001",
				OwnerKey:      fmt.Sprintf("buyer-%d", id),
				Quantity:      1,
				TotalCapacity: totalCapacity,
				TTL:           15 * time.Minute,
			})
			switch {
			case acqErr == nil:
				succeeded.Add(1)
			case errors.Is(acqErr, holds.ErrInsufficientCapacity):
				insufficient.Add(1)
			default:
				unexpected.Add(1)
				t.Errorf("buyer-%d unexpected error: %v", id, acqErr)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	assert.Equal(t, int64(3), succeeded.Load(), "exactly 3 goroutines must acquire holds")
	assert.Equal(t, int64(7), insufficient.Load(), "exactly 7 goroutines must receive ErrInsufficientCapacity")
	assert.Zero(t, unexpected.Load(), "zero SQLITE_BUSY or unexpected errors permitted")

	active, err := mgr.ActiveQuantity(t.Context(), "sku", "limited-drop-001")
	require.NoError(t, err)
	assert.Equal(t, int64(3), active)
}

func TestManager_ConcurrentCommitRace(t *testing.T) {
	t.Parallel()

	dsn := filepath.Join(t.TempDir(), "holds_commit.sqlite")
	database, err := db.Open(t.Context(), config.DatabaseConfig{
		Driver:       string(db.DialectSQLite),
		DSN:          dsn,
		MaxOpenConns: 8,
		MaxIdleConns: 4,
		BusyTimeout:  5 * time.Second,
	})
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	mgr := openMigratedHoldsManager(t, database)

	h, err := mgr.Acquire(t.Context(), holds.AcquireInput{
		ResourceType:  "sku",
		ResourceKey:   "single-item",
		OwnerKey:      "buyer-1",
		Quantity:      1,
		TotalCapacity: 1,
		TTL:           10 * time.Minute,
	})
	require.NoError(t, err)

	const racers = 8
	start := make(chan struct{})
	var (
		wg        sync.WaitGroup
		committed atomic.Int64
		notActive atomic.Int64
	)

	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			commitErr := mgr.Commit(t.Context(), h.ID)
			switch {
			case commitErr == nil:
				committed.Add(1)
			case errors.Is(commitErr, holds.ErrHoldNotActive):
				notActive.Add(1)
			default:
				t.Errorf("unexpected commit error: %v", commitErr)
			}
		}()
	}

	close(start)
	wg.Wait()

	assert.Equal(t, int64(1), committed.Load())
	assert.Equal(t, int64(racers-1), notActive.Load())
}

func TestManager_PostgresParity(t *testing.T) {
	pgURL := os.Getenv("TEST_POSTGRES_URL")
	if pgURL == "" {
		t.Skip("TEST_POSTGRES_URL not set; skipping Postgres parity test")
	}

	database, err := db.Open(t.Context(), config.DatabaseConfig{
		Driver:       string(db.DialectPostgres),
		DSN:          pgURL,
		MaxOpenConns: 12,
		MaxIdleConns: 6,
	})
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	mgr := openMigratedHoldsManager(t, database)
	resourceKey := "pg-sku-" + time.Now().UTC().Format("20060102150405.000000000")

	const (
		goroutines    = 10
		totalCapacity = 3
	)

	start := make(chan struct{})
	var (
		wg           sync.WaitGroup
		succeeded    atomic.Int64
		insufficient atomic.Int64
	)

	for i := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			_, acqErr := mgr.Acquire(t.Context(), holds.AcquireInput{
				ResourceType:  "sku",
				ResourceKey:   resourceKey,
				OwnerKey:      fmt.Sprintf("pg-buyer-%d", id),
				Quantity:      1,
				TotalCapacity: totalCapacity,
				TTL:           10 * time.Minute,
			})
			switch {
			case acqErr == nil:
				succeeded.Add(1)
			case errors.Is(acqErr, holds.ErrInsufficientCapacity):
				insufficient.Add(1)
			default:
				t.Errorf("pg-buyer-%d unexpected error: %v", id, acqErr)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	assert.Equal(t, int64(3), succeeded.Load())
	assert.Equal(t, int64(7), insufficient.Load())
}
