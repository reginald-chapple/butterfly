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

package scheduling_test

import (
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

	"butterfly/commerce/scheduling"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
)

func openMigratedSchedulingStore(t *testing.T, database *db.DB, opts ...scheduling.StoreOption) *scheduling.Store {
	t.Helper()

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(scheduling.Migration()))

	runner := migrate.NewRunner(database, reg)
	_, err := runner.Up(t.Context())
	require.NoError(t, err)

	st, err := scheduling.NewStore(database, opts...)
	require.NoError(t, err)
	return st
}

func TestStore_MigrationReversible(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(scheduling.Migration()))

	runner := migrate.NewRunner(database, reg)
	applied, err := runner.Up(t.Context())
	require.NoError(t, err)
	assert.Len(t, applied, 1)

	rolledBack, err := runner.Rollback(t.Context(), 1)
	require.NoError(t, err)
	assert.Len(t, rolledBack, 1)
}

func TestStore_AcquireBuffersRescheduleAndRelease(t *testing.T) {
	t.Parallel()

	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	store := openMigratedSchedulingStore(t, database)

	base := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

	// Book 10:00..11:00 with 10m prep + 15m cleanup -> effective [09:50, 11:15).
	lock1, err := store.Acquire(t.Context(), scheduling.AcquireLockInput{
		ProviderID:   "prov-a",
		BookingID:    "bkg-1",
		StartAt:      base,
		EndAt:        base.Add(time.Hour),
		BufferBefore: 10 * time.Minute,
		BufferAfter:  15 * time.Minute,
	})
	require.NoError(t, err)
	assert.Equal(t, base.Add(-10*time.Minute), lock1.EffectiveStart)
	assert.Equal(t, base.Add(75*time.Minute), lock1.EffectiveEnd)

	// Overlapping via buffer (11:10..12:10 with 0 buffers) must fail with ErrSlotConflict.
	_, err = store.Acquire(t.Context(), scheduling.AcquireLockInput{
		ProviderID: "prov-a",
		BookingID:  "bkg-2",
		StartAt:    base.Add(70 * time.Minute),
		EndAt:      base.Add(130 * time.Minute),
	})
	require.ErrorIs(t, err, scheduling.ErrSlotConflict)

	// Starting at exact effective end (11:15..12:15, 0 prep buffer) succeeds.
	lock2, err := store.Acquire(t.Context(), scheduling.AcquireLockInput{
		ProviderID:  "prov-a",
		BookingID:   "bkg-2",
		StartAt:     base.Add(75 * time.Minute),
		EndAt:       base.Add(135 * time.Minute),
		BufferAfter: 15 * time.Minute,
	})
	require.NoError(t, err)
	assert.Equal(t, scheduling.LockStatusActive, lock2.Status)

	// Different provider at exact same 10:00..11:00 succeeds.
	_, err = store.Acquire(t.Context(), scheduling.AcquireLockInput{
		ProviderID: "prov-b",
		BookingID:  "bkg-3",
		StartAt:    base,
		EndAt:      base.Add(time.Hour),
	})
	require.NoError(t, err)

	// BusyIntervals returns effective windows for prov-a sorted chronologically.
	busy, err := store.BusyIntervals(t.Context(), "prov-a", base.Add(-2*time.Hour), base.Add(4*time.Hour))
	require.NoError(t, err)
	require.Len(t, busy, 2)
	assert.Equal(t, lock1.EffectiveInterval(), busy[0])
	assert.Equal(t, lock2.EffectiveInterval(), busy[1])

	// Reschedule bkg-1 forward by 15 minutes into its own previous window?
	// Effective would be [10:05, 11:30) which overlaps bkg-2 [11:15, 12:30) -> conflict!
	_, err = store.Reschedule(t.Context(), "bkg-1", scheduling.AcquireLockInput{
		ProviderID:   "prov-a",
		StartAt:      base.Add(15 * time.Minute),
		EndAt:        base.Add(75 * time.Minute),
		BufferBefore: 10 * time.Minute,
		BufferAfter:  15 * time.Minute,
	})
	require.ErrorIs(t, err, scheduling.ErrSlotConflict)

	// Reschedule bkg-1 earlier by 30 minutes (09:30..10:30, eff [09:20, 10:45)) succeeds
	// because it does not conflict with itself and ends before bkg-2's 11:15 start.
	moved, err := store.Reschedule(t.Context(), "bkg-1", scheduling.AcquireLockInput{
		ProviderID:   "prov-a",
		StartAt:      base.Add(-30 * time.Minute),
		EndAt:        base.Add(30 * time.Minute),
		BufferBefore: 10 * time.Minute,
		BufferAfter:  15 * time.Minute,
	})
	require.NoError(t, err)
	assert.Equal(t, base.Add(-30*time.Minute), moved.StartAt)

	// Release bkg-1 makes 09:30..10:30 free again.
	require.NoError(t, store.ReleaseByBooking(t.Context(), "bkg-1"))
	require.NoError(t, store.ReleaseByBooking(t.Context(), "bkg-1")) // idempotent

	_, err = store.GetByBooking(t.Context(), "bkg-1")
	require.ErrorIs(t, err, scheduling.ErrLockNotFound)

	_, err = store.Acquire(t.Context(), scheduling.AcquireLockInput{
		ProviderID: "prov-a",
		BookingID:  "bkg-4",
		StartAt:    base.Add(-30 * time.Minute),
		EndAt:      base.Add(30 * time.Minute),
	})
	require.NoError(t, err)
}

func TestStore_ConcurrentOverlappingBookingSQLiteWAL(t *testing.T) {
	t.Parallel()

	dsn := filepath.Join(t.TempDir(), "scheduling.sqlite")
	database, err := db.Open(t.Context(), config.DatabaseConfig{
		Driver:       string(db.DialectSQLite),
		DSN:          dsn,
		MaxOpenConns: 10,
		MaxIdleConns: 5,
		BusyTimeout:  5 * time.Second,
	})
	require.NoError(t, err)
	defer func() { _ = database.Close() }()

	store := openMigratedSchedulingStore(t, database)

	const goroutines = 10
	base := time.Date(2026, 7, 1, 14, 0, 0, 0, time.UTC)

	start := make(chan struct{})
	var (
		wg         sync.WaitGroup
		succeeded  atomic.Int64
		conflicted atomic.Int64
		unexpected atomic.Int64
	)

	// Spawn 10 goroutines racing for overlapping 60-minute windows staggered by
	// 5 minutes (all overlap each other for the same provider).
	for i := range goroutines {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			slotStart := base.Add(time.Duration(idx*5) * time.Minute)
			_, acqErr := store.Acquire(t.Context(), scheduling.AcquireLockInput{
				ProviderID:   "staff-1",
				BookingID:    fmt.Sprintf("bkg-race-%d", idx),
				StartAt:      slotStart,
				EndAt:        slotStart.Add(time.Hour),
				BufferBefore: 5 * time.Minute,
				BufferAfter:  10 * time.Minute,
			})
			switch {
			case acqErr == nil:
				succeeded.Add(1)
			case errors.Is(acqErr, scheduling.ErrSlotConflict):
				conflicted.Add(1)
			default:
				unexpected.Add(1)
				t.Errorf("goroutine %d unexpected error: %v", idx, acqErr)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	assert.Equal(t, int64(1), succeeded.Load(), "exactly 1 goroutine must succeed")
	assert.Equal(t, int64(goroutines-1), conflicted.Load(), "exactly 9 goroutines must fail with ErrSlotConflict")
	assert.Zero(t, unexpected.Load(), "zero SQLITE_BUSY or unexpected errors permitted")
}

func TestStore_ConcurrentOverlappingBookingPostgresParity(t *testing.T) {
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

	store := openMigratedSchedulingStore(t, database)
	providerID := "pg-staff-" + time.Now().UTC().Format("20060102150405.000000000")
	base := time.Date(2026, 7, 1, 14, 0, 0, 0, time.UTC)

	const goroutines = 10
	start := make(chan struct{})
	var (
		wg         sync.WaitGroup
		succeeded  atomic.Int64
		conflicted atomic.Int64
	)

	for i := range goroutines {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			slotStart := base.Add(time.Duration(idx*5) * time.Minute)
			_, acqErr := store.Acquire(t.Context(), scheduling.AcquireLockInput{
				ProviderID:   providerID,
				BookingID:    fmt.Sprintf("pg-bkg-%d", idx),
				StartAt:      slotStart,
				EndAt:        slotStart.Add(time.Hour),
				BufferBefore: 5 * time.Minute,
				BufferAfter:  10 * time.Minute,
			})
			switch {
			case acqErr == nil:
				succeeded.Add(1)
			case errors.Is(acqErr, scheduling.ErrSlotConflict):
				conflicted.Add(1)
			default:
				t.Errorf("pg goroutine %d unexpected error: %v", idx, acqErr)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	assert.Equal(t, int64(1), succeeded.Load())
	assert.Equal(t, int64(goroutines-1), conflicted.Load())
}
