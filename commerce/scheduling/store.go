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

package scheduling

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"butterfly/db"
	"butterfly/db/migrate"
)

const (
	// MigrationAppName is the Butterfly migration app identifier for commerce/scheduling.
	MigrationAppName = "commerce_scheduling"

	// SlotHoldResourceType is the canonical commerce/holds resource_type for
	// short-lived checkout slot reservations.
	SlotHoldResourceType = "slot"

	// Fixed-width UTC RFC3339Nano format guarantees exact chronological TEXT
	// ordering for overlap queries on both SQLite and PostgreSQL.
	timeFormat = "2006-01-02T15:04:05.000000000Z"
)

// LockStatus represents the lifecycle state of a persisted booking interval lock.
type LockStatus string

const (
	LockStatusActive   LockStatus = "active"
	LockStatusReleased LockStatus = "released"
)

// SlotHoldResourceKey returns the canonical commerce/holds resource_key
// ("<provider_id>:<slot_start_utc>") for reserving an appointment slot during
// checkout.
func SlotHoldResourceKey(providerID string, slotStart time.Time) string {
	return strings.TrimSpace(providerID) + ":" + slotStart.UTC().Format(time.RFC3339)
}

// Migration returns the dialect-safe migration creating the
// commerce_booking_locks table and overlap lookup indexes for SQLite WAL and
// PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         MigrationAppName,
		ID:          "0001_initial",
		Description: "Create commerce_booking_locks table for concurrent provider interval exclusion",
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS commerce_booking_locks (
	id              TEXT PRIMARY KEY,
	provider_id     TEXT NOT NULL,
	booking_id      TEXT NOT NULL,
	start_at        TEXT NOT NULL,
	end_at          TEXT NOT NULL,
	effective_start TEXT NOT NULL,
	effective_end   TEXT NOT NULL,
	status          TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_commerce_booking_locks_provider_window
	ON commerce_booking_locks (provider_id, status, effective_start, effective_end);
CREATE INDEX IF NOT EXISTS idx_commerce_booking_locks_booking
	ON commerce_booking_locks (booking_id, status);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS commerce_booking_locks;`,
		},
	}
}

// BookingLock represents a persisted exclusive time-interval lock for a
// provider's appointment, including prep and cleanup buffers.
type BookingLock struct {
	ID             string     `json:"id"`
	ProviderID     string     `json:"provider_id"`
	BookingID      string     `json:"booking_id"`
	StartAt        time.Time  `json:"start_at"`
	EndAt          time.Time  `json:"end_at"`
	EffectiveStart time.Time  `json:"effective_start"`
	EffectiveEnd   time.Time  `json:"effective_end"`
	Status         LockStatus `json:"status"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// EffectiveInterval returns the buffer-expanded [EffectiveStart, EffectiveEnd) UTC interval.
func (l BookingLock) EffectiveInterval() Interval {
	return Interval{Start: l.EffectiveStart.UTC(), End: l.EffectiveEnd.UTC()}
}

// RawInterval returns the unbuffered [StartAt, EndAt) UTC interval.
func (l BookingLock) RawInterval() Interval {
	return Interval{Start: l.StartAt.UTC(), End: l.EndAt.UTC()}
}

// AcquireLockInput specifies the parameters for acquiring or rescheduling an
// exclusive provider booking lock.
type AcquireLockInput struct {
	ProviderID   string        `json:"provider_id"`
	BookingID    string        `json:"booking_id"`
	StartAt      time.Time     `json:"start_at"`
	EndAt        time.Time     `json:"end_at"`
	BufferBefore time.Duration `json:"buffer_before"`
	BufferAfter  time.Duration `json:"buffer_after"`
}

// StoreOption configures a scheduling Store.
type StoreOption func(*Store)

// WithClock overrides the clock used by Store for timestamps (primarily for tests).
func WithClock(fn func() time.Time) StoreOption {
	return func(s *Store) {
		if fn != nil {
			s.clock = fn
		}
	}
}

// Store enforces dialect-safe concurrent booking interval exclusion for
// providers across SQLite WAL (serialized writer) and PostgreSQL
// (pg_advisory_xact_lock per provider_id). It is safe for concurrent use.
type Store struct {
	db    *db.DB
	mu    sync.RWMutex
	clock func() time.Time
}

// NewStore constructs a scheduling Store backed by database.
func NewStore(database *db.DB, opts ...StoreOption) (*Store, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	s := &Store{
		db:    database,
		clock: func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

func (s *Store) now() time.Time {
	s.mu.RLock()
	fn := s.clock
	s.mu.RUnlock()
	return fn().UTC()
}

// Acquire atomically locks [StartAt - BufferBefore, EndAt + BufferAfter) for
// in.ProviderID inside db.Atomic. If any active lock for the same provider
// overlaps the effective interval, Acquire returns ErrSlotConflict without
// writing any row.
func (s *Store) Acquire(ctx context.Context, in AcquireLockInput) (BookingLock, error) {
	if s == nil || s.db == nil {
		return BookingLock{}, db.ErrNilDB
	}
	norm, err := normalizeAcquireLockInput(in)
	if err != nil {
		return BookingLock{}, err
	}

	effStart := norm.StartAt.Add(-norm.BufferBefore)
	effEnd := norm.EndAt.Add(norm.BufferAfter)

	var lock BookingLock
	err = s.db.Atomic(ctx, func(txCtx context.Context) error {
		if err := s.lockProvidersPostgres(txCtx, norm.ProviderID); err != nil {
			return err
		}

		effStartStr := effStart.Format(timeFormat)
		effEndStr := effEnd.Format(timeFormat)

		var conflicts int
		if err := s.db.QueryRowContext(
			txCtx,
			`SELECT COUNT(1)
FROM commerce_booking_locks
WHERE provider_id = ? AND status = ? AND effective_start < ? AND effective_end > ?`,
			norm.ProviderID,
			string(LockStatusActive),
			effEndStr,
			effStartStr,
		).Scan(&conflicts); err != nil {
			return fmt.Errorf("scheduling: checking slot conflicts: %w", err)
		}
		if conflicts > 0 {
			return fmt.Errorf(
				"%w: provider %s already booked in [%s, %s)",
				ErrSlotConflict,
				norm.ProviderID,
				effStart.Format(time.RFC3339),
				effEnd.Format(time.RFC3339),
			)
		}

		now := s.now()
		nowStr := now.Format(timeFormat)
		id := "blk_" + uuid.NewString()

		if _, err := s.db.ExecContext(
			txCtx,
			`INSERT INTO commerce_booking_locks (
	id, provider_id, booking_id, start_at, end_at,
	effective_start, effective_end, status, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id,
			norm.ProviderID,
			norm.BookingID,
			norm.StartAt.Format(timeFormat),
			norm.EndAt.Format(timeFormat),
			effStartStr,
			effEndStr,
			string(LockStatusActive),
			nowStr,
			nowStr,
		); err != nil {
			return fmt.Errorf("scheduling: inserting booking lock: %w", err)
		}

		lock = BookingLock{
			ID:             id,
			ProviderID:     norm.ProviderID,
			BookingID:      norm.BookingID,
			StartAt:        norm.StartAt,
			EndAt:          norm.EndAt,
			EffectiveStart: effStart,
			EffectiveEnd:   effEnd,
			Status:         LockStatusActive,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		return nil
	})
	if err != nil {
		return BookingLock{}, err
	}
	return lock, nil
}

// Reschedule atomically moves the active lock for bookingID to the new
// provider/time window in `in`, ignoring bookingID's own previous interval when
// checking for overlaps so a booking can shift into an adjacent or partially
// overlapping window cleanly.
func (s *Store) Reschedule(ctx context.Context, bookingID string, in AcquireLockInput) (BookingLock, error) {
	if s == nil || s.db == nil {
		return BookingLock{}, db.ErrNilDB
	}
	bookingID = strings.TrimSpace(bookingID)
	if bookingID == "" {
		return BookingLock{}, fmt.Errorf("%w: booking_id is required", ErrInvalidInput)
	}
	in.BookingID = bookingID
	norm, err := normalizeAcquireLockInput(in)
	if err != nil {
		return BookingLock{}, err
	}

	effStart := norm.StartAt.Add(-norm.BufferBefore)
	effEnd := norm.EndAt.Add(norm.BufferAfter)

	var updated BookingLock
	err = s.db.Atomic(ctx, func(txCtx context.Context) error {
		var (
			existingID         string
			existingProviderID string
			createdRaw         string
		)
		err := s.db.QueryRowContext(
			txCtx,
			`SELECT id, provider_id, created_at
FROM commerce_booking_locks
WHERE booking_id = ? AND status = ?
LIMIT 1`,
			bookingID,
			string(LockStatusActive),
		).Scan(&existingID, &existingProviderID, &createdRaw)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: booking %s", ErrLockNotFound, bookingID)
			}
			return fmt.Errorf("scheduling: loading booking lock for reschedule: %w", err)
		}

		if err := s.lockProvidersPostgres(txCtx, existingProviderID, norm.ProviderID); err != nil {
			return err
		}

		effStartStr := effStart.Format(timeFormat)
		effEndStr := effEnd.Format(timeFormat)

		var conflicts int
		if err := s.db.QueryRowContext(
			txCtx,
			`SELECT COUNT(1)
FROM commerce_booking_locks
WHERE provider_id = ? AND status = ? AND booking_id <> ? AND effective_start < ? AND effective_end > ?`,
			norm.ProviderID,
			string(LockStatusActive),
			bookingID,
			effEndStr,
			effStartStr,
		).Scan(&conflicts); err != nil {
			return fmt.Errorf("scheduling: checking reschedule slot conflicts: %w", err)
		}
		if conflicts > 0 {
			return fmt.Errorf(
				"%w: provider %s already booked in [%s, %s)",
				ErrSlotConflict,
				norm.ProviderID,
				effStart.Format(time.RFC3339),
				effEnd.Format(time.RFC3339),
			)
		}

		now := s.now()
		nowStr := now.Format(timeFormat)

		if _, err := s.db.ExecContext(
			txCtx,
			`UPDATE commerce_booking_locks
SET provider_id = ?, start_at = ?, end_at = ?, effective_start = ?, effective_end = ?, updated_at = ?
WHERE id = ?`,
			norm.ProviderID,
			norm.StartAt.Format(timeFormat),
			norm.EndAt.Format(timeFormat),
			effStartStr,
			effEndStr,
			nowStr,
			existingID,
		); err != nil {
			return fmt.Errorf("scheduling: updating booking lock for reschedule: %w", err)
		}

		createdAt, _ := time.Parse(timeFormat, createdRaw)
		updated = BookingLock{
			ID:             existingID,
			ProviderID:     norm.ProviderID,
			BookingID:      bookingID,
			StartAt:        norm.StartAt,
			EndAt:          norm.EndAt,
			EffectiveStart: effStart,
			EffectiveEnd:   effEnd,
			Status:         LockStatusActive,
			CreatedAt:      createdAt,
			UpdatedAt:      now,
		}
		return nil
	})
	if err != nil {
		return BookingLock{}, err
	}
	return updated, nil
}

// ReleaseByBooking marks any active booking lock(s) for bookingID as released.
// It is idempotent when called multiple times or when no active lock exists.
func (s *Store) ReleaseByBooking(ctx context.Context, bookingID string) error {
	if s == nil || s.db == nil {
		return db.ErrNilDB
	}
	bookingID = strings.TrimSpace(bookingID)
	if bookingID == "" {
		return fmt.Errorf("%w: booking_id is required", ErrInvalidInput)
	}

	nowStr := s.now().Format(timeFormat)
	_, err := s.db.ExecContext(
		ctx,
		`UPDATE commerce_booking_locks
SET status = ?, updated_at = ?
WHERE booking_id = ? AND status = ?`,
		string(LockStatusReleased),
		nowStr,
		bookingID,
		string(LockStatusActive),
	)
	if err != nil {
		return fmt.Errorf("scheduling: releasing booking lock %s: %w", bookingID, err)
	}
	return nil
}

// GetByBooking fetches the active BookingLock for bookingID, or returns
// ErrLockNotFound if none is active.
func (s *Store) GetByBooking(ctx context.Context, bookingID string) (BookingLock, error) {
	if s == nil || s.db == nil {
		return BookingLock{}, db.ErrNilDB
	}
	bookingID = strings.TrimSpace(bookingID)
	if bookingID == "" {
		return BookingLock{}, fmt.Errorf("%w: booking_id is required", ErrInvalidInput)
	}

	var (
		l                                                    BookingLock
		statusStr                                            string
		startRaw, endRaw, effStartRaw, effEndRaw, cRaw, uRaw string
	)
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, provider_id, booking_id, start_at, end_at, effective_start, effective_end, status, created_at, updated_at
FROM commerce_booking_locks
WHERE booking_id = ? AND status = ?
LIMIT 1`,
		bookingID,
		string(LockStatusActive),
	).Scan(
		&l.ID, &l.ProviderID, &l.BookingID,
		&startRaw, &endRaw, &effStartRaw, &effEndRaw,
		&statusStr, &cRaw, &uRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BookingLock{}, fmt.Errorf("%w: booking %s", ErrLockNotFound, bookingID)
		}
		return BookingLock{}, fmt.Errorf("scheduling: fetching booking lock %s: %w", bookingID, err)
	}

	l.Status = LockStatus(statusStr)
	l.StartAt, _ = time.Parse(timeFormat, startRaw)
	l.EndAt, _ = time.Parse(timeFormat, endRaw)
	l.EffectiveStart, _ = time.Parse(timeFormat, effStartRaw)
	l.EffectiveEnd, _ = time.Parse(timeFormat, effEndRaw)
	l.CreatedAt, _ = time.Parse(timeFormat, cRaw)
	l.UpdatedAt, _ = time.Parse(timeFormat, uRaw)
	return l, nil
}

// BusyIntervals returns all active, buffer-expanded [EffectiveStart, EffectiveEnd)
// UTC intervals for providerID overlapping [from, to), ordered chronologically.
func (s *Store) BusyIntervals(ctx context.Context, providerID string, from, to time.Time) ([]Interval, error) {
	if s == nil || s.db == nil {
		return nil, db.ErrNilDB
	}
	providerID = strings.TrimSpace(providerID)
	if providerID == "" {
		return nil, fmt.Errorf("%w: provider_id is required", ErrInvalidInput)
	}
	if from.IsZero() || to.IsZero() || !from.Before(to) {
		return nil, fmt.Errorf("%w: from must be strictly before to", ErrInvalidInput)
	}

	rows, err := s.db.QueryContext(
		ctx,
		`SELECT effective_start, effective_end
FROM commerce_booking_locks
WHERE provider_id = ? AND status = ? AND effective_start < ? AND effective_end > ?
ORDER BY effective_start ASC`,
		providerID,
		string(LockStatusActive),
		to.UTC().Format(timeFormat),
		from.UTC().Format(timeFormat),
	)
	if err != nil {
		return nil, fmt.Errorf("scheduling: querying busy intervals for %s: %w", providerID, err)
	}
	defer func() { _ = rows.Close() }()

	intervals := []Interval{}
	for rows.Next() {
		var sRaw, eRaw string
		if scanErr := rows.Scan(&sRaw, &eRaw); scanErr != nil {
			return nil, fmt.Errorf("scheduling: scanning busy interval: %w", scanErr)
		}
		startAt, parseErr := time.Parse(timeFormat, sRaw)
		if parseErr != nil {
			return nil, fmt.Errorf("scheduling: parsing effective_start %q: %w", sRaw, parseErr)
		}
		endAt, parseErr := time.Parse(timeFormat, eRaw)
		if parseErr != nil {
			return nil, fmt.Errorf("scheduling: parsing effective_end %q: %w", eRaw, parseErr)
		}
		intervals = append(intervals, Interval{Start: startAt.UTC(), End: endAt.UTC()})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return intervals, nil
}

func (s *Store) lockProvidersPostgres(ctx context.Context, providerIDs ...string) error {
	if s.db.Dialect() != db.DialectPostgres {
		return nil
	}
	// Acquire advisory locks in deterministic sorted order to prevent deadlocks
	// when rescheduling across two providers.
	unique := make([]string, 0, len(providerIDs))
	for _, pid := range providerIDs {
		pid = strings.TrimSpace(pid)
		if pid != "" && !slices.Contains(unique, pid) {
			unique = append(unique, pid)
		}
	}
	slices.Sort(unique)
	for _, pid := range unique {
		if _, err := s.db.ExecContext(
			ctx,
			`SELECT pg_advisory_xact_lock(hashtext(?), hashtext(?))`,
			MigrationAppName,
			pid,
		); err != nil {
			return fmt.Errorf("scheduling: acquiring postgres advisory lock for %s: %w", pid, err)
		}
	}
	return nil
}

func normalizeAcquireLockInput(in AcquireLockInput) (AcquireLockInput, error) {
	in.ProviderID = strings.TrimSpace(in.ProviderID)
	in.BookingID = strings.TrimSpace(in.BookingID)
	if in.ProviderID == "" {
		return AcquireLockInput{}, fmt.Errorf("%w: provider_id is required", ErrInvalidInput)
	}
	if in.BookingID == "" {
		return AcquireLockInput{}, fmt.Errorf("%w: booking_id is required", ErrInvalidInput)
	}
	if in.StartAt.IsZero() || in.EndAt.IsZero() || !in.StartAt.Before(in.EndAt) {
		return AcquireLockInput{}, fmt.Errorf("%w: start_at must be strictly before end_at", ErrInvalidInput)
	}
	if in.BufferBefore < 0 || in.BufferAfter < 0 {
		return AcquireLockInput{}, fmt.Errorf("%w: buffers must be non-negative", ErrInvalidInput)
	}
	in.StartAt = in.StartAt.UTC()
	in.EndAt = in.EndAt.UTC()
	return in, nil
}
