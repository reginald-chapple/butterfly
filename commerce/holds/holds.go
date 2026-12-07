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

// Package holds provides a reusable, dialect-safe atomic TTL capacity
// reservation engine built on Butterfly's db.Atomic, db.OnCommit, and tasks/.
//
// It prevents overselling physical SKUs (Phase B DTC), double-booking
// appointment slots (Phase C Service), and exceeding kitchen prep capacity
// (Phase D Food Delivery) across both SQLite WAL and PostgreSQL.
package holds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/tasks"
)

const (
	// MigrationAppName is the Butterfly migration app identifier for commerce/holds.
	MigrationAppName = "commerce_holds"

	// ExpireTaskName is the registered Butterfly background task name used to
	// reap expired holds.
	ExpireTaskName = "commerce.holds.expire"

	// Fixed-width UTC RFC3339Nano format guarantees that SQL TEXT comparisons
	// (expires_at > ?, expires_at <= ?) match exact chronological ordering on
	// both SQLite and PostgreSQL.
	timeFormat = "2006-01-02T15:04:05.000000000Z"
)

// Status represents the lifecycle state of a capacity hold.
type Status string

const (
	StatusActive    Status = "active"
	StatusCommitted Status = "committed"
	StatusReleased  Status = "released"
	StatusExpired   Status = "expired"
)

// Sentinel errors returned by Manager operations.
var (
	// ErrInvalidInput indicates a required hold parameter is missing or out of bounds.
	ErrInvalidInput = errors.New("holds: invalid input")

	// ErrInsufficientCapacity indicates acquiring quantity would exceed TotalCapacity
	// given currently active non-expired holds on the resource.
	ErrInsufficientCapacity = errors.New("holds: insufficient capacity")

	// ErrHoldNotFound indicates no hold exists with the given ID.
	ErrHoldNotFound = errors.New("holds: hold not found")

	// ErrHoldExpired indicates the hold's TTL has elapsed and it can no longer be committed.
	ErrHoldExpired = errors.New("holds: hold expired")

	// ErrHoldNotActive indicates the hold has already been committed or released.
	ErrHoldNotActive = errors.New("holds: hold is not active")
)

// Migration returns the dialect-safe database migration creating the
// commerce_holds table and its capacity/expiry lookup indexes for SQLite and
// PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         MigrationAppName,
		ID:          "0001_initial",
		Description: "Create commerce_holds table for atomic TTL capacity reservations",
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS commerce_holds (
	id            TEXT   PRIMARY KEY,
	resource_type TEXT   NOT NULL,
	resource_key  TEXT   NOT NULL,
	owner_key     TEXT   NOT NULL,
	quantity      BIGINT NOT NULL,
	status        TEXT   NOT NULL,
	expires_at    TEXT   NOT NULL,
	created_at    TEXT   NOT NULL,
	updated_at    TEXT   NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_commerce_holds_capacity
	ON commerce_holds (resource_type, resource_key, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_commerce_holds_stale
	ON commerce_holds (status, expires_at);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS commerce_holds;`,
		},
	}
}

// Hold represents a persisted capacity reservation on a resource.
type Hold struct {
	ID           string    `json:"id"`
	ResourceType string    `json:"resource_type"`
	ResourceKey  string    `json:"resource_key"`
	OwnerKey     string    `json:"owner_key"`
	Quantity     int64     `json:"quantity"`
	Status       Status    `json:"status"`
	ExpiresAt    time.Time `json:"expires_at"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// AcquireInput specifies the parameters for reserving capacity via Manager.Acquire.
type AcquireInput struct {
	ResourceType  string        `json:"resource_type"`
	ResourceKey   string        `json:"resource_key"`
	OwnerKey      string        `json:"owner_key"`
	Quantity      int64         `json:"quantity"`
	TotalCapacity int64         `json:"total_capacity"`
	TTL           time.Duration `json:"ttl"`
}

// ExpireTaskPayload is the JSON payload for the commerce.holds.expire task.
type ExpireTaskPayload struct {
	HoldID string `json:"hold_id,omitempty"`
}

// Option configures a holds Manager.
type Option func(*Manager)

// WithTaskManager wires a Butterfly *tasks.Manager so Acquire automatically
// schedules expiration reaper tasks via db.OnCommit.
func WithTaskManager(tm *tasks.Manager) Option {
	return func(m *Manager) {
		m.taskManager = tm
	}
}

// WithClock injects a custom clock function for deterministic expiry tests.
func WithClock(fn func() time.Time) Option {
	return func(m *Manager) {
		if fn != nil {
			m.clock = fn
		}
	}
}

// Manager coordinates atomic TTL capacity holds on SQLite WAL and PostgreSQL.
// It is safe for concurrent use.
type Manager struct {
	db          *db.DB
	mu          sync.RWMutex
	clock       func() time.Time
	taskManager *tasks.Manager
}

// NewManager constructs a holds Manager backed by database.
func NewManager(database *db.DB, opts ...Option) (*Manager, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	m := &Manager{
		db:    database,
		clock: func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m, nil
}

// SetNowFunc overrides the clock used for hold acquisition, expiry checks, and
// reaping (useful for deterministic unit tests). Passing nil resets to
// time.Now().UTC().
func (m *Manager) SetNowFunc(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		m.clock = func() time.Time { return time.Now().UTC() }
		return
	}
	m.clock = fn
}

func (m *Manager) now() time.Time {
	m.mu.RLock()
	fn := m.clock
	m.mu.RUnlock()
	return fn().UTC()
}

func (m *Manager) getTaskManager() *tasks.Manager {
	m.mu.RLock()
	tm := m.taskManager
	m.mu.RUnlock()
	return tm
}

func (m *Manager) expireTaskDefinition() tasks.Definition[ExpireTaskPayload] {
	return tasks.Define(
		ExpireTaskName,
		func(ctx context.Context, _ ExpireTaskPayload) error {
			_, err := m.ExpireStale(ctx)
			return err
		},
	)
}

// RegisterTasks registers the commerce.holds.expire task on tm and attaches tm
// to m so future Acquire calls automatically enqueue expiration tasks via
// db.OnCommit.
func (m *Manager) RegisterTasks(tm *tasks.Manager) error {
	if tm == nil {
		return tasks.ErrNoManager
	}
	if err := tasks.Register(tm, m.expireTaskDefinition()); err != nil {
		return err
	}
	m.mu.Lock()
	m.taskManager = tm
	m.mu.Unlock()
	return nil
}

// Acquire atomically reserves in.Quantity units of (in.ResourceType,
// in.ResourceKey) for in.TTL inside db.Atomic.
//
// If active non-expired holds plus in.Quantity would exceed in.TotalCapacity,
// Acquire returns ErrInsufficientCapacity without inserting a hold. When a
// *tasks.Manager is configured, Acquire schedules a commerce.holds.expire task
// at expiresAt via db.OnCommit so rolled-back transactions never enqueue tasks.
func (m *Manager) Acquire(ctx context.Context, in AcquireInput) (Hold, error) {
	if m == nil || m.db == nil {
		return Hold{}, db.ErrNilDB
	}
	if err := validateAcquireInput(in); err != nil {
		return Hold{}, err
	}

	resourceType := strings.TrimSpace(in.ResourceType)
	resourceKey := strings.TrimSpace(in.ResourceKey)
	ownerKey := strings.TrimSpace(in.OwnerKey)

	var hold Hold
	err := m.db.Atomic(ctx, func(txCtx context.Context) error {
		if m.db.Dialect() == db.DialectPostgres {
			// Serialize capacity checks per (resource_type, resource_key) on
			// PostgreSQL even when zero active hold rows currently exist.
			if _, lockErr := m.db.ExecContext(
				txCtx,
				`SELECT pg_advisory_xact_lock(hashtext(?), hashtext(?))`,
				resourceType,
				resourceKey,
			); lockErr != nil {
				return fmt.Errorf("holds: acquiring postgres advisory lock: %w", lockErr)
			}
		}

		now := m.now()
		nowStr := now.Format(timeFormat)

		var activeHeld int64
		err := m.db.QueryRowContext(
			txCtx,
			`SELECT COALESCE(SUM(quantity), 0)
FROM commerce_holds
WHERE resource_type = ? AND resource_key = ? AND status = ? AND expires_at > ?`,
			resourceType,
			resourceKey,
			string(StatusActive),
			nowStr,
		).Scan(&activeHeld)
		if err != nil {
			return fmt.Errorf("holds: querying active quantity: %w", err)
		}

		if in.Quantity > in.TotalCapacity || activeHeld > in.TotalCapacity-in.Quantity {
			return fmt.Errorf(
				"%w: requested %d with %d held of %d capacity",
				ErrInsufficientCapacity,
				in.Quantity,
				activeHeld,
				in.TotalCapacity,
			)
		}

		expiresAt := now.Add(in.TTL)
		expiresStr := expiresAt.Format(timeFormat)
		id := "hld_" + uuid.NewString()

		_, err = m.db.ExecContext(
			txCtx,
			`INSERT INTO commerce_holds (
	id, resource_type, resource_key, owner_key, quantity, status,
	expires_at, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id,
			resourceType,
			resourceKey,
			ownerKey,
			in.Quantity,
			string(StatusActive),
			expiresStr,
			nowStr,
			nowStr,
		)
		if err != nil {
			return fmt.Errorf("holds: inserting hold: %w", err)
		}

		hold = Hold{
			ID:           id,
			ResourceType: resourceType,
			ResourceKey:  resourceKey,
			OwnerKey:     ownerKey,
			Quantity:     in.Quantity,
			Status:       StatusActive,
			ExpiresAt:    expiresAt,
			CreatedAt:    now,
			UpdatedAt:    now,
		}

		if tm := m.getTaskManager(); tm != nil {
			holdID := hold.ID
			runAt := hold.ExpiresAt
			def := m.expireTaskDefinition()
			if err := db.OnCommit(txCtx, func(commitCtx context.Context) error {
				_, enqueueErr := tasks.Enqueue(
					commitCtx,
					tm,
					def,
					ExpireTaskPayload{HoldID: holdID},
					tasks.WithRunAt(runAt),
					tasks.WithIdempotencyKey(ExpireTaskName+":"+holdID),
				)
				if enqueueErr != nil && !errors.Is(enqueueErr, tasks.ErrDuplicateIdempotencyKey) {
					return fmt.Errorf("holds: scheduling expiration task for %s: %w", holdID, enqueueErr)
				}
				return nil
			}); err != nil {
				return fmt.Errorf("holds: registering on-commit expiration task: %w", err)
			}
		}

		return nil
	})
	if err != nil {
		return Hold{}, err
	}
	return hold, nil
}

// ActiveQuantity returns the total quantity currently held by active,
// non-expired holds for (resourceType, resourceKey).
func (m *Manager) ActiveQuantity(ctx context.Context, resourceType, resourceKey string) (int64, error) {
	if m == nil || m.db == nil {
		return 0, db.ErrNilDB
	}
	resourceType = strings.TrimSpace(resourceType)
	resourceKey = strings.TrimSpace(resourceKey)
	if resourceType == "" || resourceKey == "" {
		return 0, fmt.Errorf("%w: resource_type and resource_key are required", ErrInvalidInput)
	}

	var total int64
	err := m.db.QueryRowContext(
		ctx,
		`SELECT COALESCE(SUM(quantity), 0)
FROM commerce_holds
WHERE resource_type = ? AND resource_key = ? AND status = ? AND expires_at > ?`,
		resourceType,
		resourceKey,
		string(StatusActive),
		m.now().Format(timeFormat),
	).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("holds: querying active quantity: %w", err)
	}
	return total, nil
}

// Get retrieves a hold by ID.
func (m *Manager) Get(ctx context.Context, holdID string) (Hold, error) {
	if m == nil || m.db == nil {
		return Hold{}, db.ErrNilDB
	}
	holdID = strings.TrimSpace(holdID)
	if holdID == "" {
		return Hold{}, fmt.Errorf("%w: hold_id is required", ErrInvalidInput)
	}

	var (
		h          Hold
		statusStr  string
		expiresRaw string
		createdRaw string
		updatedRaw string
	)
	err := m.db.QueryRowContext(
		ctx,
		`SELECT id, resource_type, resource_key, owner_key, quantity, status,
	expires_at, created_at, updated_at
FROM commerce_holds
WHERE id = ?`,
		holdID,
	).Scan(
		&h.ID,
		&h.ResourceType,
		&h.ResourceKey,
		&h.OwnerKey,
		&h.Quantity,
		&statusStr,
		&expiresRaw,
		&createdRaw,
		&updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Hold{}, fmt.Errorf("%w: %s", ErrHoldNotFound, holdID)
		}
		return Hold{}, fmt.Errorf("holds: fetching hold %s: %w", holdID, err)
	}

	h.Status = Status(statusStr)
	if t, parseErr := time.Parse(timeFormat, expiresRaw); parseErr == nil {
		h.ExpiresAt = t
	}
	if t, parseErr := time.Parse(timeFormat, createdRaw); parseErr == nil {
		h.CreatedAt = t
	}
	if t, parseErr := time.Parse(timeFormat, updatedRaw); parseErr == nil {
		h.UpdatedAt = t
	}
	return h, nil
}

// Commit atomically transitions an active, non-expired hold to StatusCommitted.
// Returns ErrHoldNotFound if holdID does not exist, ErrHoldExpired if its TTL
// has elapsed (transitioning it to StatusExpired), or ErrHoldNotActive if it
// was already committed or released.
func (m *Manager) Commit(ctx context.Context, holdID string) error {
	if m == nil || m.db == nil {
		return db.ErrNilDB
	}
	holdID = strings.TrimSpace(holdID)
	if holdID == "" {
		return fmt.Errorf("%w: hold_id is required", ErrInvalidInput)
	}

	var commitErr error
	err := m.db.Atomic(ctx, func(txCtx context.Context) error {
		nowStr := m.now().Format(timeFormat)

		res, err := m.db.ExecContext(
			txCtx,
			`UPDATE commerce_holds
SET status = ?, updated_at = ?
WHERE id = ? AND status = ? AND expires_at > ?`,
			string(StatusCommitted),
			nowStr,
			holdID,
			string(StatusActive),
			nowStr,
		)
		if err != nil {
			return fmt.Errorf("holds: committing hold %s: %w", holdID, err)
		}

		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("holds: checking commit result for %s: %w", holdID, err)
		}
		if affected == 1 {
			return nil
		}

		var statusStr string
		err = m.db.QueryRowContext(
			txCtx,
			`SELECT status FROM commerce_holds WHERE id = ?`,
			holdID,
		).Scan(&statusStr)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrHoldNotFound, holdID)
			}
			return fmt.Errorf("holds: inspecting hold %s: %w", holdID, err)
		}

		switch Status(statusStr) {
		case StatusActive:
			// Status is still active but expires_at <= now; persist StatusExpired
			// before returning ErrHoldExpired outside the transaction callback.
			if _, expErr := m.db.ExecContext(
				txCtx,
				`UPDATE commerce_holds
SET status = ?, updated_at = ?
WHERE id = ? AND status = ? AND expires_at <= ?`,
				string(StatusExpired),
				nowStr,
				holdID,
				string(StatusActive),
				nowStr,
			); expErr != nil {
				return fmt.Errorf("holds: expiring hold %s: %w", holdID, expErr)
			}
			commitErr = fmt.Errorf("%w: %s", ErrHoldExpired, holdID)
			return nil
		case StatusExpired:
			return fmt.Errorf("%w: %s", ErrHoldExpired, holdID)
		default:
			return fmt.Errorf("%w: %s is %s", ErrHoldNotActive, holdID, statusStr)
		}
	})
	if err != nil {
		return err
	}
	return commitErr
}

// Release marks an active hold as StatusReleased. It is idempotent when called
// on an already-released or already-expired hold, returns ErrHoldNotFound if
// holdID does not exist, and returns ErrHoldNotActive if already committed.
func (m *Manager) Release(ctx context.Context, holdID string) error {
	if m == nil || m.db == nil {
		return db.ErrNilDB
	}
	holdID = strings.TrimSpace(holdID)
	if holdID == "" {
		return fmt.Errorf("%w: hold_id is required", ErrInvalidInput)
	}

	return m.db.Atomic(ctx, func(txCtx context.Context) error {
		nowStr := m.now().Format(timeFormat)

		res, err := m.db.ExecContext(
			txCtx,
			`UPDATE commerce_holds
SET status = ?, updated_at = ?
WHERE id = ? AND status = ?`,
			string(StatusReleased),
			nowStr,
			holdID,
			string(StatusActive),
		)
		if err != nil {
			return fmt.Errorf("holds: releasing hold %s: %w", holdID, err)
		}

		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("holds: checking release result for %s: %w", holdID, err)
		}
		if affected == 1 {
			return nil
		}

		var statusStr string
		err = m.db.QueryRowContext(
			txCtx,
			`SELECT status FROM commerce_holds WHERE id = ?`,
			holdID,
		).Scan(&statusStr)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrHoldNotFound, holdID)
			}
			return fmt.Errorf("holds: inspecting hold %s: %w", holdID, err)
		}

		switch Status(statusStr) {
		case StatusReleased, StatusExpired:
			return nil
		default:
			return fmt.Errorf("%w: %s is %s", ErrHoldNotActive, holdID, statusStr)
		}
	})
}

// ExpireStale transitions all active holds whose expires_at <= now to
// StatusExpired and returns the number of transitioned holds.
func (m *Manager) ExpireStale(ctx context.Context) (int64, error) {
	if m == nil || m.db == nil {
		return 0, db.ErrNilDB
	}

	var expired int64
	err := m.db.Atomic(ctx, func(txCtx context.Context) error {
		nowStr := m.now().Format(timeFormat)

		res, execErr := m.db.ExecContext(
			txCtx,
			`UPDATE commerce_holds
SET status = ?, updated_at = ?
WHERE status = ? AND expires_at <= ?`,
			string(StatusExpired),
			nowStr,
			string(StatusActive),
			nowStr,
		)
		if execErr != nil {
			return fmt.Errorf("holds: expiring stale holds: %w", execErr)
		}

		affected, rowsErr := res.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("holds: counting expired holds: %w", rowsErr)
		}
		expired = affected
		return nil
	})
	if err != nil {
		return 0, err
	}
	return expired, nil
}

func validateAcquireInput(in AcquireInput) error {
	if strings.TrimSpace(in.ResourceType) == "" {
		return fmt.Errorf("%w: resource_type is required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.ResourceKey) == "" {
		return fmt.Errorf("%w: resource_key is required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.OwnerKey) == "" {
		return fmt.Errorf("%w: owner_key is required", ErrInvalidInput)
	}
	if in.Quantity <= 0 {
		return fmt.Errorf("%w: quantity must be positive", ErrInvalidInput)
	}
	if in.TotalCapacity < 0 {
		return fmt.Errorf("%w: total_capacity must be non-negative", ErrInvalidInput)
	}
	if in.TTL <= 0 {
		return fmt.Errorf("%w: ttl must be positive", ErrInvalidInput)
	}
	return nil
}
