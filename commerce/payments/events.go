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

package payments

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
)

const (
	// MigrationAppName is the Butterfly migration app identifier for commerce/payments.
	MigrationAppName = "commerce_payments"

	eventTimeFormat = time.RFC3339Nano
)

// Migration returns the dialect-safe migration creating commerce_payment_events
// with a UNIQUE(provider, event_id) constraint for at-most-once webhook
// processing on both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         MigrationAppName,
		ID:          "0001_initial",
		Description: "Create commerce_payment_events table for idempotent payment webhook processing",
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS commerce_payment_events (
	id          TEXT PRIMARY KEY,
	provider    TEXT NOT NULL,
	event_id    TEXT NOT NULL,
	event_type  TEXT NOT NULL,
	received_at TEXT NOT NULL,
	UNIQUE (provider, event_id)
);
CREATE INDEX IF NOT EXISTS idx_commerce_payment_events_received_at
	ON commerce_payment_events (received_at);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS commerce_payment_events;`,
		},
	}
}

// EventStore persists processed payment webhook event IDs so duplicate or
// concurrent webhook deliveries are handled at most once.
type EventStore struct {
	db    *db.DB
	mu    sync.RWMutex
	clock func() time.Time
}

// NewEventStore constructs an EventStore backed by database.
func NewEventStore(database *db.DB) (*EventStore, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	return &EventStore{
		db:    database,
		clock: func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetNowFunc overrides the clock used for received_at timestamps (useful for
// deterministic tests). Passing nil resets to time.Now().UTC().
func (s *EventStore) SetNowFunc(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.clock = func() time.Time { return time.Now().UTC() }
		return
	}
	s.clock = fn
}

func (s *EventStore) now() time.Time {
	s.mu.RLock()
	fn := s.clock
	s.mu.RUnlock()
	return fn().UTC()
}

// RecordOnce atomically records (provider, eventID, eventType) inside db.Atomic.
//
// Returns (true, nil) the very first time (provider, eventID) is recorded, and
// (false, nil) for any duplicate or concurrent delivery. When ctx already
// carries an active db.Atomic transaction, the insert participates in that
// transaction so a rollback allows safe retry of the webhook.
func (s *EventStore) RecordOnce(ctx context.Context, provider, eventID, eventType string) (bool, error) {
	if s == nil || s.db == nil {
		return false, db.ErrNilDB
	}
	provider = strings.TrimSpace(provider)
	eventID = strings.TrimSpace(eventID)
	eventType = strings.TrimSpace(eventType)
	if provider == "" || eventID == "" || eventType == "" {
		return false, fmt.Errorf("%w: provider, event_id, and event_type are required", ErrInvalidInput)
	}

	var firstTime bool
	err := s.db.Atomic(ctx, func(txCtx context.Context) error {
		res, execErr := s.db.ExecContext(
			txCtx,
			`INSERT INTO commerce_payment_events (id, provider, event_id, event_type, received_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (provider, event_id) DO NOTHING`,
			uuid.NewString(),
			provider,
			eventID,
			eventType,
			s.now().Format(eventTimeFormat),
		)
		if execErr != nil {
			return fmt.Errorf("payments: recording event %s/%s: %w", provider, eventID, execErr)
		}

		affected, rowsErr := res.RowsAffected()
		if rowsErr != nil {
			return fmt.Errorf("payments: checking recorded rows for %s/%s: %w", provider, eventID, rowsErr)
		}
		firstTime = affected == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return firstTime, nil
}

// Exists reports whether (provider, eventID) has already been recorded.
func (s *EventStore) Exists(ctx context.Context, provider, eventID string) (bool, error) {
	if s == nil || s.db == nil {
		return false, db.ErrNilDB
	}
	provider = strings.TrimSpace(provider)
	eventID = strings.TrimSpace(eventID)
	if provider == "" || eventID == "" {
		return false, fmt.Errorf("%w: provider and event_id are required", ErrInvalidInput)
	}

	var marker int
	err := s.db.QueryRowContext(
		ctx,
		`SELECT 1 FROM commerce_payment_events WHERE provider = ? AND event_id = ? LIMIT 1`,
		provider,
		eventID,
	).Scan(&marker)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("payments: querying event %s/%s: %w", provider, eventID, err)
	}
	return true, nil
}
