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

package tasks

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"butterfly/db"
	"butterfly/db/migrate"
)

// Migration returns the database migration creating butterfly_tasks and its
// claiming/lease indexes. Compatible with both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         AppName,
		ID:          "0001_initial",
		Description: "Create butterfly_tasks table for transactional outbox background jobs",
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS butterfly_tasks (
	id              TEXT PRIMARY KEY,
	name            TEXT NOT NULL,
	queue           TEXT NOT NULL DEFAULT 'default',
	payload         TEXT NOT NULL,
	status          TEXT NOT NULL,
	priority        INTEGER NOT NULL DEFAULT 0,
	attempts        INTEGER NOT NULL DEFAULT 0,
	max_attempts    INTEGER NOT NULL DEFAULT 5,
	run_at          TEXT NOT NULL,
	locked_by       TEXT,
	locked_until    TEXT,
	last_error      TEXT,
	idempotency_key TEXT UNIQUE,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL,
	started_at      TEXT,
	finished_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_butterfly_tasks_claim
	ON butterfly_tasks (status, queue, run_at, priority DESC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_butterfly_tasks_locked
	ON butterfly_tasks (status, locked_until);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS butterfly_tasks;`,
		},
	}
}

// DBBackend persists background tasks in the butterfly_tasks SQL table on either
// SQLite or PostgreSQL, providing true Transactional Outbox semantics when
// Enqueue is called inside db.Atomic.
type DBBackend struct {
	db *db.DB
}

var _ TransactionalBackend = (*DBBackend)(nil)

// NewDBBackend creates a DBBackend backed by database.
func NewDBBackend(database *db.DB) (*DBBackend, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	return &DBBackend{db: database}, nil
}

// ParticipatesInTx reports whether ctx carries an active transaction on b's DB.
func (b *DBBackend) ParticipatesInTx(ctx context.Context) bool {
	return b.db.InTransaction(ctx)
}

// Enqueue inserts rec into butterfly_tasks. When ctx carries an active *db.DB
// transaction, the insert automatically participates in that transaction.
func (b *DBBackend) Enqueue(ctx context.Context, rec *Record) error {
	var idem any
	if rec.IdempotencyKey != "" {
		idem = rec.IdempotencyKey
	}

	_, err := b.db.ExecContext(ctx, `
INSERT INTO butterfly_tasks (
	id, name, queue, payload, status, priority, attempts, max_attempts,
	run_at, idempotency_key, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID,
		rec.Name,
		rec.Queue,
		string(rec.Payload),
		string(rec.Status),
		rec.Priority,
		rec.Attempts,
		rec.MaxAttempts,
		rec.RunAt.UTC().Format(timeFormat),
		idem,
		rec.CreatedAt.UTC().Format(timeFormat),
		rec.UpdatedAt.UTC().Format(timeFormat),
	)
	if err != nil {
		if isUniqueViolation(err) && rec.IdempotencyKey != "" {
			return ErrDuplicateIdempotencyKey
		}
		return fmt.Errorf("inserting task %q: %w", rec.Name, err)
	}
	return nil
}

// Claim atomically leases the next highest-priority due task (or expired lease)
// matching queues. Uses FOR UPDATE SKIP LOCKED on PostgreSQL and serialized
// transactions with guarded CAS UPDATE on SQLite to prevent double claiming.
func (b *DBBackend) Claim(ctx context.Context, workerID string, queues []string, lease time.Duration, now time.Time) (*Record, error) {
	if len(queues) == 0 {
		queues = []string{DefaultQueue}
	}
	nowUTC := now.UTC()
	nowStr := nowUTC.Format(timeFormat)
	leaseStr := nowUTC.Add(lease).Format(timeFormat)

	var claimed *Record
	err := b.db.Atomic(ctx, func(txCtx context.Context) error {
		placeholders := make([]string, len(queues))
		args := make([]any, 0, len(queues)+2)
		args = append(args, nowStr, nowStr)
		for i, q := range queues {
			placeholders[i] = "?"
			args = append(args, q)
		}

		selectSQL := fmt.Sprintf(`
SELECT id
FROM butterfly_tasks
WHERE (
	(status = 'ready' AND run_at <= ?)
	OR (status = 'running' AND locked_until IS NOT NULL AND locked_until <= ?)
) AND queue IN (%s)
ORDER BY priority DESC, run_at ASC, created_at ASC
LIMIT 1`, strings.Join(placeholders, ", "))

		if b.db.Dialect().IsPostgres() {
			selectSQL += " FOR UPDATE SKIP LOCKED"
		}

		var taskID string
		err := b.db.QueryRowContext(txCtx, selectSQL, args...).Scan(&taskID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("selecting next task: %w", err)
		}

		res, err := b.db.ExecContext(txCtx, `
UPDATE butterfly_tasks
SET status = ?,
    locked_by = ?,
    locked_until = ?,
    attempts = attempts + 1,
    started_at = COALESCE(started_at, ?),
    updated_at = ?
WHERE id = ?
  AND (
	(status = 'ready' AND run_at <= ?)
	OR (status = 'running' AND locked_until IS NOT NULL AND locked_until <= ?)
  )`,
			string(StatusRunning),
			workerID,
			leaseStr,
			nowStr,
			nowStr,
			taskID,
			nowStr,
			nowStr,
		)
		if err != nil {
			return fmt.Errorf("claiming task %s: %w", taskID, err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}

		rec, err := b.getTx(txCtx, taskID)
		if err != nil {
			return err
		}
		claimed = rec
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claimed, nil
}

// Complete marks a leased task as StatusSucceeded.
func (b *DBBackend) Complete(ctx context.Context, id, workerID string, now time.Time) error {
	nowStr := now.UTC().Format(timeFormat)
	_, err := b.db.ExecContext(ctx, `
UPDATE butterfly_tasks
SET status = ?,
    locked_by = NULL,
    locked_until = NULL,
    last_error = NULL,
    updated_at = ?,
    finished_at = ?
WHERE id = ? AND locked_by = ? AND status = ?`,
		string(StatusSucceeded),
		nowStr,
		nowStr,
		id,
		workerID,
		string(StatusRunning),
	)
	if err != nil {
		return fmt.Errorf("completing task %s: %w", id, err)
	}
	return nil
}

// Fail records a failed attempt, either rescheduling for retry or dead-lettering.
func (b *DBBackend) Fail(ctx context.Context, id, workerID, errMsg string, retryAt *time.Time, deadLetter bool, now time.Time) error {
	nowStr := now.UTC().Format(timeFormat)
	if deadLetter || retryAt == nil {
		_, err := b.db.ExecContext(ctx, `
UPDATE butterfly_tasks
SET status = ?,
    locked_by = NULL,
    locked_until = NULL,
    last_error = ?,
    updated_at = ?,
    finished_at = ?
WHERE id = ? AND locked_by = ? AND status = ?`,
			string(StatusDeadLetter),
			errMsg,
			nowStr,
			nowStr,
			id,
			workerID,
			string(StatusRunning),
		)
		if err != nil {
			return fmt.Errorf("dead-lettering task %s: %w", id, err)
		}
		return nil
	}

	_, err := b.db.ExecContext(ctx, `
UPDATE butterfly_tasks
SET status = ?,
    run_at = ?,
    locked_by = NULL,
    locked_until = NULL,
    last_error = ?,
    updated_at = ?
WHERE id = ? AND locked_by = ? AND status = ?`,
		string(StatusReady),
		retryAt.UTC().Format(timeFormat),
		errMsg,
		nowStr,
		id,
		workerID,
		string(StatusRunning),
	)
	if err != nil {
		return fmt.Errorf("retrying task %s: %w", id, err)
	}
	return nil
}

// Get fetches a task record by ID.
func (b *DBBackend) Get(ctx context.Context, id string) (*Record, error) {
	return b.getTx(ctx, id)
}

func (b *DBBackend) getTx(ctx context.Context, id string) (*Record, error) {
	row := b.db.QueryRowContext(ctx, `
SELECT id, name, queue, payload, status, priority, attempts, max_attempts,
       run_at, locked_by, locked_until, last_error, idempotency_key,
       created_at, updated_at, started_at, finished_at
FROM butterfly_tasks
WHERE id = ?`, id)

	rec, err := scanRecord(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTaskNotFound
		}
		return nil, fmt.Errorf("loading task %s: %w", id, err)
	}
	return rec, nil
}

// List queries tasks matching filter ordered by created_at ascending.
func (b *DBBackend) List(ctx context.Context, filter ListFilter) ([]*Record, error) {
	var (
		clauses []string
		args    []any
	)
	if filter.Queue != "" {
		clauses = append(clauses, "queue = ?")
		args = append(args, filter.Queue)
	}
	if filter.Name != "" {
		clauses = append(clauses, "name = ?")
		args = append(args, filter.Name)
	}
	if filter.Status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, string(filter.Status))
	}

	query := `
SELECT id, name, queue, payload, status, priority, attempts, max_attempts,
       run_at, locked_by, locked_until, last_error, idempotency_key,
       created_at, updated_at, started_at, finished_at
FROM butterfly_tasks`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY created_at ASC"
	if filter.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, filter.Limit)
	}

	rows, err := b.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Record
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning task row: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating task rows: %w", err)
	}
	return out, nil
}

// RequeueDeadLetter resets a dead-lettered task back to StatusReady.
func (b *DBBackend) RequeueDeadLetter(ctx context.Context, id string, now time.Time) error {
	nowStr := now.UTC().Format(timeFormat)
	res, err := b.db.ExecContext(ctx, `
UPDATE butterfly_tasks
SET status = ?,
    attempts = 0,
    run_at = ?,
    locked_by = NULL,
    locked_until = NULL,
    last_error = NULL,
    finished_at = NULL,
    updated_at = ?
WHERE id = ? AND status = ?`,
		string(StatusReady),
		nowStr,
		nowStr,
		id,
		string(StatusDeadLetter),
	)
	if err != nil {
		return fmt.Errorf("requeuing dead-letter task %s: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		existing, getErr := b.Get(ctx, id)
		if getErr != nil {
			return getErr
		}
		if existing.Status != StatusDeadLetter {
			return ErrNotDeadLetter
		}
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(s rowScanner) (*Record, error) {
	var (
		rec         Record
		payloadStr  string
		statusStr   string
		runAtStr    string
		lockedBy    sql.NullString
		lockedUntil sql.NullString
		lastErr     sql.NullString
		idemKey     sql.NullString
		createdStr  string
		updatedStr  string
		startedStr  sql.NullString
		finishedStr sql.NullString
	)

	err := s.Scan(
		&rec.ID,
		&rec.Name,
		&rec.Queue,
		&payloadStr,
		&statusStr,
		&rec.Priority,
		&rec.Attempts,
		&rec.MaxAttempts,
		&runAtStr,
		&lockedBy,
		&lockedUntil,
		&lastErr,
		&idemKey,
		&createdStr,
		&updatedStr,
		&startedStr,
		&finishedStr,
	)
	if err != nil {
		return nil, err
	}

	rec.Payload = []byte(payloadStr)
	rec.Status = Status(statusStr)
	rec.LockedBy = lockedBy.String
	rec.LastError = lastErr.String
	rec.IdempotencyKey = idemKey.String

	if t, err := time.Parse(timeFormat, runAtStr); err == nil {
		rec.RunAt = t
	}
	if t, err := time.Parse(timeFormat, createdStr); err == nil {
		rec.CreatedAt = t
	}
	if t, err := time.Parse(timeFormat, updatedStr); err == nil {
		rec.UpdatedAt = t
	}
	if lockedUntil.Valid && lockedUntil.String != "" {
		if t, err := time.Parse(timeFormat, lockedUntil.String); err == nil {
			rec.LockedUntil = &t
		}
	}
	if startedStr.Valid && startedStr.String != "" {
		if t, err := time.Parse(timeFormat, startedStr.String); err == nil {
			rec.StartedAt = &t
		}
	}
	if finishedStr.Valid && finishedStr.String != "" {
		if t, err := time.Parse(timeFormat, finishedStr.String); err == nil {
			rec.FinishedAt = &t
		}
	}
	return &rec, nil
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") ||
		strings.Contains(msg, "duplicate key value violates unique constraint") ||
		strings.Contains(msg, "sqlstate 23505")
}
