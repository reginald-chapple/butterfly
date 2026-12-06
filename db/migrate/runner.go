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

package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"butterfly/db"
)

const migrationsTable = "butterfly_migrations"

const createMigrationsTableSQL = `
CREATE TABLE IF NOT EXISTS butterfly_migrations (
	app        TEXT    NOT NULL,
	id         TEXT    NOT NULL,
	seq        INTEGER NOT NULL,
	applied_at TEXT    NOT NULL,
	PRIMARY KEY (app, id)
)`

// Runner executes and inspects migrations from a Registry against a *db.DB.
type Runner struct {
	db       *db.DB
	registry *Registry
	now      func() time.Time
}

// NewRunner constructs a Runner bound to database and registry.
func NewRunner(database *db.DB, registry *Registry) *Runner {
	if registry == nil {
		registry = NewRegistry()
	}
	return &Runner{
		db:       database,
		registry: registry,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// EnsureTable creates the butterfly_migrations tracking table if it does not exist.
func (r *Runner) EnsureTable(ctx context.Context) error {
	if r.db == nil {
		return db.ErrNilDB
	}
	if _, err := r.db.ExecContext(ctx, createMigrationsTableSQL); err != nil {
		return fmt.Errorf("ensuring %s table: %w", migrationsTable, err)
	}
	return nil
}

// Applied returns all recorded migrations ordered by application sequence (oldest first).
// If the tracking table does not yet exist, Applied returns an empty slice without
// creating the table so status/check queries remain strictly read-only.
func (r *Runner) Applied(ctx context.Context) ([]Record, error) {
	if r.db == nil {
		return nil, db.ErrNilDB
	}
	exists, err := r.trackingTableExists(ctx)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}

	rows, err := r.db.QueryContext(ctx,
		`SELECT app, id, seq, applied_at FROM butterfly_migrations ORDER BY seq ASC, app ASC, id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("querying applied migrations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var records []Record
	for rows.Next() {
		var (
			rec        Record
			appliedRaw string
		)
		if err := rows.Scan(&rec.Key.App, &rec.Key.ID, &rec.Seq, &appliedRaw); err != nil {
			return nil, fmt.Errorf("scanning migration record: %w", err)
		}
		if parsed, parseErr := time.Parse(time.RFC3339Nano, appliedRaw); parseErr == nil {
			rec.AppliedAt = parsed
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating applied migrations: %w", err)
	}
	return records, nil
}

// Pending returns all registered migrations that have not yet been applied,
// in deterministic topological application order. Read-only.
func (r *Runner) Pending(ctx context.Context) ([]Migration, error) {
	ordered, err := r.registry.Resolve()
	if err != nil {
		return nil, err
	}
	applied, err := r.Applied(ctx)
	if err != nil {
		return nil, err
	}

	appliedSet := make(map[Key]struct{}, len(applied))
	for _, rec := range applied {
		appliedSet[rec.Key] = struct{}{}
	}

	var pending []Migration
	for _, m := range ordered {
		if _, ok := appliedSet[m.Key()]; !ok {
			pending = append(pending, m)
		}
	}
	return pending, nil
}

// Status returns the combined status of all registered migrations in topological
// order plus any orphaned applied records not present in the registry. Read-only.
func (r *Runner) Status(ctx context.Context) ([]StatusEntry, error) {
	ordered, err := r.registry.Resolve()
	if err != nil {
		return nil, err
	}
	applied, err := r.Applied(ctx)
	if err != nil {
		return nil, err
	}

	appliedMap := make(map[Key]Record, len(applied))
	for _, rec := range applied {
		appliedMap[rec.Key] = rec
	}

	entries := make([]StatusEntry, 0, len(ordered))
	registered := make(map[Key]struct{}, len(ordered))
	for _, m := range ordered {
		k := m.Key()
		registered[k] = struct{}{}
		entry := StatusEntry{
			Key:         k,
			Description: m.Description,
		}
		if rec, ok := appliedMap[k]; ok {
			entry.Applied = true
			entry.AppliedAt = rec.AppliedAt
		}
		entries = append(entries, entry)
	}

	for _, rec := range applied {
		if _, ok := registered[rec.Key]; !ok {
			entries = append(entries, StatusEntry{
				Key:       rec.Key,
				Applied:   true,
				AppliedAt: rec.AppliedAt,
				Orphaned:  true,
			})
		}
	}

	return entries, nil
}

// Up applies all pending migrations in deterministic topological order and
// returns the keys of migrations applied during this call.
func (r *Runner) Up(ctx context.Context) ([]Key, error) {
	if r.db == nil {
		return nil, db.ErrNilDB
	}
	ordered, err := r.registry.Resolve()
	if err != nil {
		return nil, err
	}
	if err := r.EnsureTable(ctx); err != nil {
		return nil, err
	}

	appliedRecords, err := r.Applied(ctx)
	if err != nil {
		return nil, err
	}
	appliedSet := make(map[Key]struct{}, len(appliedRecords))
	var maxSeq int64
	for _, rec := range appliedRecords {
		appliedSet[rec.Key] = struct{}{}
		if rec.Seq > maxSeq {
			maxSeq = rec.Seq
		}
	}

	var newlyApplied []Key
	for _, m := range ordered {
		k := m.Key()
		if _, ok := appliedSet[k]; ok {
			continue
		}

		maxSeq++
		if err := r.applyOne(ctx, m, maxSeq); err != nil {
			return newlyApplied, fmt.Errorf("applying migration %s: %w", k, err)
		}
		appliedSet[k] = struct{}{}
		newlyApplied = append(newlyApplied, k)
	}

	return newlyApplied, nil
}

// Rollback reverts the last steps applied migrations in reverse application
// order, returning the keys rolled back.
func (r *Runner) Rollback(ctx context.Context, steps int) ([]Key, error) {
	if r.db == nil {
		return nil, db.ErrNilDB
	}
	if steps < 1 {
		return nil, ErrInvalidRollbackSteps
	}

	appliedRecords, err := r.Applied(ctx)
	if err != nil {
		return nil, err
	}
	if len(appliedRecords) == 0 {
		return nil, nil
	}

	count := min(steps, len(appliedRecords))
	// Pre-validate every migration in the rollback window before executing any
	// down migration so we fail fast on unregistered or irreversible migrations.
	targets := make([]Migration, 0, count)
	for i := range count {
		rec := appliedRecords[len(appliedRecords)-1-i]
		m, ok := r.registry.Get(rec.Key)
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrUnknownApplied, rec.Key)
		}
		if !m.IsReversible(r.db.Dialect()) {
			return nil, fmt.Errorf("%w: %s has no DownSQL or DownFn for dialect %s", ErrIrreversibleMigration, rec.Key, r.db.Dialect())
		}
		targets = append(targets, m)
	}

	var rolledBack []Key
	for _, m := range targets {
		if err := r.revertOne(ctx, m); err != nil {
			return rolledBack, fmt.Errorf("rolling back migration %s: %w", m.Key(), err)
		}
		rolledBack = append(rolledBack, m.Key())
	}
	return rolledBack, nil
}

func (r *Runner) applyOne(ctx context.Context, m Migration, seq int64) error {
	sqlText := m.UpSQL.ForDialect(r.db.Dialect())
	run := func(execCtx context.Context) error {
		if err := r.execStatements(execCtx, sqlText); err != nil {
			return err
		}
		if m.UpFn != nil {
			if err := m.UpFn(execCtx, r.db); err != nil {
				return err
			}
		}
		_, err := r.db.ExecContext(
			execCtx,
			`INSERT INTO butterfly_migrations (app, id, seq, applied_at) VALUES (?, ?, ?, ?)`,
			m.App, m.ID, seq, r.now().Format(time.RFC3339Nano),
		)
		if err != nil {
			return fmt.Errorf("recording migration %s: %w", m.Key(), err)
		}
		return nil
	}

	if m.NonAtomic {
		return run(ctx)
	}
	return r.db.Atomic(ctx, run)
}

func (r *Runner) revertOne(ctx context.Context, m Migration) error {
	sqlText := m.DownSQL.ForDialect(r.db.Dialect())
	run := func(execCtx context.Context) error {
		if m.DownFn != nil {
			if err := m.DownFn(execCtx, r.db); err != nil {
				return err
			}
		}
		if err := r.execStatements(execCtx, sqlText); err != nil {
			return err
		}
		_, err := r.db.ExecContext(
			execCtx,
			`DELETE FROM butterfly_migrations WHERE app = ? AND id = ?`,
			m.App, m.ID,
		)
		if err != nil {
			return fmt.Errorf("deleting migration record %s: %w", m.Key(), err)
		}
		return nil
	}

	if m.NonAtomic {
		return run(ctx)
	}
	return r.db.Atomic(ctx, run)
}

func (r *Runner) execStatements(ctx context.Context, rawSQL string) error {
	stmts := splitSQLStatements(rawSQL)
	for i, stmt := range stmts {
		if _, err := r.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("statement %d failed: %w", i+1, err)
		}
	}
	return nil
}

func (r *Runner) trackingTableExists(ctx context.Context) (bool, error) {
	switch r.db.Dialect() {
	case db.DialectSQLite:
		var name string
		err := r.db.QueryRowContext(
			ctx,
			`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`,
			migrationsTable,
		).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("checking sqlite tracking table: %w", err)
		}
		return true, nil

	case db.DialectPostgres:
		var exists bool
		err := r.db.QueryRowContext(
			ctx,
			`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?)`,
			migrationsTable,
		).Scan(&exists)
		if err != nil {
			return false, fmt.Errorf("checking postgres tracking table: %w", err)
		}
		return exists, nil

	default:
		return false, fmt.Errorf("%w: %s", db.ErrUnsupportedDialect, r.db.Dialect())
	}
}

// splitSQLStatements splits a SQL script on top-level semicolons while
// respecting single-quoted strings, double-quoted identifiers, line/block
// comments, and PostgreSQL dollar-quoted blocks ($tag$...$tag$).
func splitSQLStatements(script string) []string {
	if strings.TrimSpace(script) == "" {
		return nil
	}

	var (
		stmts []string
		start int
		n     = len(script)
		i     = 0
	)

	for i < n {
		ch := script[i]

		if ch == '\'' {
			i++
			for i < n {
				if script[i] == '\'' {
					i++
					if i < n && script[i] == '\'' {
						i++
						continue
					}
					break
				}
				i++
			}
			continue
		}

		if ch == '"' {
			i++
			for i < n {
				if script[i] == '"' {
					i++
					if i < n && script[i] == '"' {
						i++
						continue
					}
					break
				}
				i++
			}
			continue
		}

		if ch == '-' && i+1 < n && script[i+1] == '-' {
			i += 2
			for i < n && script[i] != '\n' {
				i++
			}
			continue
		}

		if ch == '/' && i+1 < n && script[i+1] == '*' {
			i += 2
			for i+1 < n && !(script[i] == '*' && script[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			continue
		}

		if ch == '$' {
			if tag, endIdx, ok := matchDollarTag(script, i); ok {
				closePos := strings.Index(script[endIdx:], tag)
				if closePos >= 0 {
					i = endIdx + closePos + len(tag)
					continue
				}
				i = n
				continue
			}
		}

		if ch == ';' {
			if trimmed := strings.TrimSpace(script[start:i]); trimmed != "" && !isCommentOnly(trimmed) {
				stmts = append(stmts, trimmed)
			}
			i++
			start = i
			continue
		}

		i++
	}

	if trimmed := strings.TrimSpace(script[start:]); trimmed != "" && !isCommentOnly(trimmed) {
		stmts = append(stmts, trimmed)
	}
	return stmts
}

func matchDollarTag(s string, start int) (string, int, bool) {
	if start >= len(s) || s[start] != '$' {
		return "", 0, false
	}
	j := start + 1
	if j < len(s) && s[j] == '$' {
		return "$$", j + 1, true
	}
	if j >= len(s) || !((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || s[j] == '_') {
		return "", 0, false
	}
	j++
	for j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9') || s[j] == '_') {
		j++
	}
	if j < len(s) && s[j] == '$' {
		return s[start : j+1], j + 1, true
	}
	return "", 0, false
}

func isCommentOnly(s string) bool {
	for {
		s = strings.TrimSpace(s)
		if s == "" {
			return true
		}
		if strings.HasPrefix(s, "--") {
			if idx := strings.IndexByte(s, '\n'); idx >= 0 {
				s = s[idx+1:]
				continue
			}
			return true
		}
		if strings.HasPrefix(s, "/*") {
			if idx := strings.Index(s[2:], "*/"); idx >= 0 {
				s = s[2+idx+2:]
				continue
			}
			return true
		}
		return false
	}
}
