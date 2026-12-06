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

// Package migrate provides Butterfly's Django-style app-scoped database
// migration engine with topological dependency resolution, dialect-aware SQL
// and Go migration hooks, rollback support, and the database.E001 system check.
package migrate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"butterfly/db"
)

// Sentinel errors returned by the migration registry, graph resolver, and runner.
var (
	ErrInvalidMigration      = errors.New("invalid migration")
	ErrDuplicateMigration    = errors.New("duplicate migration key")
	ErrMissingDependency     = errors.New("missing migration dependency")
	ErrCyclicDependency      = errors.New("cyclic migration dependency")
	ErrIrreversibleMigration = errors.New("migration is irreversible")
	ErrInvalidRollbackSteps  = errors.New("rollback steps must be >= 1")
	ErrUnknownApplied        = errors.New("applied migration is not registered")
)

// Key uniquely identifies an app-scoped migration (e.g. App:"auth", ID:"0001_initial").
type Key struct {
	App string
	ID  string
}

// String returns the canonical "app.id" representation of k.
func (k Key) String() string {
	return k.App + "." + k.ID
}

// Compare orders keys lexicographically by App then ID.
func (k Key) Compare(other Key) int {
	if c := strings.Compare(k.App, other.App); c != 0 {
		return c
	}
	return strings.Compare(k.ID, other.ID)
}

// SQL holds dialect-specific or shared SQL statements for a migration direction.
// When dialect-specific SQL is non-empty it takes precedence over Shared.
type SQL struct {
	Shared   string
	SQLite   string
	Postgres string
}

// ForDialect returns the SQL text for dialect, falling back to Shared.
func (s SQL) ForDialect(dialect db.Dialect) string {
	switch dialect {
	case db.DialectSQLite:
		if strings.TrimSpace(s.SQLite) != "" {
			return s.SQLite
		}
	case db.DialectPostgres:
		if strings.TrimSpace(s.Postgres) != "" {
			return s.Postgres
		}
	}
	return s.Shared
}

// IsEmpty reports whether no SQL is defined for any dialect.
func (s SQL) IsEmpty() bool {
	return strings.TrimSpace(s.Shared) == "" &&
		strings.TrimSpace(s.SQLite) == "" &&
		strings.TrimSpace(s.Postgres) == ""
}

// Func is an imperative Go migration hook executed inside the migration's
// transaction (unless Migration.NonAtomic is true).
type Func func(ctx context.Context, database *db.DB) error

// Migration defines a single app-scoped schema or data migration.
type Migration struct {
	App          string
	ID           string
	Description  string
	Dependencies []Key
	UpSQL        SQL
	DownSQL      SQL
	UpFn         Func
	DownFn       Func
	// NonAtomic disables wrapping this migration in a database transaction
	// (useful for DDL like PostgreSQL CREATE INDEX CONCURRENTLY).
	NonAtomic bool
}

// Key returns the Migration's unique (App, ID) identifier.
func (m Migration) Key() Key {
	return Key{App: m.App, ID: m.ID}
}

// IsReversible reports whether m has a DownSQL for dialect or a DownFn.
func (m Migration) IsReversible(dialect db.Dialect) bool {
	return strings.TrimSpace(m.DownSQL.ForDialect(dialect)) != "" || m.DownFn != nil
}

// Record represents a row persisted in the butterfly_migrations tracking table.
type Record struct {
	Key       Key
	Seq       int64
	AppliedAt time.Time
}

// StatusEntry describes a migration's current state for `butterfly migrate --status`.
type StatusEntry struct {
	Key         Key
	Description string
	Applied     bool
	AppliedAt   time.Time
	Orphaned    bool
}

// Registrar is an optional interface that any Butterfly app may implement to
// contribute its migrations to the framework's *migrate.Registry.
type Registrar interface {
	RegisterMigrations(r *Registry) error
}

// Registry stores registered migrations across all installed apps.
// It is safe for concurrent use.
type Registry struct {
	mu         sync.RWMutex
	migrations map[Key]Migration
}

// NewRegistry constructs an empty migration Registry.
func NewRegistry() *Registry {
	return &Registry{
		migrations: make(map[Key]Migration),
	}
}

// Register validates and adds one or more migrations atomically.
func (r *Registry) Register(migrations ...Migration) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.migrations == nil {
		r.migrations = make(map[Key]Migration)
	}

	seen := make(map[Key]struct{}, len(migrations))
	normalized := make([]Migration, 0, len(migrations))

	for _, m := range migrations {
		m.App = strings.TrimSpace(m.App)
		m.ID = strings.TrimSpace(m.ID)
		m.Description = strings.TrimSpace(m.Description)

		if m.App == "" || m.ID == "" {
			return fmt.Errorf("%w: app and id must not be empty", ErrInvalidMigration)
		}
		if m.UpSQL.IsEmpty() && m.UpFn == nil {
			return fmt.Errorf("%w: %s must define UpSQL or UpFn", ErrInvalidMigration, m.Key())
		}

		key := m.Key()
		if _, exists := r.migrations[key]; exists {
			return fmt.Errorf("%w: %s", ErrDuplicateMigration, key)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateMigration, key)
		}

		deps := make([]Key, 0, len(m.Dependencies))
		for _, dep := range m.Dependencies {
			dep.App = strings.TrimSpace(dep.App)
			dep.ID = strings.TrimSpace(dep.ID)
			if dep.App == "" || dep.ID == "" {
				return fmt.Errorf("%w: %s has empty dependency key", ErrInvalidMigration, key)
			}
			if dep == key {
				return fmt.Errorf("%w: %s depends on itself", ErrCyclicDependency, key)
			}
			deps = append(deps, dep)
		}
		m.Dependencies = deps

		seen[key] = struct{}{}
		normalized = append(normalized, m)
	}

	for _, m := range normalized {
		r.migrations[m.Key()] = m
	}
	return nil
}

// Get retrieves a registered migration by key.
func (r *Registry) Get(key Key) (Migration, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.migrations[key]
	if !ok {
		return Migration{}, false
	}
	m.Dependencies = slices.Clone(m.Dependencies)
	return m, true
}

// Len returns the total number of registered migrations.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.migrations)
}

// Resolve returns all registered migrations in deterministic topological order
// such that every dependency precedes any migration that depends on it.
func (r *Registry) Resolve() ([]Migration, error) {
	r.mu.RLock()
	snapshot := make(map[Key]Migration, len(r.migrations))
	for k, m := range r.migrations {
		m.Dependencies = slices.Clone(m.Dependencies)
		snapshot[k] = m
	}
	r.mu.RUnlock()

	return resolveGraph(snapshot)
}
