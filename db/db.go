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

package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // Register PostgreSQL driver "pgx".
	_ "modernc.org/sqlite"             // Register pure-Go SQLite driver "sqlite".

	"butterfly/config"
)

const (
	defaultBusyTimeout     = 5 * time.Second
	defaultReadMaxOpen     = 10
	defaultReadMaxIdle     = 5
	defaultConnMaxLifetime = 30 * time.Minute
	defaultConnMaxIdleTime = 5 * time.Minute
)

// Executor is the common query interface satisfied by *db.DB, *sql.DB, and *sql.Tx.
type Executor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// DB is Butterfly's dialect-aware database handle.
//
// For file-backed SQLite, DB maintains a serialized single-connection write pool
// and a separate concurrent read pool with WAL mode, foreign_keys=ON,
// busy_timeout, and synchronous=NORMAL enabled on every connection.
//
// For in-memory SQLite (:memory:), DB shares a single persistent connection so
// schema and data stay visible across all queries without SQLITE_BUSY/SQLITE_LOCKED.
//
// For PostgreSQL, DB uses pgx/v5's stdlib driver with a standard connection pool.
type DB struct {
	dialect  Dialect
	writeDB  *sql.DB
	readDB   *sql.DB
	inMemory bool
}

// Open initializes and verifies a dialect-aware DB from cfg.
func Open(ctx context.Context, cfg config.DatabaseConfig) (*DB, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(cfg.DSN) == "" {
		return nil, ErrEmptyDSN
	}

	dialect, err := InferDialect(cfg.Driver, cfg.DSN)
	if err != nil {
		return nil, err
	}

	switch dialect {
	case DialectSQLite:
		return openSQLite(ctx, cfg)
	case DialectPostgres:
		return openPostgres(ctx, cfg)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedDialect, dialect)
	}
}

// OpenMemory opens an isolated in-memory SQLite database with foreign_keys=ON
// and busy_timeout enabled, ideal for fast unit and integration tests.
func OpenMemory(ctx context.Context) (*DB, error) {
	return Open(ctx, config.DatabaseConfig{
		Driver:       string(DialectSQLite),
		DSN:          ":memory:",
		MaxOpenConns: 1,
		MaxIdleConns: 1,
		BusyTimeout:  defaultBusyTimeout,
	})
}

func openSQLite(ctx context.Context, cfg config.DatabaseConfig) (*DB, error) {
	busyTimeout := cfg.BusyTimeout
	if busyTimeout <= 0 {
		busyTimeout = defaultBusyTimeout
	}
	inMem := isSQLiteMemoryDSN(cfg.DSN)
	dsn := buildSQLiteDSN(cfg.DSN, busyTimeout, !inMem)

	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite write pool: %w", err)
	}

	// Always serialize writes through a single pooled connection in Go to
	// eliminate in-process SQLITE_BUSY contention.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	if inMem {
		// Never recycle the single connection backing an in-memory database,
		// otherwise SQLite destroys the database when the connection closes.
		writeDB.SetConnMaxLifetime(0)
		writeDB.SetConnMaxIdleTime(0)
	} else {
		writeDB.SetConnMaxLifetime(effectiveDuration(cfg.ConnMaxLifetime, defaultConnMaxLifetime))
		writeDB.SetConnMaxIdleTime(defaultConnMaxIdleTime)
	}

	if err := writeDB.PingContext(ctx); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("pinging sqlite write pool: %w", err)
	}

	// Ensure PRAGMAs are active even if the user provided a bare :memory: DSN
	// where URI query parameters are not parsed by SQLite.
	if err := applySQLitePragmas(ctx, writeDB, busyTimeout, !inMem); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("configuring sqlite pragmas: %w", err)
	}

	if inMem {
		return &DB{
			dialect:  DialectSQLite,
			writeDB:  writeDB,
			readDB:   writeDB,
			inMemory: true,
		}, nil
	}

	readDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("opening sqlite read pool: %w", err)
	}

	maxOpen := cfg.MaxOpenConns
	if maxOpen < 1 {
		maxOpen = defaultReadMaxOpen
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle < 0 {
		maxIdle = defaultReadMaxIdle
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}

	readDB.SetMaxOpenConns(maxOpen)
	readDB.SetMaxIdleConns(maxIdle)
	readDB.SetConnMaxLifetime(effectiveDuration(cfg.ConnMaxLifetime, defaultConnMaxLifetime))
	readDB.SetConnMaxIdleTime(defaultConnMaxIdleTime)

	if err := readDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("pinging sqlite read pool: %w", err)
	}

	return &DB{
		dialect:  DialectSQLite,
		writeDB:  writeDB,
		readDB:   readDB,
		inMemory: false,
	}, nil
}

func openPostgres(ctx context.Context, cfg config.DatabaseConfig) (*DB, error) {
	pool, err := sql.Open("pgx", cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("opening postgres pool: %w", err)
	}

	maxOpen := cfg.MaxOpenConns
	if maxOpen < 1 {
		maxOpen = defaultReadMaxOpen
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle < 0 {
		maxIdle = defaultReadMaxIdle
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}

	pool.SetMaxOpenConns(maxOpen)
	pool.SetMaxIdleConns(maxIdle)
	pool.SetConnMaxLifetime(effectiveDuration(cfg.ConnMaxLifetime, defaultConnMaxLifetime))
	pool.SetConnMaxIdleTime(defaultConnMaxIdleTime)

	if err := pool.PingContext(ctx); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("pinging postgres: %w", err)
	}

	return &DB{
		dialect: DialectPostgres,
		writeDB: pool,
		readDB:  pool,
	}, nil
}

// Dialect returns the active SQL dialect (DialectSQLite or DialectPostgres).
func (d *DB) Dialect() Dialect {
	return d.dialect
}

// IsInMemory reports whether d is backed by an in-memory SQLite database.
func (d *DB) IsInMemory() bool {
	return d.inMemory
}

// Rebind translates bind placeholders in query for d's active dialect.
func (d *DB) Rebind(query string) string {
	return d.dialect.Rebind(query)
}

// Writer returns the underlying *sql.DB pool used for writes and transactions.
func (d *DB) Writer() *sql.DB {
	return d.writeDB
}

// Reader returns the underlying *sql.DB pool used for concurrent read queries.
func (d *DB) Reader() *sql.DB {
	return d.readDB
}

// PingContext verifies connectivity to the underlying database pool(s).
func (d *DB) PingContext(ctx context.Context) error {
	if d == nil || d.writeDB == nil {
		return ErrNilDB
	}
	if err := d.writeDB.PingContext(ctx); err != nil {
		return fmt.Errorf("pinging database writer: %w", err)
	}
	if d.readDB != nil && d.readDB != d.writeDB {
		if err := d.readDB.PingContext(ctx); err != nil {
			return fmt.Errorf("pinging database reader: %w", err)
		}
	}
	return nil
}

// Close closes the database connection pool(s). Safe to call multiple times.
func (d *DB) Close() error {
	if d == nil {
		return nil
	}
	var errs []error
	if d.readDB != nil && d.readDB != d.writeDB {
		if err := d.readDB.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing read pool: %w", err))
		}
	}
	if d.writeDB != nil {
		if err := d.writeDB.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing write pool: %w", err))
		}
	}
	return errors.Join(errs...)
}

// ExecContext executes a statement that does not return rows, automatically
// rebinding placeholders and participating in any active Atomic transaction in ctx.
func (d *DB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if d == nil || d.writeDB == nil {
		return nil, ErrNilDB
	}
	rebound := d.Rebind(query)
	if tx := d.activeTx(ctx); tx != nil {
		return tx.ExecContext(ctx, rebound, args...)
	}
	return d.writeDB.ExecContext(ctx, rebound, args...)
}

// QueryContext executes a query that returns rows, automatically rebinding
// placeholders, participating in any active Atomic transaction in ctx, and
// routing read-only SQLite queries to the concurrent read pool when outside a transaction.
func (d *DB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if d == nil || d.writeDB == nil {
		return nil, ErrNilDB
	}
	rebound := d.Rebind(query)
	if tx := d.activeTx(ctx); tx != nil {
		return tx.QueryContext(ctx, rebound, args...)
	}
	if d.readDB != d.writeDB && isReadOnlyQuery(query) {
		return d.readDB.QueryContext(ctx, rebound, args...)
	}
	return d.writeDB.QueryContext(ctx, rebound, args...)
}

// QueryRowContext executes a query expected to return at most one row,
// automatically rebinding placeholders, participating in any active Atomic
// transaction in ctx, and routing read-only SQLite queries to the read pool.
func (d *DB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	rebound := d.Rebind(query)
	if tx := d.activeTx(ctx); tx != nil {
		return tx.QueryRowContext(ctx, rebound, args...)
	}
	if d.readDB != d.writeDB && isReadOnlyQuery(query) {
		return d.readDB.QueryRowContext(ctx, rebound, args...)
	}
	return d.writeDB.QueryRowContext(ctx, rebound, args...)
}

func isSQLiteMemoryDSN(dsn string) bool {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == ":memory:" {
		return true
	}
	lower := strings.ToLower(trimmed)
	return strings.Contains(lower, "mode=memory") || strings.HasPrefix(lower, "file::memory:")
}

func buildSQLiteDSN(raw string, busyTimeout time.Duration, enableWAL bool) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == ":memory:" {
		// Keep bare :memory: intact; pragmas are applied directly on the single connection.
		return trimmed
	}

	busyMS := max(int(busyTimeout.Milliseconds()), 1)

	pragmas := []string{
		"foreign_keys(ON)",
		fmt.Sprintf("busy_timeout(%d)", busyMS),
	}
	if enableWAL {
		pragmas = append(pragmas, "journal_mode(WAL)", "synchronous(NORMAL)")
	}

	base, rawQuery, hasQuery := strings.Cut(trimmed, "?")
	values := url.Values{}
	if hasQuery {
		if parsed, err := url.ParseQuery(rawQuery); err == nil {
			values = parsed
		}
	}

	existing := values["_pragma"]
	hasPragma := func(prefix string) bool {
		lowerPrefix := strings.ToLower(prefix)
		for _, p := range existing {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), lowerPrefix) {
				return true
			}
		}
		return false
	}

	for _, p := range pragmas {
		name, _, _ := strings.Cut(p, "(")
		if !hasPragma(name) {
			values.Add("_pragma", p)
		}
	}

	// Ensure modernc.org/sqlite recognizes URI query parameters cleanly.
	if !strings.HasPrefix(strings.ToLower(base), "file:") {
		base = "file:" + base
	}
	return base + "?" + values.Encode()
}

func applySQLitePragmas(ctx context.Context, conn *sql.DB, busyTimeout time.Duration, enableWAL bool) error {
	busyMS := max(int(busyTimeout.Milliseconds()), 1)
	stmts := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = " + strconv.Itoa(busyMS),
	}
	if enableWAL {
		stmts = append(stmts,
			"PRAGMA journal_mode = WAL",
			"PRAGMA synchronous = NORMAL",
		)
	}
	for _, stmt := range stmts {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("executing %q: %w", stmt, err)
		}
	}
	return nil
}

func effectiveDuration(v, fallback time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return fallback
}

// isReadOnlyQuery inspects the first SQL token (skipping leading whitespace and
// comments) and returns true only for read-only statements so write statements
// with RETURNING clauses (e.g. INSERT ... RETURNING) still serialize on writeDB.
func isReadOnlyQuery(query string) bool {
	s := stripLeadingSQLComments(query)
	if s == "" {
		return false
	}
	token := firstSQLWord(s)
	switch token {
	case "SELECT", "EXPLAIN", "VALUES":
		return true
	case "PRAGMA":
		// PRAGMA foo = bar mutates state; bare PRAGMA foo is read-only.
		return !strings.Contains(s, "=")
	case "WITH":
		upper := strings.ToUpper(s)
		// Conservative: if a CTE contains any write keyword, send it to writeDB.
		for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "REPLACE"} {
			if containsSQLKeyword(upper, kw) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func stripLeadingSQLComments(s string) string {
	for {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "--") {
			if idx := strings.IndexByte(s, '\n'); idx >= 0 {
				s = s[idx+1:]
				continue
			}
			return ""
		}
		if strings.HasPrefix(s, "/*") {
			if idx := strings.Index(s[2:], "*/"); idx >= 0 {
				s = s[2+idx+2:]
				continue
			}
			return ""
		}
		return s
	}
}

func firstSQLWord(s string) string {
	end := 0
	for end < len(s) && ((s[end] >= 'a' && s[end] <= 'z') || (s[end] >= 'A' && s[end] <= 'Z')) {
		end++
	}
	return strings.ToUpper(s[:end])
}

func containsSQLKeyword(upper, kw string) bool {
	offset := 0
	for {
		idx := strings.Index(upper[offset:], kw)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		leftOK := pos == 0 || !isIdentPart(upper[pos-1])
		rightPos := pos + len(kw)
		rightOK := rightPos >= len(upper) || !isIdentPart(upper[rightPos])
		if leftOK && rightOK {
			return true
		}
		offset = pos + len(kw)
	}
}
