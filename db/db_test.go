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

package db_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/config"
	"butterfly/db"
)

func TestOpenSQLite_FilePragmasAndPools(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.sqlite")
	database, err := db.Open(ctx, config.DatabaseConfig{
		Driver:       config.DriverSQLite,
		DSN:          dbPath,
		MaxOpenConns: 8,
		MaxIdleConns: 4,
		BusyTimeout:  5 * time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	assert.Equal(t, db.DialectSQLite, database.Dialect())
	assert.False(t, database.IsInMemory())
	assert.NotSame(t, database.Writer(), database.Reader(), "file-backed SQLite must use separate write and read pools")

	// Verify WAL mode, foreign_keys=ON, busy_timeout=5000, synchronous=NORMAL (1).
	var journalMode string
	require.NoError(t, database.Writer().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode))
	assert.Equal(t, "wal", strings.ToLower(journalMode))

	var foreignKeys int
	require.NoError(t, database.Writer().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys))
	assert.Equal(t, 1, foreignKeys)

	var busyTimeout int
	require.NoError(t, database.Writer().QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout))
	assert.Equal(t, 5000, busyTimeout)

	var synchronous int
	require.NoError(t, database.Writer().QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous))
	assert.Equal(t, 1, synchronous, "synchronous=NORMAL corresponds to 1 in SQLite")

	// Verify reader connections also get foreign_keys=ON via DSN pragmas.
	var readerFK int
	require.NoError(t, database.Reader().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&readerFK))
	assert.Equal(t, 1, readerFK)

	// Verify foreign key constraint enforcement actually rejects orphaned rows.
	_, err = database.ExecContext(ctx, `
		CREATE TABLE parents (id INTEGER PRIMARY KEY);
		CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES parents(id));
	`)
	require.NoError(t, err)

	_, err = database.ExecContext(ctx, `INSERT INTO children (id, parent_id) VALUES (1, 999)`)
	require.Error(t, err, "foreign key constraint violation must fail")
}

func TestOpenSQLite_ConcurrentWritesAndReadsNoBusy(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "concurrent.sqlite")
	database, err := db.Open(ctx, config.DatabaseConfig{
		Driver:       config.DriverSQLite,
		DSN:          dbPath,
		MaxOpenConns: 8,
		MaxIdleConns: 4,
		BusyTimeout:  5 * time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	_, err = database.ExecContext(ctx, `CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, worker INT NOT NULL, seq INT NOT NULL)`)
	require.NoError(t, err)

	const (
		writers       = 12
		writesPerWork = 25
		readers       = 8
	)

	var wg sync.WaitGroup
	errCh := make(chan error, writers*writesPerWork+readers*20)

	// Launch concurrent writers using both direct ExecContext and Atomic transactions.
	for w := range writers {
		wg.Go(func() {
			for i := range writesPerWork {
				var writeErr error
				if i%2 == 0 {
					_, writeErr = database.ExecContext(ctx, `INSERT INTO events (worker, seq) VALUES (?, ?)`, w, i)
				} else {
					writeErr = database.Atomic(ctx, func(txCtx context.Context) error {
						var id int64
						return database.QueryRowContext(txCtx, `INSERT INTO events (worker, seq) VALUES (?, ?) RETURNING id`, w, i).Scan(&id)
					})
				}
				if writeErr != nil {
					errCh <- fmt.Errorf("writer %d seq %d: %w", w, i, writeErr)
					return
				}
			}
		})
	}

	// Launch concurrent WAL readers at the same time.
	for r := range readers {
		wg.Go(func() {
			for range 20 {
				var count int
				if readErr := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&count); readErr != nil {
					errCh <- fmt.Errorf("reader %d: %w", r, readErr)
					return
				}
			}
		})
	}

	wg.Wait()
	close(errCh)

	for e := range errCh {
		require.NoError(t, e)
	}

	var total int
	require.NoError(t, database.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&total))
	assert.Equal(t, writers*writesPerWork, total)
}

func TestOpenSQLite_InsertReturningOutsideTxRoutesToWriter(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "returning.sqlite")
	database, err := db.Open(ctx, config.DatabaseConfig{
		Driver:       config.DriverSQLite,
		DSN:          dbPath,
		MaxOpenConns: 4,
		MaxIdleConns: 2,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	_, err = database.ExecContext(ctx, `CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)`)
	require.NoError(t, err)

	var id int64
	require.NoError(t, database.QueryRowContext(ctx, `INSERT INTO notes (body) VALUES (?) RETURNING id`, "hello").Scan(&id))
	assert.Equal(t, int64(1), id)
}

func TestDBApp_EngineLifecycle(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Env = config.EnvTest
	cfg.Database.DSN = ":memory:"

	dbApp := db.NewApp()
	engine, err := app.New(cfg, app.WithApps(dbApp))
	require.NoError(t, err)

	ctx := t.Context()
	require.NoError(t, engine.Start(ctx))

	resolved, ok := app.Resolve[*db.DB](engine)
	require.True(t, ok)
	require.NotNil(t, resolved)
	require.NoError(t, resolved.PingContext(ctx))

	require.NoError(t, engine.Shutdown(ctx))
}

func TestPostgresParity_WhenConfigured(t *testing.T) {
	pgURL := strings.TrimSpace(os.Getenv("TEST_POSTGRES_URL"))
	if pgURL == "" {
		t.Skip("TEST_POSTGRES_URL not set; skipping PostgreSQL parity test")
	}

	ctx := t.Context()
	database, err := db.Open(ctx, config.DatabaseConfig{
		DSN:          pgURL,
		MaxOpenConns: 5,
		MaxIdleConns: 2,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	assert.Equal(t, db.DialectPostgres, database.Dialect())

	// Verify transparent "?" -> "$1" placeholder rebinding against live PostgreSQL.
	var sum int
	require.NoError(t, database.QueryRowContext(ctx, "SELECT CAST(? AS INT) + CAST(? AS INT)", 17, 25).Scan(&sum))
	assert.Equal(t, 42, sum)
}
