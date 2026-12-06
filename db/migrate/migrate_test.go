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

package migrate_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
)

func TestRegistry_TopologicalGraphValidation(t *testing.T) {
	t.Parallel()

	t.Run("resolves multi-app diamond dependencies deterministically", func(t *testing.T) {
		t.Parallel()
		reg := migrate.NewRegistry()
		// Register intentionally out of dependency order.
		require.NoError(t, reg.Register(
			migrate.Migration{
				App: "blog", ID: "0001_posts",
				Dependencies: []migrate.Key{{App: "auth", ID: "0001_users"}, {App: "core", ID: "0002_tags"}},
				UpSQL:        migrate.SQL{Shared: "SELECT 1"},
			},
			migrate.Migration{
				App: "core", ID: "0002_tags",
				Dependencies: []migrate.Key{{App: "core", ID: "0001_init"}},
				UpSQL:        migrate.SQL{Shared: "SELECT 1"},
			},
			migrate.Migration{
				App: "auth", ID: "0001_users",
				Dependencies: []migrate.Key{{App: "core", ID: "0001_init"}},
				UpSQL:        migrate.SQL{Shared: "SELECT 1"},
			},
			migrate.Migration{
				App: "core", ID: "0001_init",
				UpSQL: migrate.SQL{Shared: "SELECT 1"},
			},
		))

		ordered, err := reg.Resolve()
		require.NoError(t, err)

		got := make([]string, len(ordered))
		for i, m := range ordered {
			got[i] = m.Key().String()
		}
		assert.Equal(t, []string{
			"core.0001_init",
			"auth.0001_users",
			"core.0002_tags",
			"blog.0001_posts",
		}, got)
	})

	t.Run("detects missing dependency", func(t *testing.T) {
		t.Parallel()
		reg := migrate.NewRegistry()
		require.NoError(t, reg.Register(migrate.Migration{
			App: "blog", ID: "0001_posts",
			Dependencies: []migrate.Key{{App: "auth", ID: "0001_users"}},
			UpSQL:        migrate.SQL{Shared: "SELECT 1"},
		}))

		_, err := reg.Resolve()
		require.ErrorIs(t, err, migrate.ErrMissingDependency)
	})

	t.Run("detects dependency cycle", func(t *testing.T) {
		t.Parallel()
		reg := migrate.NewRegistry()
		require.NoError(t, reg.Register(
			migrate.Migration{
				App: "a", ID: "0001",
				Dependencies: []migrate.Key{{App: "b", ID: "0001"}},
				UpSQL:        migrate.SQL{Shared: "SELECT 1"},
			},
			migrate.Migration{
				App: "b", ID: "0001",
				Dependencies: []migrate.Key{{App: "a", ID: "0001"}},
				UpSQL:        migrate.SQL{Shared: "SELECT 1"},
			},
		))

		_, err := reg.Resolve()
		require.ErrorIs(t, err, migrate.ErrCyclicDependency)
	})

	t.Run("rejects self-dependency and duplicates", func(t *testing.T) {
		t.Parallel()
		reg := migrate.NewRegistry()
		err := reg.Register(migrate.Migration{
			App: "a", ID: "0001",
			Dependencies: []migrate.Key{{App: "a", ID: "0001"}},
			UpSQL:        migrate.SQL{Shared: "SELECT 1"},
		})
		require.ErrorIs(t, err, migrate.ErrCyclicDependency)

		require.NoError(t, reg.Register(migrate.Migration{
			App: "a", ID: "0001",
			UpSQL: migrate.SQL{Shared: "SELECT 1"},
		}))
		err = reg.Register(migrate.Migration{
			App: "a", ID: "0001",
			UpSQL: migrate.SQL{Shared: "SELECT 1"},
		})
		require.ErrorIs(t, err, migrate.ErrDuplicateMigration)
	})
}

func multiAppMigrations() []migrate.Migration {
	return []migrate.Migration{
		{
			App:         "blog",
			ID:          "0001_posts",
			Description: "Create posts table referencing users",
			Dependencies: []migrate.Key{
				{App: "auth", ID: "0001_users"},
			},
			UpSQL: migrate.SQL{
				SQLite: `
					CREATE TABLE posts (
						id INTEGER PRIMARY KEY AUTOINCREMENT,
						user_id INTEGER NOT NULL REFERENCES users(id),
						title TEXT NOT NULL
					);
					CREATE INDEX idx_posts_user_id ON posts(user_id);
				`,
				Postgres: `
					CREATE TABLE posts (
						id BIGSERIAL PRIMARY KEY,
						user_id BIGINT NOT NULL REFERENCES users(id),
						title TEXT NOT NULL
					);
					CREATE INDEX idx_posts_user_id ON posts(user_id);
				`,
			},
			DownSQL: migrate.SQL{
				Shared: `DROP TABLE posts;`,
			},
		},
		{
			App:         "auth",
			ID:          "0001_users",
			Description: "Create users table",
			UpSQL: migrate.SQL{
				SQLite: `
					CREATE TABLE users (
						id INTEGER PRIMARY KEY AUTOINCREMENT,
						email TEXT NOT NULL UNIQUE
					);
				`,
				Postgres: `
					CREATE TABLE users (
						id BIGSERIAL PRIMARY KEY,
						email TEXT NOT NULL UNIQUE
					);
				`,
			},
			DownSQL: migrate.SQL{
				Shared: `DROP TABLE users;`,
			},
		},
		{
			App:         "blog",
			ID:          "0002_seed_welcome",
			Description: "Seed welcome author and post via Go hook",
			Dependencies: []migrate.Key{
				{App: "blog", ID: "0001_posts"},
			},
			UpFn: func(ctx context.Context, database *db.DB) error {
				var userID int64
				if err := database.QueryRowContext(
					ctx,
					`INSERT INTO users (email) VALUES (?) RETURNING id`,
					"admin@butterfly.dev",
				).Scan(&userID); err != nil {
					return err
				}
				_, err := database.ExecContext(
					ctx,
					`INSERT INTO posts (user_id, title) VALUES (?, ?)`,
					userID, "Welcome to Butterfly",
				)
				return err
			},
			DownFn: func(ctx context.Context, database *db.DB) error {
				if _, err := database.ExecContext(ctx, `DELETE FROM posts WHERE title = ?`, "Welcome to Butterfly"); err != nil {
					return err
				}
				_, err := database.ExecContext(ctx, `DELETE FROM users WHERE email = ?`, "admin@butterfly.dev")
				return err
			},
		},
	}
}

func TestRunner_UpStatusAndRollback_SQLite(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	database, err := db.OpenMemory(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(multiAppMigrations()...))

	runner := migrate.NewRunner(database, reg)

	// Read-only Status and Pending before Up must report all pending without creating tracking table.
	pending, err := runner.Pending(ctx)
	require.NoError(t, err)
	require.Len(t, pending, 3)

	var tableCount int
	require.NoError(t, database.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'butterfly_migrations'`,
	).Scan(&tableCount))
	assert.Equal(t, 0, tableCount, "Pending must remain strictly read-only")

	// Apply all migrations.
	applied, err := runner.Up(ctx)
	require.NoError(t, err)
	assert.Equal(t, []migrate.Key{
		{App: "auth", ID: "0001_users"},
		{App: "blog", ID: "0001_posts"},
		{App: "blog", ID: "0002_seed_welcome"},
	}, applied)

	// Verify seeded row exists.
	var title string
	require.NoError(t, database.QueryRowContext(ctx, `SELECT title FROM posts LIMIT 1`).Scan(&title))
	assert.Equal(t, "Welcome to Butterfly", title)

	// Second Up call is a no-op.
	appliedAgain, err := runner.Up(ctx)
	require.NoError(t, err)
	assert.Empty(t, appliedAgain)

	// Status shows all 3 applied.
	statuses, err := runner.Status(ctx)
	require.NoError(t, err)
	require.Len(t, statuses, 3)
	for _, st := range statuses {
		assert.True(t, st.Applied)
		assert.False(t, st.AppliedAt.IsZero())
	}

	// Roll back 2 steps (blog.0002_seed_welcome then blog.0001_posts).
	reverted, err := runner.Rollback(ctx, 2)
	require.NoError(t, err)
	assert.Equal(t, []migrate.Key{
		{App: "blog", ID: "0002_seed_welcome"},
		{App: "blog", ID: "0001_posts"},
	}, reverted)

	// posts table is gone, users table still exists and has 0 rows.
	var userCount int
	require.NoError(t, database.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&userCount))
	assert.Equal(t, 0, userCount)

	_, err = database.QueryContext(ctx, `SELECT COUNT(*) FROM posts`)
	require.Error(t, err, "posts table should have been dropped")

	// Re-apply cleanly.
	reapplied, err := runner.Up(ctx)
	require.NoError(t, err)
	assert.Equal(t, []migrate.Key{
		{App: "blog", ID: "0001_posts"},
		{App: "blog", ID: "0002_seed_welcome"},
	}, reapplied)
}

func TestRunner_AtomicFailureAndIrreversibleRollback(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	database, err := db.OpenMemory(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	boom := errors.New("data backfill failed")
	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(
		migrate.Migration{
			App:   "core",
			ID:    "0001_irrev",
			UpSQL: migrate.SQL{Shared: `CREATE TABLE core_cfg (k TEXT PRIMARY KEY);`},
			// Intentionally no DownSQL/DownFn.
		},
		migrate.Migration{
			App:          "core",
			ID:           "0002_broken",
			Dependencies: []migrate.Key{{App: "core", ID: "0001_irrev"}},
			UpSQL:        migrate.SQL{Shared: `INSERT INTO core_cfg (k) VALUES ('partial');`},
			UpFn: func(context.Context, *db.DB) error {
				return boom
			},
		},
	))

	runner := migrate.NewRunner(database, reg)
	applied, err := runner.Up(ctx)
	require.ErrorIs(t, err, boom)
	assert.Equal(t, []migrate.Key{{App: "core", ID: "0001_irrev"}}, applied)

	// Failed migration 0002_broken must have rolled back its SQL insert atomically.
	var count int
	require.NoError(t, database.QueryRowContext(ctx, `SELECT COUNT(*) FROM core_cfg`).Scan(&count))
	assert.Equal(t, 0, count)

	// Attempting to roll back an irreversible migration must fail cleanly.
	_, err = runner.Rollback(ctx, 1)
	require.ErrorIs(t, err, migrate.ErrIrreversibleMigration)
}

type sampleApp struct{}

func (sampleApp) Name() string { return "sample" }
func (sampleApp) RegisterMigrations(r *migrate.Registry) error {
	return r.Register(migrate.Migration{
		App:     "sample",
		ID:      "0001_init",
		UpSQL:   migrate.SQL{Shared: `CREATE TABLE sample_items (id INTEGER PRIMARY KEY);`},
		DownSQL: migrate.SQL{Shared: `DROP TABLE sample_items;`},
	})
}

func TestMigrateApp_SystemCheckDatabaseE001(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	database, err := db.OpenMemory(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	cfg := config.Default()
	cfg.Env = config.EnvTest
	cfg.Database.DSN = ":memory:"

	// 1. Unapplied migrations must fail startup via database.E001 even when checksApp is registered first.
	e1, err := app.New(cfg, app.WithApps(
		checks.NewApp(),
		db.NewApp(db.WithDB(database)),
		migrate.NewApp(),
		sampleApp{},
	))
	require.NoError(t, err)

	err = e1.Start(ctx)
	require.ErrorIs(t, err, checks.ErrSystemCheckFailed)
	assert.Contains(t, err.Error(), migrate.CheckIDPendingMigrations)
	assert.Contains(t, err.Error(), "sample.0001_init")

	// 2. Apply migrations, then startup passes cleanly.
	migApp := migrate.NewApp()
	e2, err := app.New(cfg, app.WithApps(
		checks.NewApp(checks.WithSkipOnStart(true)),
		db.NewApp(db.WithDB(database)),
		migApp,
		sampleApp{},
	))
	require.NoError(t, err)
	require.NoError(t, e2.Start(ctx))

	_, err = migrate.NewRunner(database, migApp.Registry()).Up(ctx)
	require.NoError(t, err)
	require.NoError(t, e2.Shutdown(ctx))

	// 3. Re-boot with checks enabled -> passes cleanly with 0 issues.
	e3, err := app.New(cfg, app.WithApps(
		checks.NewApp(),
		db.NewApp(db.WithDB(database)),
		migrate.NewApp(),
		sampleApp{},
	))
	require.NoError(t, err)
	require.NoError(t, e3.Start(ctx))
	require.NoError(t, e3.Shutdown(ctx))
}

func TestRunner_PostgresParity_WhenConfigured(t *testing.T) {
	pgURL := strings.TrimSpace(os.Getenv("TEST_POSTGRES_URL"))
	if pgURL == "" {
		t.Skip("TEST_POSTGRES_URL not set; skipping PostgreSQL migration parity test")
	}

	ctx := t.Context()
	database, err := db.Open(ctx, config.DatabaseConfig{
		DSN:          pgURL,
		MaxOpenConns: 1,
		MaxIdleConns: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	// Use an isolated schema per test run so parallel/repeat runs never collide.
	schema := fmt.Sprintf("bf_mig_test_%d", time.Now().UnixNano())
	_, err = database.ExecContext(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = database.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
	})

	_, err = database.ExecContext(ctx, "SET search_path TO "+schema)
	require.NoError(t, err)

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(multiAppMigrations()...))
	runner := migrate.NewRunner(database, reg)

	applied, err := runner.Up(ctx)
	require.NoError(t, err)
	require.Len(t, applied, 3)

	reverted, err := runner.Rollback(ctx, 3)
	require.NoError(t, err)
	require.Len(t, reverted, 3)
}
