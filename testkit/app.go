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

// Package testkit provides Butterfly's fast, isolated in-memory SQLite test
// harness (NewTestApp), typed HTTP API test client (APIClient), and per-test
// transaction rollback helpers, inspired by Django's django.test.
package testkit

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/app"
	"butterfly/checks"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/middleware"
	"butterfly/openapi"
)

var errTestRollback = errors.New("testkit: intentional rollback")

type options struct {
	apps          []app.App
	configHook    func(*config.Config)
	migrations    []migrate.Migration
	middleware    []api.Middleware
	openapiCfg    openapi.Config
	hasOpenAPICfg bool
	autoMigrate   bool
	skipChecks    bool
	logger        *slog.Logger
}

// Option customizes TestApp construction.
type Option func(*options)

// WithApps registers application modules under test.
func WithApps(apps ...app.App) Option {
	return func(o *options) {
		o.apps = append(o.apps, apps...)
	}
}

// WithConfig mutates the test Config before the Engine is created.
func WithConfig(fn func(*config.Config)) Option {
	return func(o *options) {
		o.configHook = fn
	}
}

// WithMigrations registers additional migrations directly on the test migration registry.
func WithMigrations(migrations ...migrate.Migration) Option {
	return func(o *options) {
		o.migrations = append(o.migrations, migrations...)
	}
}

// WithMiddleware appends extra middleware to the API router.
func WithMiddleware(mws ...api.Middleware) Option {
	return func(o *options) {
		o.middleware = append(o.middleware, mws...)
	}
}

// WithOpenAPI overrides the OpenAPI configuration for the test app.
func WithOpenAPI(cfg openapi.Config) Option {
	return func(o *options) {
		o.openapiCfg = cfg
		o.hasOpenAPICfg = true
	}
}

// WithoutAutoMigrate disables automatic migration application during NewTestApp.
func WithoutAutoMigrate() Option {
	return func(o *options) {
		o.autoMigrate = false
	}
}

// WithSkipChecks skips startup system checks during NewTestApp.
func WithSkipChecks(skip bool) Option {
	return func(o *options) {
		o.skipChecks = skip
	}
}

// WithLogger overrides the silent default test logger.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) {
		o.logger = logger
	}
}

// TestApp encapsulates an isolated Butterfly Engine backed by a dedicated
// in-memory SQLite database, applied migrations, and an in-process APIClient.
type TestApp struct {
	engine     *app.Engine
	db         *db.DB
	router     *api.Router
	migrations *migrate.Registry
	client     *APIClient
}

// NewTestApp boots a complete, isolated Butterfly application in milliseconds
// on an in-memory SQLite database with all registered migrations applied and
// automatic teardown registered via t.Cleanup.
func NewTestApp(t testing.TB, opts ...Option) *TestApp {
	t.Helper()

	o := options{
		autoMigrate: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	cfg := config.Default()
	cfg.Env = config.EnvTest
	cfg.Debug = true
	cfg.Database.Driver = config.DriverSQLite
	cfg.Database.DSN = ":memory:"
	cfg.Database.MaxOpenConns = 1
	cfg.Database.MaxIdleConns = 1
	cfg.Tasks.RunWorkers = false
	if o.configHook != nil {
		o.configHook(&cfg)
	}

	logger := o.logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	ctx := t.Context()
	database, err := db.Open(ctx, cfg.Database)
	require.NoError(t, err, "testkit: opening isolated database")

	hasDB, hasMigrate, hasChecks, hasAPI, hasOpenAPI := false, false, false, false, false
	for _, a := range o.apps {
		if a == nil {
			continue
		}
		switch a.Name() {
		case db.AppName:
			hasDB = true
		case migrate.AppName:
			hasMigrate = true
		case checks.AppName:
			hasChecks = true
		case api.AppName:
			hasAPI = true
		case openapi.AppName:
			hasOpenAPI = true
		}
	}

	var installed []app.App
	if !hasDB {
		installed = append(installed, db.NewApp(db.WithDB(database)))
	}
	if !hasMigrate {
		migOpts := []migrate.AppOption{migrate.WithAutoMigrate(o.autoMigrate)}
		if len(o.migrations) > 0 {
			migOpts = append(migOpts, migrate.WithMigrations(o.migrations...))
		}
		installed = append(installed, migrate.NewApp(migOpts...))
	}
	if !hasChecks {
		installed = append(installed, checks.NewApp(checks.WithSkipOnStart(o.skipChecks)))
	}
	if !hasAPI {
		mws := middleware.DefaultStack(cfg, logger)
		if len(o.middleware) > 0 {
			mws = append(mws, o.middleware...)
		}
		installed = append(installed, api.NewApp(
			api.WithMiddleware(mws...),
			api.WithListen(false),
		))
	}
	if !hasOpenAPI {
		oaCfg := openapi.DefaultConfig()
		if o.hasOpenAPICfg {
			oaCfg = o.openapiCfg
		}
		installed = append(installed, openapi.NewApp(oaCfg))
	}
	installed = append(installed, o.apps...)

	engine, err := app.New(cfg, app.WithLogger(logger), app.WithApps(installed...))
	require.NoError(t, err, "testkit: constructing engine")
	require.NoError(t, engine.Start(ctx), "testkit: starting engine")

	t.Cleanup(func() {
		_ = engine.Shutdown(context.Background())
		_ = database.Close()
	})

	resolvedDB, ok := app.Resolve[*db.DB](engine)
	require.True(t, ok, "testkit: *db.DB not available on engine")
	router, ok := app.Resolve[*api.Router](engine)
	require.True(t, ok, "testkit: *api.Router not available on engine")
	migReg, ok := app.Resolve[*migrate.Registry](engine)
	require.True(t, ok, "testkit: *migrate.Registry not available on engine")

	return &TestApp{
		engine:     engine,
		db:         resolvedDB,
		router:     router,
		migrations: migReg,
		client:     NewAPIClient(router),
	}
}

// Engine returns the running *app.Engine.
func (ta *TestApp) Engine() *app.Engine { return ta.engine }

// DB returns the isolated *db.DB handle.
func (ta *TestApp) DB() *db.DB { return ta.db }

// Router returns the wired *api.Router.
func (ta *TestApp) Router() *api.Router { return ta.router }

// Migrations returns the test app's *migrate.Registry.
func (ta *TestApp) Migrations() *migrate.Registry { return ta.migrations }

// Client returns an in-process APIClient bound to the test Router.
func (ta *TestApp) Client() *APIClient { return ta.client }

// WithRollback executes fn inside a transaction (or nested savepoint) and
// unconditionally rolls back all database changes when fn finishes.
func (ta *TestApp) WithRollback(t testing.TB, fn func(ctx context.Context)) {
	t.Helper()
	err := ta.db.Atomic(t.Context(), func(txCtx context.Context) error {
		fn(txCtx)
		return errTestRollback
	})
	if err != nil && !errors.Is(err, errTestRollback) {
		require.NoError(t, err, "testkit: unexpected rollback error")
	}
}

// BeginRollbackTx starts a database transaction (or nested savepoint) and
// registers t.Cleanup to roll it back automatically when t completes.
// Combine with ta.Client().WithContext(txCtx) to run HTTP requests inside the
// rolled-back transaction.
func (ta *TestApp) BeginRollbackTx(t testing.TB) context.Context {
	t.Helper()
	txCtx, handle, err := ta.db.Begin(t.Context())
	require.NoError(t, err, "testkit: beginning rollback transaction")
	t.Cleanup(func() {
		_ = handle.Rollback()
	})
	return txCtx
}
