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
	"fmt"
	"log/slog"

	"butterfly/app"
	"butterfly/config"
)

// AppName is the canonical registry name for Butterfly's built-in database app.
const AppName = "db"

// App integrates *db.DB into app.Engine's lifecycle and dependency container.
// During Init it opens (or wires an injected) *db.DB and provides it via
// app.Provide(e, database). During Shutdown it closes the pool if owned.
type App struct {
	db       *DB
	owned    bool
	override *config.DatabaseConfig
}

// AppOption customizes db.App.
type AppOption func(*App)

// WithDB injects an already-opened *DB (for example an isolated in-memory DB
// in tests). The injected DB is not closed by App.Shutdown unless owned.
func WithDB(database *DB) AppOption {
	return func(a *App) {
		if database != nil {
			a.db = database
			a.owned = false
		}
	}
}

// WithDatabaseConfig overrides e.Config().Database when opening the DB.
func WithDatabaseConfig(cfg config.DatabaseConfig) AppOption {
	return func(a *App) {
		cp := cfg
		a.override = &cp
	}
}

// NewApp constructs a pluggable db.App ready to register with app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{owned: true}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "db".
func (a *App) Name() string { return AppName }

// DB returns the managed *DB instance (available after Init or if injected via WithDB).
func (a *App) DB() *DB { return a.db }

// Init opens the database connection (unless injected via WithDB) and registers
// *db.DB in the Engine's typed dependency container.
func (a *App) Init(ctx context.Context, e *app.Engine) error {
	if a.db == nil {
		cfg := e.Config().Database
		if a.override != nil {
			cfg = *a.override
		}
		opened, err := Open(ctx, cfg)
		if err != nil {
			return fmt.Errorf("opening database: %w", err)
		}
		a.db = opened
		a.owned = true
	}

	if err := app.Provide(e, a.db); err != nil {
		if a.owned {
			_ = a.db.Close()
			a.db = nil
		}
		return fmt.Errorf("providing database handle: %w", err)
	}

	e.Logger().Debug("database initialized",
		slog.String("dialect", a.db.Dialect().String()),
		slog.Bool("in_memory", a.db.IsInMemory()),
	)
	return nil
}

// Shutdown closes the database connection pool if opened by this App.
func (a *App) Shutdown(_ context.Context) error {
	if !a.owned || a.db == nil {
		return nil
	}
	err := a.db.Close()
	a.db = nil
	return err
}
