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
	"fmt"
	"strings"
	"sync"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/db"
)

// AppName is the canonical registry name for Butterfly's built-in migration app.
const AppName = "migrate"

// CheckIDPendingMigrations is the system check ID emitted when unapplied
// migrations exist in the configured database.
const CheckIDPendingMigrations = "database.E001"

// App integrates *migrate.Registry into app.Engine, discovers migrations from
// all Registrar apps, optionally applies pending migrations on startup, and
// contributes the database.E001 system check.
type App struct {
	registry      *Registry
	extra         []Migration
	autoMigrate   bool
	warnOnPending bool

	engine     *app.Engine
	mu         sync.Mutex
	discovered bool
}

// AppOption customizes migrate.App.
type AppOption func(*App)

// WithRegistry supplies an existing Registry instead of creating a new one.
func WithRegistry(r *Registry) AppOption {
	return func(a *App) {
		if r != nil {
			a.registry = r
		}
	}
}

// WithMigrations registers additional migrations directly on the migration App.
func WithMigrations(migrations ...Migration) AppOption {
	return func(a *App) {
		a.extra = append(a.extra, migrations...)
	}
}

// WithAutoMigrate automatically applies all pending migrations during Ready
// (useful for tests and single-binary quick starts).
func WithAutoMigrate(enabled bool) AppOption {
	return func(a *App) {
		a.autoMigrate = enabled
	}
}

// WithWarnOnPending downgrades database.E001 from SeverityError to
// SeverityWarning when unapplied migrations are detected.
func WithWarnOnPending(warnOnly bool) AppOption {
	return func(a *App) {
		a.warnOnPending = warnOnly
	}
}

// NewApp constructs a pluggable migrate.App ready to register with app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{
		registry: NewRegistry(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "migrate".
func (a *App) Name() string { return AppName }

// Registry returns the underlying migration *Registry.
func (a *App) Registry() *Registry { return a.registry }

// Init registers any explicitly supplied migrations and provides *migrate.Registry
// into the Engine's typed dependency container.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	a.engine = e
	if len(a.extra) > 0 {
		if err := a.registry.Register(a.extra...); err != nil {
			return fmt.Errorf("registering configured migrations: %w", err)
		}
	}
	if err := app.Provide(e, a.registry); err != nil {
		return fmt.Errorf("providing migration registry: %w", err)
	}
	return nil
}

// Ready discovers migrations from all Registrar apps and, when WithAutoMigrate
// is enabled, applies all pending migrations.
func (a *App) Ready(ctx context.Context) error {
	if err := a.ensureDiscovered(); err != nil {
		return err
	}
	if !a.autoMigrate {
		return nil
	}

	database, ok := app.Resolve[*db.DB](a.engine)
	if !ok {
		return fmt.Errorf("auto-migrate requires *db.DB to be provided on engine")
	}
	_, err := NewRunner(database, a.registry).Up(ctx)
	return err
}

// RegisterChecks registers the database.E001 system check verifying that all
// registered migrations have been applied to the active database.
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(checks.Check{
		Name:       "database.migrations",
		Tags:       []string{checks.TagDatabase},
		DeployOnly: false,
		Fn:         a.checkPendingMigrations,
	})
}

func (a *App) checkPendingMigrations(ctx context.Context, e *app.Engine) []checks.Message {
	if e == nil {
		return nil
	}
	if err := a.ensureDiscovered(); err != nil {
		return []checks.Message{
			checks.Error(
				CheckIDPendingMigrations,
				fmt.Sprintf("failed to discover migrations: %v", err),
				"Fix invalid or duplicate migration definitions.",
			).WithObject("db.migrations").WithTag(checks.TagDatabase),
		}
	}
	if a.registry.Len() == 0 {
		return nil
	}

	database, ok := app.Resolve[*db.DB](e)
	if !ok {
		return []checks.Message{
			checks.Error(
				CheckIDPendingMigrations,
				"migrations are registered but no database handle (*db.DB) is configured on the engine.",
				"Register db.NewApp() on the Engine before running migration checks.",
			).WithObject("db.migrations").WithTag(checks.TagDatabase),
		}
	}

	pending, err := NewRunner(database, a.registry).Pending(ctx)
	if err != nil {
		return []checks.Message{
			checks.Error(
				CheckIDPendingMigrations,
				fmt.Sprintf("unable to check pending migrations: %v", err),
				"Verify database connectivity and migration dependency graph.",
			).WithObject("db.migrations").WithTag(checks.TagDatabase),
		}
	}
	if len(pending) == 0 {
		return nil
	}

	keys := make([]string, len(pending))
	for i, m := range pending {
		keys[i] = m.Key().String()
	}

	text := fmt.Sprintf("%d unapplied migration(s): %s.", len(pending), strings.Join(keys, ", "))
	hint := "Run 'butterfly migrate' to apply pending migrations."

	var msg checks.Message
	if a.warnOnPending {
		msg = checks.Warning(CheckIDPendingMigrations, text, hint)
	} else {
		msg = checks.Error(CheckIDPendingMigrations, text, hint)
	}
	return []checks.Message{msg.WithObject("db.migrations").WithTag(checks.TagDatabase)}
}

func (a *App) ensureDiscovered() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.discovered || a.engine == nil {
		return nil
	}
	if err := Discover(a.engine, a.registry); err != nil {
		return err
	}
	a.discovered = true
	return nil
}

// Discover walks every registered app in e and invokes RegisterMigrations(r) on
// any app implementing Registrar.
func Discover(e *app.Engine, r *Registry) error {
	for _, installed := range e.Apps() {
		if reg, ok := installed.(Registrar); ok {
			if err := reg.RegisterMigrations(r); err != nil {
				return fmt.Errorf("app %q failed to register migrations: %w", installed.Name(), err)
			}
		}
	}
	return nil
}
