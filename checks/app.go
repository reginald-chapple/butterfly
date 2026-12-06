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

package checks

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"butterfly/app"
)

// AppName is the canonical registry name for Butterfly's built-in checks app.
const AppName = "checks"

// Registrar is an optional interface that any Butterfly app may implement to
// contribute its own system checks to the framework's checks.Registry.
type Registrar interface {
	RegisterChecks(r *Registry) error
}

// App integrates the system check framework into app.Engine.
// During Init it provides *checks.Registry and registers baseline security checks.
// During Ready it discovers all Registrar apps and runs system checks, aborting
// Engine.Start if any non-silenced check reaches FailLevel (default SeverityError).
type App struct {
	registry       *Registry
	engine         *app.Engine
	includeDefault bool
	deployOverride *bool
	silencedIDs    []string
	failLevel      Severity
	skipOnStart    bool
	discovered     bool
}

// AppOption customizes the checks App.
type AppOption func(*App)

// WithRegistry uses an existing Registry instead of creating a new one.
func WithRegistry(r *Registry) AppOption {
	return func(a *App) {
		if r != nil {
			a.registry = r
		}
	}
}

// WithoutDefaultChecks disables automatic registration of built-in security checks.
func WithoutDefaultChecks() AppOption {
	return func(a *App) {
		a.includeDefault = false
	}
}

// WithDeploy forces deploy-only checks on or off during Engine.Start.
// By default, deploy checks run automatically when cfg.IsProduction() is true.
func WithDeploy(deploy bool) AppOption {
	return func(a *App) {
		a.deployOverride = &deploy
	}
}

// WithSilenced suppresses specific check IDs during Engine.Start.
func WithSilenced(ids ...string) AppOption {
	return func(a *App) {
		a.silencedIDs = append(a.silencedIDs, ids...)
	}
}

// WithFailLevel overrides the minimum severity that aborts startup (default SeverityError).
func WithFailLevel(level Severity) AppOption {
	return func(a *App) {
		a.failLevel = level
	}
}

// WithSkipOnStart registers and discovers checks during Engine startup without
// executing them in Ready (useful for CLI commands such as `butterfly check`).
func WithSkipOnStart(skip bool) AppOption {
	return func(a *App) {
		a.skipOnStart = skip
	}
}

// NewApp constructs a pluggable checks App ready to register with app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{
		registry:       NewRegistry(),
		includeDefault: true,
		failLevel:      SeverityError,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "checks".
func (a *App) Name() string { return AppName }

// Registry returns the underlying check Registry.
func (a *App) Registry() *Registry { return a.registry }

// Init registers baseline security checks (unless disabled) and provides
// *checks.Registry into the Engine's typed dependency container.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	a.engine = e

	if a.includeDefault {
		if err := RegisterDefaultSecurityChecks(a.registry); err != nil {
			return fmt.Errorf("registering default security checks: %w", err)
		}
	}

	if err := app.Provide(e, a.registry); err != nil {
		return fmt.Errorf("providing checks registry: %w", err)
	}
	return nil
}

// Ready discovers Registrar apps and runs system checks before the Engine enters
// StateRunning. Returning an error here aborts Engine.Start and triggers rollback.
func (a *App) Ready(ctx context.Context) error {
	if !a.discovered {
		if err := Discover(a.engine, a.registry); err != nil {
			return err
		}
		a.discovered = true
	}

	if a.skipOnStart {
		return nil
	}

	deploy := a.engine.Config().IsProduction()
	if a.deployOverride != nil {
		deploy = *a.deployOverride
	}

	report := a.registry.Run(ctx, a.engine, RunOptions{
		Deploy:      deploy,
		SilencedIDs: slices.Clone(a.silencedIDs),
		FailLevel:   a.failLevel,
	})

	logger := a.engine.Logger()
	for _, m := range report.Messages {
		attrs := []any{
			slog.String("check_id", m.ID),
			slog.String("object", m.Object),
			slog.String("tag", m.Tag),
			slog.String("hint", m.Hint),
		}
		switch {
		case m.Severity >= SeverityError:
			logger.Error(m.Text, attrs...)
		case m.Severity >= SeverityWarning:
			logger.Warn(m.Text, attrs...)
		default:
			logger.Info(m.Text, attrs...)
		}
	}

	return report.Err()
}

// Discover walks every registered app in e and calls RegisterChecks(r) on any
// app implementing Registrar.
func Discover(e *app.Engine, r *Registry) error {
	for _, installed := range e.Apps() {
		if reg, ok := installed.(Registrar); ok {
			if err := reg.RegisterChecks(r); err != nil {
				return fmt.Errorf("app %q failed to register checks: %w", installed.Name(), err)
			}
		}
	}
	return nil
}
