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

package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/signal"
	"reflect"
	"slices"
	"sync"
	"syscall"

	"butterfly/config"
	"butterfly/log"
)

// State represents the current lifecycle state of an Engine.
type State int

const (
	StateNew State = iota
	StateStarting
	StateRunning
	StateStopping
	StateStopped
)

// String returns a human-readable lifecycle state name.
func (s State) String() string {
	switch s {
	case StateNew:
		return "new"
	case StateStarting:
		return "starting"
	case StateRunning:
		return "running"
	case StateStopping:
		return "stopping"
	case StateStopped:
		return "stopped"
	default:
		return "unknown"
	}
}

// Engine is the central Butterfly runtime container. It owns configuration,
// structured logging, the ordered App Registry, a typed service container,
// and the deterministic Init -> Ready -> Shutdown lifecycle.
type Engine struct {
	cfg      config.Config
	logger   *slog.Logger
	registry *Registry

	mu          sync.RWMutex
	state       State
	initialized []App
	services    map[reflect.Type]any
}

type engineOptions struct {
	logger *slog.Logger
	apps   []App
}

// Option customizes Engine construction.
type Option func(*engineOptions)

// WithLogger overrides the default logger constructed from cfg.
func WithLogger(logger *slog.Logger) Option {
	return func(o *engineOptions) {
		if logger != nil {
			o.logger = logger
		}
	}
}

// WithApps registers initial apps during Engine construction.
func WithApps(apps ...App) Option {
	return func(o *engineOptions) {
		o.apps = append(o.apps, apps...)
	}
}

// New validates cfg and creates a new Engine ready for app registration.
func New(cfg config.Config, opts ...Option) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	var o engineOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	logger := o.logger
	if logger == nil {
		var err error
		logger, err = log.NewFromConfig(cfg)
		if err != nil {
			return nil, fmt.Errorf("initializing logger: %w", err)
		}
	}

	e := &Engine{
		cfg:      cfg,
		logger:   logger,
		registry: NewRegistry(),
		state:    StateNew,
		services: make(map[reflect.Type]any),
	}

	if len(o.apps) > 0 {
		if err := e.Register(o.apps...); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// Config returns a copy of the Engine's validated configuration.
func (e *Engine) Config() config.Config {
	return e.cfg
}

// Logger returns the Engine's structured logger.
func (e *Engine) Logger() *slog.Logger {
	return e.logger
}

// Registry returns the Engine's App Registry.
func (e *Engine) Registry() *Registry {
	return e.registry
}

// Apps returns a snapshot of all registered apps in registration order.
func (e *Engine) Apps() []App {
	return e.registry.Apps()
}

// State returns the Engine's current lifecycle state.
func (e *Engine) State() State {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state
}

// Register adds one or more apps to the Engine before Start is called.
func (e *Engine) Register(apps ...App) error {
	return e.registry.Register(apps...)
}

// Provide registers a typed service instance in the Engine's dependency container.
// Duplicate registrations for the same type return ErrDuplicateService.
func Provide[T any](e *Engine, svc T) error {
	t := reflect.TypeFor[T]()
	e.mu.Lock()
	defer e.mu.Unlock()

	if _, exists := e.services[t]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateService, t.String())
	}
	e.services[t] = svc
	return nil
}

// Resolve retrieves a typed service from the Engine's dependency container.
func Resolve[T any](e *Engine) (T, bool) {
	t := reflect.TypeFor[T]()
	e.mu.RLock()
	raw, ok := e.services[t]
	e.mu.RUnlock()

	if !ok {
		var zero T
		return zero, false
	}
	val, ok := raw.(T)
	return val, ok
}

// MustResolve retrieves a typed service from the Engine or panics if missing.
func MustResolve[T any](e *Engine) T {
	val, ok := Resolve[T](e)
	if !ok {
		panic(fmt.Sprintf("butterfly/app: service %s not provided", reflect.TypeFor[T]().String()))
	}
	return val
}

// Start freezes the registry and executes Phase 1 (Init) followed by Phase 2 (Ready)
// in deterministic registration order. If any app fails during Init or Ready, Start
// rolls back already-initialized apps in reverse order and transitions to StateStopped.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	if e.state != StateNew {
		state := e.state
		e.mu.Unlock()
		return fmt.Errorf("%w (current state: %s)", ErrAlreadyStarted, state)
	}
	e.state = StateStarting
	e.mu.Unlock()

	e.registry.Freeze()
	apps := e.registry.Apps()

	ctx = log.WithContext(ctx, e.logger)
	var initialized []App

	// Phase 1: Init in registration order.
	for _, a := range apps {
		if initApp, ok := a.(Initializer); ok {
			e.logger.Debug("initializing app", slog.String("app", a.Name()))
			if err := initApp.Init(ctx, e); err != nil {
				rollbackErr := e.rollbackInit(ctx, initialized)
				return errors.Join(fmt.Errorf("init app %q: %w", a.Name(), err), rollbackErr)
			}
		}
		initialized = append(initialized, a)
	}

	e.mu.Lock()
	e.initialized = initialized
	e.mu.Unlock()

	// Phase 2: Ready in registration order (after all apps are initialized).
	for _, a := range apps {
		if readyApp, ok := a.(Readier); ok {
			e.logger.Debug("starting app ready hook", slog.String("app", a.Name()))
			if err := readyApp.Ready(ctx); err != nil {
				rollbackErr := e.rollbackInit(ctx, initialized)
				return errors.Join(fmt.Errorf("ready app %q: %w", a.Name(), err), rollbackErr)
			}
		}
	}

	e.mu.Lock()
	e.state = StateRunning
	e.mu.Unlock()

	e.logger.Info("engine started", slog.Int("apps", len(apps)), slog.String("env", e.cfg.Env))
	return nil
}

// Shutdown gracefully stops all initialized Shutdowner apps in reverse registration
// order (LIFO). Shutdown is idempotent; calling it on a stopped engine returns nil.
func (e *Engine) Shutdown(ctx context.Context) error {
	e.mu.Lock()
	switch e.state {
	case StateStopped:
		e.mu.Unlock()
		return nil
	case StateNew:
		e.state = StateStopped
		e.mu.Unlock()
		return nil
	case StateStopping:
		e.mu.Unlock()
		return nil
	}
	e.state = StateStopping
	apps := slices.Clone(e.initialized)
	e.mu.Unlock()

	shutdownCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := shutdownCtx.Deadline(); !hasDeadline {
		shutdownCtx, cancel = context.WithTimeout(shutdownCtx, e.cfg.Server.ShutdownTimeout)
		defer cancel()
	}

	err := e.shutdownApps(shutdownCtx, apps)

	e.mu.Lock()
	e.state = StateStopped
	e.mu.Unlock()

	e.logger.Info("engine stopped")
	return err
}

// Run starts the Engine, blocks until ctx is canceled or SIGINT/SIGTERM is received,
// and then performs a graceful Shutdown bounded by cfg.Server.ShutdownTimeout.
func (e *Engine) Run(ctx context.Context) error {
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := e.Start(sigCtx); err != nil {
		return err
	}

	<-sigCtx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cfg.Server.ShutdownTimeout)
	defer cancel()
	return e.Shutdown(shutdownCtx)
}

func (e *Engine) rollbackInit(ctx context.Context, initialized []App) error {
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cfg.Server.ShutdownTimeout)
	defer cancel()

	err := e.shutdownApps(shutdownCtx, initialized)

	e.mu.Lock()
	e.initialized = nil
	e.state = StateStopped
	e.mu.Unlock()
	return err
}

func (e *Engine) shutdownApps(ctx context.Context, apps []App) error {
	var errs []error
	for i := len(apps) - 1; i >= 0; i-- {
		a := apps[i]
		if sh, ok := a.(Shutdowner); ok {
			e.logger.Debug("shutting down app", slog.String("app", a.Name()))
			if err := sh.Shutdown(ctx); err != nil {
				errs = append(errs, fmt.Errorf("shutdown app %q: %w", a.Name(), err))
			}
		}
	}
	return errors.Join(errs...)
}
