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

package tasks

import (
	"context"
	"fmt"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/cli"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
)

// AppName is the canonical registry name for Butterfly's built-in tasks app.
const AppName = "tasks"

// Canonical system check IDs for the tasks subsystem.
const (
	CheckIDWorkerConfig  = "tasks.E001"
	CheckIDMemoryBackend = "tasks.W001"
)

// Registrar is an optional interface that any Butterfly app may implement to
// register background task definitions on *tasks.Manager during Ready.
type Registrar interface {
	RegisterTasks(m *Manager) error
}

// AppOption customizes tasks.App.
type AppOption func(*App)

// WithBackend injects an explicit Backend (for example NewMemoryBackend() in tests).
func WithBackend(backend Backend) AppOption {
	return func(a *App) {
		a.backend = backend
	}
}

// WithWorkerConfig overrides the default WorkerConfig for the in-process worker pool.
func WithWorkerConfig(cfg WorkerConfig) AppOption {
	return func(a *App) {
		cp := cfg
		a.workerCfgOverride = &cp
	}
}

// WithAutoStartWorkers explicitly enables or disables starting the in-process
// worker pool during Engine.Start (Ready). When unset, tasks.App follows
// cfg.Tasks.RunWorkers (true in `butterfly serve`, false in one-shot commands
// and testkit.NewTestApp).
func WithAutoStartWorkers(enabled bool) AppOption {
	return func(a *App) {
		a.autoStartOverride = &enabled
	}
}

// WithAppRegistry injects a pre-populated *Registry.
func WithAppRegistry(r *Registry) AppOption {
	return func(a *App) {
		if r != nil {
			a.registry = r
		}
	}
}

// WithAppClock overrides the task Manager clock (useful for tests).
func WithAppClock(fn func() time.Time) AppOption {
	return func(a *App) {
		if fn != nil {
			a.clock = fn
		}
	}
}

// App integrates Butterfly's background task Manager, transactional outbox
// migration, in-process worker pool, `butterfly worker` CLI command, and
// system checks into app.Engine.
type App struct {
	backend           Backend
	registry          *Registry
	clock             func() time.Time
	workerCfgOverride *WorkerConfig
	autoStartOverride *bool

	engine  *app.Engine
	manager *Manager
	worker  *Worker
}

var (
	_ app.App              = (*App)(nil)
	_ app.Initializer      = (*App)(nil)
	_ app.Readier          = (*App)(nil)
	_ app.Shutdowner       = (*App)(nil)
	_ migrate.Registrar    = (*App)(nil)
	_ checks.Registrar     = (*App)(nil)
	_ cli.CommandRegistrar = (*App)(nil)
)

// NewApp constructs a pluggable tasks.App ready to register on *app.Engine.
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

// Name returns "tasks".
func (a *App) Name() string { return AppName }

// Manager returns the wired *Manager after Init.
func (a *App) Manager() *Manager { return a.manager }

// Worker returns the running in-process *Worker (nil if auto-start was disabled).
func (a *App) Worker() *Worker { return a.worker }

// Init initializes the configured Backend and *Manager and provides them into Engine.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	a.engine = e

	backend := a.backend
	if backend == nil {
		switch strings.ToLower(strings.TrimSpace(e.Config().Tasks.Backend)) {
		case config.TaskBackendMemory:
			backend = NewMemoryBackend()
		default:
			database, ok := app.Resolve[*db.DB](e)
			if !ok {
				return fmt.Errorf("tasks DBBackend requires *db.DB to be registered on engine before tasks")
			}
			var err error
			backend, err = NewDBBackend(database)
			if err != nil {
				return fmt.Errorf("initializing tasks DBBackend: %w", err)
			}
		}
		a.backend = backend
	}

	opts := []ManagerOption{
		WithRegistry(a.registry),
		WithLogger(e.Logger()),
	}
	if a.clock != nil {
		opts = append(opts, WithClock(a.clock))
	}

	mgr, err := NewManager(backend, opts...)
	if err != nil {
		return fmt.Errorf("initializing tasks manager: %w", err)
	}
	a.manager = mgr

	if err := app.Provide(e, a.manager); err != nil {
		return fmt.Errorf("providing tasks manager: %w", err)
	}
	if err := app.Provide[Backend](e, a.backend); err != nil {
		return fmt.Errorf("providing tasks backend: %w", err)
	}
	return nil
}

// Ready discovers task definitions from apps implementing tasks.Registrar and
// starts the in-process worker pool when configured.
func (a *App) Ready(ctx context.Context) error {
	if a.manager == nil || a.engine == nil {
		return nil
	}

	for _, installed := range a.engine.Apps() {
		if reg, ok := installed.(Registrar); ok {
			if err := reg.RegisterTasks(a.manager); err != nil {
				return fmt.Errorf("app %q failed to register tasks: %w", installed.Name(), err)
			}
		}
	}

	shouldStart := a.engine.Config().Tasks.RunWorkers
	if a.autoStartOverride != nil {
		shouldStart = *a.autoStartOverride
	}
	if !shouldStart {
		return nil
	}

	// Skip starting DB workers if butterfly_tasks has not been migrated yet
	// (e.g. during first-time setup before `butterfly migrate`).
	if _, isDB := a.backend.(*DBBackend); isDB {
		if database, ok := app.Resolve[*db.DB](a.engine); ok {
			if !tasksTableExists(ctx, database) {
				return nil
			}
		}
	}

	wcfg := a.effectiveWorkerConfig()
	a.worker = a.manager.NewWorker(wcfg)
	return a.worker.Start(context.WithoutCancel(ctx))
}

// Shutdown gracefully drains the in-process worker pool.
func (a *App) Shutdown(ctx context.Context) error {
	if a.worker == nil {
		return nil
	}
	return a.worker.Shutdown(ctx)
}

// RegisterMigrations contributes the butterfly_tasks table migration.
func (a *App) RegisterMigrations(r *migrate.Registry) error {
	return r.Register(Migration())
}

// RegisterChecks registers task queue system checks (tasks.E001, tasks.W001).
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(
		checks.Check{
			Name:       "tasks.worker_config",
			Tags:       []string{checks.TagTasks},
			DeployOnly: false,
			Fn:         a.checkWorkerConfig,
		},
		checks.Check{
			Name:       "tasks.backend_deploy",
			Tags:       []string{checks.TagTasks},
			DeployOnly: true,
			Fn:         a.checkBackendDeploy,
		},
	)
}

func (a *App) checkWorkerConfig(_ context.Context, _ *app.Engine) []checks.Message {
	if a.workerCfgOverride != nil && a.workerCfgOverride.Concurrency < 0 {
		return []checks.Message{
			checks.Error(
				CheckIDWorkerConfig,
				fmt.Sprintf("tasks worker concurrency (%d) cannot be negative.", a.workerCfgOverride.Concurrency),
				"Set a positive worker concurrency (e.g. 4).",
			).WithObject("tasks.worker").WithTag(checks.TagTasks),
		}
	}
	return nil
}

func (a *App) checkBackendDeploy(_ context.Context, e *app.Engine) []checks.Message {
	if _, isMem := a.backend.(*MemoryBackend); isMem {
		return []checks.Message{
			checks.Warning(
				CheckIDMemoryBackend,
				"tasks app is configured with MemoryBackend; queued jobs will be lost on restart.",
				"Use DBBackend (tasks.backend=db) in deployed environments for durable transactional outbox execution.",
			).WithObject("tasks.backend").WithTag(checks.TagTasks),
		}
	}
	if e != nil && strings.EqualFold(strings.TrimSpace(e.Config().Tasks.Backend), config.TaskBackendMemory) && a.backend == nil {
		return []checks.Message{
			checks.Warning(
				CheckIDMemoryBackend,
				"tasks.backend is set to 'memory' in deployment; queued jobs will be lost on restart.",
				"Set BUTTERFLY_TASKS_BACKEND=db in production.",
			).WithObject("tasks.backend").WithTag(checks.TagTasks),
		}
	}
	return nil
}

// RegisterCommands contributes the standalone `worker` management command to the CLI.
func (a *App) RegisterCommands(root *cobra.Command, rt *cli.Runtime) error {
	root.AddCommand(newWorkerCommand(rt))
	return nil
}

func newWorkerCommand(rt *cli.Runtime) *cobra.Command {
	var (
		queues       []string
		concurrency  int
		pollInterval time.Duration
		workerID     string
	)

	cmd := &cobra.Command{
		Use:   "worker",
		Short: "Run the standalone background task worker pool",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			overrides := map[string]any{
				// Prevent tasks.App.Ready from starting a duplicate background pool;
				// this command runs the worker pool in the foreground.
				"tasks.run_workers": false,
			}
			if concurrency > 0 {
				overrides["tasks.concurrency"] = concurrency
			}
			if len(queues) > 0 {
				overrides["tasks.queues"] = queues
			}
			if pollInterval > 0 {
				overrides["tasks.poll_interval"] = pollInterval
			}

			sigCtx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			engine, cleanup, err := rt.StartAndDefer(sigCtx, cli.BuildOptions{
				Listen:        false,
				EnableDB:      true,
				SkipChecks:    false,
				LogWriter:     cmd.ErrOrStderr(),
				FlagOverrides: overrides,
			})
			if err != nil {
				return err
			}
			defer cleanup()

			mgr, ok := app.Resolve[*Manager](engine)
			if !ok {
				return fmt.Errorf("tasks manager is not registered on the engine")
			}

			tcfg := engine.Config().Tasks
			wcfg := WorkerConfig{
				WorkerID:      workerID,
				Concurrency:   tcfg.Concurrency,
				Queues:        tcfg.Queues,
				PollInterval:  tcfg.PollInterval,
				LeaseDuration: tcfg.LeaseDuration,
				Logger:        engine.Logger(),
			}
			if concurrency > 0 {
				wcfg.Concurrency = concurrency
			}
			if len(queues) > 0 {
				wcfg.Queues = queues
			}
			if pollInterval > 0 {
				wcfg.PollInterval = pollInterval
			}

			w := mgr.NewWorker(wcfg)
			return w.Run(sigCtx)
		},
	}

	cmd.Flags().StringSliceVar(&queues, "queue", nil, "queue(s) to consume (repeatable, default 'default')")
	cmd.Flags().IntVar(&concurrency, "concurrency", 0, "number of concurrent worker goroutines")
	cmd.Flags().DurationVar(&pollInterval, "poll-interval", 0, "polling interval when idle")
	cmd.Flags().StringVar(&workerID, "worker-id", "", "optional explicit worker identifier")
	return cmd
}

func (a *App) effectiveWorkerConfig() WorkerConfig {
	if a.workerCfgOverride != nil {
		cfg := *a.workerCfgOverride
		if cfg.Logger == nil && a.engine != nil {
			cfg.Logger = a.engine.Logger()
		}
		return cfg
	}
	tcfg := a.engine.Config().Tasks
	return WorkerConfig{
		Concurrency:   tcfg.Concurrency,
		Queues:        tcfg.Queues,
		PollInterval:  tcfg.PollInterval,
		LeaseDuration: tcfg.LeaseDuration,
		Logger:        a.engine.Logger(),
	}
}

func tasksTableExists(ctx context.Context, database *db.DB) bool {
	var name string
	if database.Dialect().IsPostgres() {
		err := database.QueryRowContext(ctx,
			`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`,
			"butterfly_tasks",
		).Scan(&name)
		return err == nil && name == "butterfly_tasks"
	}
	err := database.QueryRowContext(ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`,
		"butterfly_tasks",
	).Scan(&name)
	return err == nil && name == "butterfly_tasks"
}
