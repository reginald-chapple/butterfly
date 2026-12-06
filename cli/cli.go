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

// Package cli provides Butterfly's unified Cobra-based management CLI
// (serve, check, routes, openapi export) and a CommandRegistrar hook for
// pluggable apps to contribute custom subcommands, inspired by Django's
// django.core.management.
package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"butterfly/api"
	"butterfly/app"
	"butterfly/checks"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/log"
	"butterfly/middleware"
	"butterfly/openapi"
)

// CommandRegistrar is an optional interface that any Butterfly app may implement
// to register custom management subcommands (e.g. migrate, createsuperuser, seed).
type CommandRegistrar interface {
	RegisterCommands(root *cobra.Command, rt *Runtime) error
}

// Options configures the Butterfly management CLI.
type Options struct {
	// Name is the binary/command name shown in help output (default "butterfly").
	Name string
	// Description is the short description shown in root help output.
	Description string
	// Version is exposed via --version when non-empty.
	Version string
	// Apps are the user and framework apps wired into every command's Engine.
	Apps []app.App
	// OpenAPI configures OpenAPI 3.1 generation and serving.
	OpenAPI openapi.Config
	// ConfigOptions are passed to config.Load before CLI flag overrides.
	ConfigOptions []config.Option
	// ExtraMiddleware appends middleware after DefaultStack on the API router.
	ExtraMiddleware []api.Middleware
}

// BuildOptions controls how Runtime constructs an Engine for a specific subcommand.
type BuildOptions struct {
	Listen        bool
	ListenAddr    string
	SkipChecks    bool
	EnableDB      bool
	DisableDB     bool
	HostOverride  string
	PortOverride  int
	LogWriter     io.Writer
	FlagOverrides map[string]any
}

// Runtime bridges Cobra CLI flags with Butterfly's config loader and app.Engine.
type Runtime struct {
	opts       Options
	configFile string
	envFlag    string
	logLevel   string
}

// LoadConfig resolves Butterfly's typed configuration, applying persistent CLI
// flags and optional per-command overrides with highest precedence.
func (rt *Runtime) LoadConfig(extraOverrides map[string]any) (*config.Config, error) {
	loadOpts := make([]config.Option, 0, len(rt.opts.ConfigOptions)+2)
	loadOpts = append(loadOpts, rt.opts.ConfigOptions...)

	if strings.TrimSpace(rt.configFile) != "" {
		loadOpts = append(loadOpts, config.WithConfigFile(rt.configFile))
	}

	overrides := make(map[string]any, len(extraOverrides)+2)
	for k, v := range extraOverrides {
		overrides[k] = v
	}
	if strings.TrimSpace(rt.envFlag) != "" {
		overrides["env"] = rt.envFlag
	}
	if strings.TrimSpace(rt.logLevel) != "" {
		overrides["log.level"] = rt.logLevel
	}
	if len(overrides) > 0 {
		loadOpts = append(loadOpts, config.WithOverrides(overrides))
	}

	return config.Load(loadOpts...)
}

// BuildEngine constructs an app.Engine with Butterfly's core apps (checks, api,
// openapi) and all user-registered apps, applying command-specific options.
func (rt *Runtime) BuildEngine(bopts BuildOptions) (*app.Engine, error) {
	overrides := make(map[string]any, len(bopts.FlagOverrides)+2)
	for k, v := range bopts.FlagOverrides {
		overrides[k] = v
	}
	if bopts.HostOverride != "" {
		overrides["server.host"] = bopts.HostOverride
	}
	if bopts.PortOverride > 0 {
		overrides["server.port"] = bopts.PortOverride
	}

	cfg, err := rt.LoadConfig(overrides)
	if err != nil {
		return nil, err
	}

	var loggerOpts []log.Option
	if bopts.LogWriter != nil {
		loggerOpts = append(loggerOpts, log.WithWriter(bopts.LogWriter))
	}
	logger, err := log.NewFromConfig(*cfg, loggerOpts...)
	if err != nil {
		return nil, fmt.Errorf("creating logger: %w", err)
	}

	mws := middleware.DefaultStack(*cfg, logger)
	if len(rt.opts.ExtraMiddleware) > 0 {
		mws = append(mws, rt.opts.ExtraMiddleware...)
	}

	installed := buildAppList(rt.opts, *cfg, logger, mws, bopts)
	return app.New(*cfg, app.WithLogger(logger), app.WithApps(installed...))
}

// StartAndDefer builds and starts an Engine and returns it along with a cleanup
// function suitable for defer in one-shot management commands.
func (rt *Runtime) StartAndDefer(ctx context.Context, bopts BuildOptions) (*app.Engine, func(), error) {
	e, err := rt.BuildEngine(bopts)
	if err != nil {
		return nil, nil, err
	}
	if err := e.Start(ctx); err != nil {
		return nil, nil, err
	}
	cleanup := func() {
		_ = e.Shutdown(context.WithoutCancel(ctx))
	}
	return e, cleanup, nil
}

// New constructs a fresh Cobra root command wired with Butterfly's built-in
// management commands (serve, check, routes, openapi export) and any custom
// subcommands contributed by apps implementing CommandRegistrar.
func New(opts Options) *cobra.Command {
	if strings.TrimSpace(opts.Name) == "" {
		opts.Name = "butterfly"
	}
	if strings.TrimSpace(opts.Description) == "" {
		opts.Description = "Butterfly headless Go API management CLI"
	}

	rt := &Runtime{opts: opts}

	root := &cobra.Command{
		Use:           opts.Name,
		Short:         opts.Description,
		Version:       opts.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	pf := root.PersistentFlags()
	pf.StringVarP(&rt.configFile, "config", "c", "", "path to configuration file (YAML, TOML, or JSON)")
	pf.StringVar(&rt.envFlag, "env", "", "override runtime environment (development, test, staging, production)")
	pf.StringVar(&rt.logLevel, "log-level", "", "override log level (debug, info, warn, error)")

	root.AddCommand(
		newServeCommand(rt),
		newCheckCommand(rt),
		newRoutesCommand(rt),
		newOpenAPICommand(rt),
		newMigrateCommand(rt),
	)

	for _, installed := range opts.Apps {
		if reg, ok := installed.(CommandRegistrar); ok {
			if err := reg.RegisterCommands(root, rt); err != nil {
				// Surface registration error cleanly when executed rather than panicking.
				root.PersistentPreRunE = func(*cobra.Command, []string) error {
					return fmt.Errorf("registering commands for app %q: %w", installed.Name(), err)
				}
				break
			}
		}
	}

	return root
}

func buildAppList(
	opts Options,
	_ config.Config,
	_ *slog.Logger,
	mws []api.Middleware,
	bopts BuildOptions,
) []app.App {
	hasChecks := false
	hasAPI := false
	hasOpenAPI := false
	hasDB := false
	hasMigrate := false
	hasMigrationRegistrar := false
	for _, a := range opts.Apps {
		if a == nil {
			continue
		}
		if _, ok := a.(migrate.Registrar); ok {
			hasMigrationRegistrar = true
		}
		switch a.Name() {
		case checks.AppName:
			hasChecks = true
		case api.AppName:
			hasAPI = true
		case openapi.AppName:
			hasOpenAPI = true
		case db.AppName:
			hasDB = true
		case migrate.AppName:
			hasMigrate = true
		}
	}

	var list []app.App
	wireDB := !bopts.DisableDB && (bopts.EnableDB || hasMigrationRegistrar)
	if wireDB && !hasDB {
		list = append(list, db.NewApp())
	}
	if wireDB && !hasMigrate {
		list = append(list, migrate.NewApp())
	}
	if !hasChecks {
		list = append(list, checks.NewApp(checks.WithSkipOnStart(bopts.SkipChecks)))
	}
	if !hasAPI {
		apiOpts := []api.AppOption{
			api.WithMiddleware(mws...),
			api.WithListen(bopts.Listen),
		}
		if bopts.ListenAddr != "" {
			apiOpts = append(apiOpts, api.WithListenAddr(bopts.ListenAddr))
		}
		list = append(list, api.NewApp(apiOpts...))
	}
	if !hasOpenAPI {
		list = append(list, openapi.NewApp(opts.OpenAPI))
	}

	list = append(list, opts.Apps...)
	return list
}
