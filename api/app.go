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

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"butterfly/app"
)

// AppName is the canonical registry name for Butterfly's built-in HTTP API app.
const AppName = "api"

// RouteRegistrar is an optional interface that any Butterfly app may implement
// to mount HTTP routes onto the framework's *api.Router.
type RouteRegistrar interface {
	RegisterRoutes(r *Router) error
}

// App integrates *api.Router and an optional managed net/http.Server into app.Engine.
type App struct {
	router     *Router
	middleware []Middleware
	listen     bool
	listenAddr string

	engine     *app.Engine
	discovered bool

	mu       sync.Mutex
	server   *http.Server
	bound    string
	serveErr chan error
	wg       sync.WaitGroup
}

// AppOption customizes api.App.
type AppOption func(*App)

// WithRouter supplies an existing Router instead of creating a new one.
func WithRouter(r *Router) AppOption {
	return func(a *App) {
		if r != nil {
			a.router = r
		}
	}
}

// WithMiddleware attaches global middleware to the API router during Init.
func WithMiddleware(mws ...Middleware) AppOption {
	return func(a *App) {
		a.middleware = append(a.middleware, mws...)
	}
}

// WithListen enables binding and serving HTTP traffic during Engine.Start.
// Leave false (the default) for CLI inspection commands (routes, openapi, check)
// and in-process httptest suites.
func WithListen(enabled bool) AppOption {
	return func(a *App) {
		a.listen = enabled
	}
}

// WithListenAddr overrides cfg.Server.Addr() when WithListen(true) is enabled
// (for example "127.0.0.1:0" in tests).
func WithListenAddr(addr string) AppOption {
	return func(a *App) {
		a.listenAddr = addr
	}
}

// NewApp constructs a pluggable api.App ready to register with app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{
		router: NewRouter(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "api".
func (a *App) Name() string { return AppName }

// Router returns the underlying *api.Router.
func (a *App) Router() *Router { return a.router }

// Addr returns the actual bound TCP address when listening, or "" if not listening.
func (a *App) Addr() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bound
}

// Init wires global middleware and provides *api.Router into the Engine container.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	a.engine = e
	if len(a.middleware) > 0 {
		a.router.Use(a.middleware...)
	}
	if err := app.Provide(e, a.router); err != nil {
		return fmt.Errorf("providing api router: %w", err)
	}
	return nil
}

// Ready discovers all RouteRegistrar apps and, when WithListen(true) is enabled,
// binds the TCP listener and begins serving HTTP traffic.
func (a *App) Ready(ctx context.Context) error {
	if !a.discovered {
		if err := DiscoverRoutes(a.engine, a.router); err != nil {
			return err
		}
		a.discovered = true
	}

	if !a.listen {
		return nil
	}

	cfg := a.engine.Config().Server
	addr := a.listenAddr
	if addr == "" {
		addr = cfg.Addr()
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("binding http listener on %q: %w", addr, err)
	}

	srv := &http.Server{
		Handler:           a.router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	a.mu.Lock()
	a.server = srv
	a.bound = ln.Addr().String()
	a.serveErr = make(chan error, 1)
	a.mu.Unlock()

	a.engine.Logger().Info("http server listening",
		slog.String("addr", ln.Addr().String()),
		slog.Int("routes", len(a.router.Routes())),
	)

	a.wg.Go(func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.engine.Logger().Error("http server exited with error", slog.Any("error", err))
			a.serveErr <- err
		}
		close(a.serveErr)
	})
	return nil
}

// Shutdown gracefully drains in-flight HTTP requests and waits for the server goroutine to exit.
func (a *App) Shutdown(ctx context.Context) error {
	a.mu.Lock()
	srv := a.server
	a.server = nil
	a.bound = ""
	a.mu.Unlock()

	if srv == nil {
		return nil
	}

	err := srv.Shutdown(ctx)
	a.wg.Wait()
	return err
}

// DiscoverRoutes iterates over every registered app in e and invokes RegisterRoutes
// on any app implementing RouteRegistrar.
func DiscoverRoutes(e *app.Engine, r *Router) error {
	for _, installed := range e.Apps() {
		if reg, ok := installed.(RouteRegistrar); ok {
			if err := reg.RegisterRoutes(r); err != nil {
				return fmt.Errorf("app %q failed to register routes: %w", installed.Name(), err)
			}
		}
	}
	return nil
}
