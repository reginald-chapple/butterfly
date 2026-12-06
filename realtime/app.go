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

package realtime

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"butterfly/api"
	"butterfly/app"
	"butterfly/checks"
)

// AppName is the canonical registry name for Butterfly's built-in realtime app.
const AppName = "realtime"

// Default SSE and WebSocket endpoint paths.
const (
	DefaultSSEPath = "/realtime/events"
	DefaultWSPath  = "/realtime/ws"
)

// Canonical system check IDs for the realtime subsystem.
const (
	CheckIDWSOriginsDeploy = "realtime.W001"
)

// AppOption customizes realtime.App.
type AppOption func(*App)

// WithHub injects an existing *Hub instead of constructing a default one.
func WithHub(hub *Hub) AppOption {
	return func(a *App) {
		if hub != nil {
			a.hub = hub
			a.owned = false
		}
	}
}

// WithHubConfig customizes the Hub created by NewApp.
func WithHubConfig(cfg HubConfig) AppOption {
	return func(a *App) {
		prevAuth := a.cfg.TopicAuthorizer
		a.cfg = cfg
		if a.cfg.TopicAuthorizer == nil {
			a.cfg.TopicAuthorizer = prevAuth
		}
	}
}

// WithTopicAuthorizer sets the per-topic authorization hook on the realtime Hub.
func WithTopicAuthorizer(fn TopicAuthorizer) AppOption {
	return func(a *App) {
		a.cfg.TopicAuthorizer = fn
	}
}

// WithSSEPath overrides the mounted SSE route path (default "/realtime/events").
func WithSSEPath(path string) AppOption {
	return func(a *App) {
		if trimmed := strings.TrimSpace(path); trimmed != "" {
			a.ssePath = trimmed
		}
	}
}

// WithWSPath overrides the mounted WebSocket route path (default "/realtime/ws").
func WithWSPath(path string) AppOption {
	return func(a *App) {
		if trimmed := strings.TrimSpace(path); trimmed != "" {
			a.wsPath = trimmed
		}
	}
}

// App integrates Butterfly's auth-aware SSE and WebSocket Hub into app.Engine.
type App struct {
	cfg     HubConfig
	hub     *Hub
	owned   bool
	ssePath string
	wsPath  string
}

var (
	_ app.App            = (*App)(nil)
	_ app.Initializer    = (*App)(nil)
	_ app.Shutdowner     = (*App)(nil)
	_ api.RouteRegistrar = (*App)(nil)
	_ checks.Registrar   = (*App)(nil)
)

// NewApp constructs a pluggable realtime.App ready to register on *app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{
		cfg:     DefaultHubConfig(),
		owned:   true,
		ssePath: DefaultSSEPath,
		wsPath:  DefaultWSPath,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "realtime".
func (a *App) Name() string { return AppName }

// Hub returns the wired *Hub after Init.
func (a *App) Hub() *Hub { return a.hub }

// Init initializes the realtime Hub (inheriting Security.AllowedOrigins when
// none were explicitly configured) and provides *realtime.Hub into Engine.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	if a.hub == nil {
		cfg := a.cfg
		if len(cfg.AllowedOrigins) == 0 && e != nil && len(e.Config().Security.AllowedOrigins) > 0 {
			cfg.AllowedOrigins = e.Config().Security.AllowedOrigins
		}
		a.hub = NewHub(cfg)
		a.owned = true
	}
	if err := app.Provide(e, a.hub); err != nil {
		return fmt.Errorf("providing realtime hub: %w", err)
	}
	return nil
}

// RegisterRoutes mounts the SSE and WebSocket endpoints on r.
func (a *App) RegisterRoutes(r *api.Router) error {
	if err := r.HandleRaw(http.MethodGet, a.ssePath, a.hub.SSEHandler(),
		api.WithName("realtime.sse"),
		api.WithSummary("Subscribe to Server-Sent Events stream"),
		api.WithDescription("Authenticated SSE stream delivering per-user and authorized channel topic events."),
		api.WithTags("realtime"),
	); err != nil {
		return err
	}

	return r.HandleRaw(http.MethodGet, a.wsPath, a.hub.WSHandler(),
		api.WithName("realtime.ws"),
		api.WithSummary("Upgrade to authenticated WebSocket stream"),
		api.WithDescription("Authenticated RFC 6455 WebSocket stream with CSWSH Origin validation and topic pub/sub."),
		api.WithTags("realtime"),
	)
}

// Shutdown closes the realtime Hub, cleanly disconnecting all SSE and WebSocket clients.
func (a *App) Shutdown(_ context.Context) error {
	if a.owned && a.hub != nil {
		return a.hub.Close()
	}
	return nil
}

// RegisterChecks registers deployment advisory checks for WebSocket security.
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(
		checks.Check{
			Name:       "realtime.ws_origins_deploy",
			Tags:       []string{checks.TagRealtime, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkWSOriginsDeploy,
		},
	)
}

func (a *App) checkWSOriginsDeploy(_ context.Context, e *app.Engine) []checks.Message {
	var origins []string
	if a.hub != nil {
		origins = a.hub.AllowedOrigins()
	} else if e != nil {
		origins = e.Config().Security.AllowedOrigins
	}
	if containsWildcardOrigin(origins) {
		return []checks.Message{
			checks.Warning(
				CheckIDWSOriginsDeploy,
				"realtime WebSocket allowed_origins contains '*'; wildcard origins are rejected for authenticated WebSockets.",
				"Configure explicit front-end origins in security.allowed_origins.",
			).WithObject("realtime.ws").WithTag(checks.TagRealtime),
		}
	}
	return nil
}
