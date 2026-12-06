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

package openapi

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	"butterfly/api"
	"butterfly/app"
)

// AppName is the canonical registry name for Butterfly's built-in OpenAPI app.
const AppName = "openapi"

// Handler returns an http.Handler serving the generated OpenAPI 3.1 JSON spec
// for router. The document is generated lazily on first request and cached.
func Handler(router *api.Router, cfg Config) http.Handler {
	var (
		once    sync.Once
		payload []byte
		genErr  error
	)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			doc := Generate(router.Routes(), cfg)
			payload, genErr = MarshalJSONIndent(doc)
		})
		if genErr != nil {
			api.WriteError(w, r, fmt.Errorf("generating openapi document: %w", genErr))
			return
		}
		w.Header().Set("Content-Type", api.ContentTypeJSON)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
}

// App integrates OpenAPI 3.1 spec generation and serving into app.Engine.
// It provides openapi.Config into the Engine container and mounts GET <SpecPath>
// (default "/openapi.json") onto *api.Router.
type App struct {
	cfg Config
}

// NewApp constructs a pluggable OpenAPI App.
func NewApp(cfg Config) *App {
	defaults := DefaultConfig()
	if cfg.Title == "" {
		cfg.Title = defaults.Title
	}
	if cfg.Version == "" {
		cfg.Version = defaults.Version
	}
	if cfg.SpecPath == "" {
		cfg.SpecPath = defaults.SpecPath
	}
	return &App{cfg: cfg}
}

// Name returns "openapi".
func (a *App) Name() string { return AppName }

// Config returns the OpenAPI configuration.
func (a *App) Config() Config { return a.cfg }

// Init provides openapi.Config into the Engine so CLI commands (e.g. `openapi export`)
// use the same API title, version, and servers.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	return app.Provide(e, a.cfg)
}

// RegisterRoutes mounts the OpenAPI 3.1 JSON endpoint onto r.
func (a *App) RegisterRoutes(r *api.Router) error {
	return r.HandleRaw(
		http.MethodGet,
		a.cfg.SpecPath,
		Handler(r, a.cfg),
		api.WithName("openapi.spec"),
		api.WithSummary("OpenAPI 3.1 specification"),
	)
}
