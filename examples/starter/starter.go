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

package main

import (
	"context"
	"strings"

	"butterfly/admin"
	"butterfly/app"
	"butterfly/auth"
	"butterfly/auth/identity"
	"butterfly/cache"
	"butterfly/cli"
	"butterfly/mail"
	"butterfly/openapi"
	"butterfly/realtime"
	"butterfly/storage"
	"butterfly/tasks"
)

// StarterApps bundles all built-in Butterfly batteries together with the
// starter Notes domain app so both the CLI binary and testkit suites wire the
// exact same application graph.
func StarterApps(notesApp *NotesApp, authOpts ...auth.Option) []app.App {
	if notesApp == nil {
		notesApp = NewNotesApp()
	}
	authOptions := append([]auth.Option{auth.WithIssuer("butterfly-starter")}, authOpts...)
	return []app.App{
		auth.NewApp(authOptions...),
		tasks.NewApp(),
		mail.NewApp(),
		storage.NewApp(storage.WithMountLocalHandler("/storage")),
		cache.NewApp(),
		realtime.NewApp(realtime.WithTopicAuthorizer(func(_ context.Context, actor *identity.Identity, topic string) bool {
			return actor != nil && actor.IsActive() && strings.HasPrefix(topic, "notes:public:")
		})),
		admin.NewApp(admin.WithSiteOptions(admin.WithTitle("Butterfly Starter Admin"))),
		notesApp,
	}
}

// StarterOpenAPIConfig returns the OpenAPI 3.1 metadata and security schemes
// enabling zero-drift Angular (TypeScript) and Flutter (Dart) SDK generation.
func StarterOpenAPIConfig() openapi.Config {
	return openapi.Config{
		Title:       "Butterfly Starter API",
		Version:     "1.0.0",
		Description: "Single-binary headless Go API combining Ory-inspired auth, transactional tasks, presigned storage, real-time SSE/WebSockets, and headless admin metadata for Flutter and Angular clients.",
		Servers: []openapi.Server{
			{URL: "http://127.0.0.1:8080", Description: "Local development server"},
		},
		SpecPath: "/openapi.json",
		SecuritySchemes: map[string]*openapi.SecurityScheme{
			"bearerAuth": {
				Type:         "http",
				Scheme:       "bearer",
				BearerFormat: "JWT",
				Description:  "Flutter / API mode: opaque session token or tokenized JWT via Authorization: Bearer <token>",
			},
			"sessionCookie": {
				Type:        "apiKey",
				In:          "cookie",
				Name:        "butterfly_session",
				Description: "Angular / Browser mode: HttpOnly session cookie paired with X-CSRF-Token header",
			},
		},
	}
}

// StarterCLIOptions returns the unified Cobra CLI configuration for the starter binary.
func StarterCLIOptions(notesApp *NotesApp, authOpts ...auth.Option) cli.Options {
	return cli.Options{
		Name:        "starter",
		Description: "Butterfly headless starter API (SQLite-first, PostgreSQL-ready)",
		Version:     "1.0.0",
		Apps:        StarterApps(notesApp, authOpts...),
		OpenAPI:     StarterOpenAPIConfig(),
	}
}
