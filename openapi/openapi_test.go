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

package openapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/app"
	"butterfly/config"
	"butterfly/log"
	"butterfly/openapi"
)

type createItemReq struct {
	WorkspaceID string  `path:"workspace_id" validate:"required"`
	DryRun      bool    `query:"dry_run"`
	IdemKey     string  `header:"X-Idempotency-Key"`
	Email       string  `json:"email" validate:"required,email"`
	Title       string  `json:"title" validate:"required,min=3,max=100"`
	Status      string  `json:"status" validate:"oneof=draft published"`
	Notes       *string `json:"notes,omitempty"`
}

type itemNode struct {
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	CreatedAt time.Time         `json:"created_at"`
	Labels    map[string]string `json:"labels,omitempty"`
	Parent    *itemNode         `json:"parent,omitempty"` // recursive type must not stack-overflow
}

func TestGenerate_OpenAPI31Spec(t *testing.T) {
	r := api.NewRouter()
	v1 := r.Group("/api/v1")

	require.NoError(t, api.Post(v1, "/workspaces/{workspace_id}/items",
		func(context.Context, createItemReq) (itemNode, error) {
			return itemNode{}, nil
		},
		api.WithName("items.create"),
		api.WithStatus(http.StatusCreated),
		api.WithSummary("Create an item"),
		api.WithTags("items"),
	))

	require.NoError(t, api.Delete(v1, "/workspaces/{workspace_id}/items/{id}",
		func(context.Context, struct {
			WorkspaceID string `path:"workspace_id"`
			ID          string `path:"id"`
		}) (api.Empty, error) {
			return api.Empty{}, nil
		},
		api.WithName("items.delete"),
		api.WithDeprecated(),
	))

	doc := openapi.Generate(r.Routes(), openapi.Config{
		Title:       "Test API",
		Version:     "1.2.3",
		Description: "Headless Flutter/Angular API",
		Servers:     []openapi.Server{{URL: "https://api.example.com"}},
		SpecPath:    "/openapi.json",
	})

	assert.Equal(t, "3.1.0", doc.OpenAPI)
	assert.Equal(t, "Test API", doc.Info.Title)
	assert.Equal(t, "1.2.3", doc.Info.Version)
	require.Contains(t, doc.Components.Schemas, "Problem")
	require.Contains(t, doc.Components.Schemas, "itemNode")
	require.Contains(t, doc.Components.Schemas, "createItemReqBody")

	// Verify POST operation.
	postOp := doc.Paths["/api/v1/workspaces/{workspace_id}/items"]["post"]
	require.NotNil(t, postOp)
	assert.Equal(t, "items.create", postOp.OperationID)
	assert.Equal(t, "Create an item", postOp.Summary)
	assert.Equal(t, []string{"items"}, postOp.Tags)
	assert.Len(t, postOp.Parameters, 3) // path, query, header
	require.NotNil(t, postOp.RequestBody)
	assert.Equal(t, "#/components/schemas/createItemReqBody", postOp.RequestBody.Content["application/json"].Schema.Ref)
	require.Contains(t, postOp.Responses, "201")
	require.Contains(t, postOp.Responses, "default")
	assert.Equal(t, "#/components/schemas/Problem", postOp.Responses["default"].Content["application/problem+json"].Schema.Ref)

	// Verify validation constraints and OpenAPI 3.1 nullable pointers on request body schema.
	bodySchema := doc.Components.Schemas["createItemReqBody"]
	assert.Equal(t, "email", bodySchema.Properties["email"].Format)
	assert.Equal(t, 3, *bodySchema.Properties["title"].MinLength)
	assert.Equal(t, 100, *bodySchema.Properties["title"].MaxLength)
	assert.Equal(t, []any{"draft", "published"}, bodySchema.Properties["status"].Enum)
	assert.Equal(t, []string{"string", "null"}, bodySchema.Properties["notes"].Type)
	assert.ElementsMatch(t, []string{"email", "title"}, bodySchema.Required)

	// Verify recursive response schema and time.Time format.
	itemSchema := doc.Components.Schemas["itemNode"]
	assert.Equal(t, "date-time", itemSchema.Properties["created_at"].Format)
	assert.Equal(t, "#/components/schemas/itemNode", itemSchema.Properties["parent"].Ref)

	// Verify DELETE 204 operation has no content body and preserves deprecated flag.
	delOp := doc.Paths["/api/v1/workspaces/{workspace_id}/items/{id}"]["delete"]
	require.NotNil(t, delOp)
	assert.True(t, delOp.Deprecated)
	require.Contains(t, delOp.Responses, "204")
	assert.Nil(t, delOp.Responses["204"].Content)

	// Verify clean JSON serialization.
	raw, err := openapi.MarshalJSONIndent(doc)
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(raw, &parsed))
	assert.Equal(t, "3.1.0", parsed["openapi"])
}

type sampleApp struct{}

func (sampleApp) Name() string { return "sample" }

func (sampleApp) RegisterRoutes(r *api.Router) error {
	return api.Get(r, "/ping", func(context.Context, api.Empty) (map[string]string, error) {
		return map[string]string{"pong": "ok"}, nil
	}, api.WithName("ping"))
}

func TestApp_ServesOpenAPIJSONAndExcludesSelf(t *testing.T) {
	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(
			api.NewApp(),
			openapi.NewApp(openapi.Config{Title: "Butterfly Demo", Version: "0.2.0"}),
			sampleApp{},
		),
	)
	require.NoError(t, err)
	require.NoError(t, e.Start(context.Background()))
	defer func() { _ = e.Shutdown(context.Background()) }()

	router := app.MustResolve[*api.Router](e)

	req := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, api.ContentTypeJSON, rec.Header().Get("Content-Type"))

	var doc openapi.Document
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
	assert.Equal(t, "3.1.0", doc.OpenAPI)
	assert.Equal(t, "Butterfly Demo", doc.Info.Title)
	assert.Contains(t, doc.Paths, "/ping")
	assert.NotContains(t, doc.Paths, "/openapi.json")
}

func TestGenerate_RawMessageSecuritySchemesAndImplicitPathParams(t *testing.T) {
	type identityLike struct {
		ID     string          `json:"id"`
		Traits json.RawMessage `json:"traits"`
	}

	r := api.NewRouter()
	require.NoError(t, api.Get(r, "/accounts/{id}", func(context.Context, api.Empty) (identityLike, error) {
		return identityLike{}, nil
	}, api.WithName("accounts.get")))

	doc := openapi.Generate(r.Routes(), openapi.Config{
		Title:   "Codegen Test",
		Version: "1.0.0",
		SecuritySchemes: map[string]*openapi.SecurityScheme{
			"bearerAuth": {Type: "http", Scheme: "bearer", BearerFormat: "JWT"},
		},
	})

	require.Contains(t, doc.Components.SecuritySchemes, "bearerAuth")
	assert.Equal(t, "bearer", doc.Components.SecuritySchemes["bearerAuth"].Scheme)

	idSchema := doc.Components.Schemas["identityLike"]
	require.NotNil(t, idSchema)
	assert.Equal(t, "object", idSchema.Properties["traits"].Type)
	assert.Equal(t, true, idSchema.Properties["traits"].AdditionalProperties)

	op := doc.Paths["/accounts/{id}"]["get"]
	require.NotNil(t, op)
	require.Len(t, op.Parameters, 1)
	assert.Equal(t, "id", op.Parameters[0].Name)
	assert.Equal(t, "path", op.Parameters[0].In)
	assert.True(t, op.Parameters[0].Required)
}

func TestGenerate_ExcludesMarkedRoutesAndGroups(t *testing.T) {
	t.Parallel()

	r := api.NewRouter()
	v1 := r.Group("/api/v1")
	require.NoError(t, api.Get(v1, "/health", func(context.Context, api.Empty) (map[string]string, error) {
		return map[string]string{"status": "ok"}, nil
	}, api.WithName("api.health")))

	// Per-route exclusion option.
	require.NoError(t, r.HandleFunc(http.MethodGet, "/static/app.css", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}, api.WithName("static.css"), api.WithExcludeOpenAPI()))

	// Group-level exclusion inherited by descendant sub-groups and both raw & typed routes.
	web := r.Group("/web").ExcludeOpenAPI()
	require.NoError(t, web.HandleFunc(http.MethodGet, "/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}, api.WithName("web.home")))

	webNotes := web.Group("/notes")
	require.NoError(t, api.Get(webNotes, "/list", func(context.Context, api.Empty) (map[string]string, error) {
		return map[string]string{"html": "ok"}, nil
	}, api.WithName("web.notes.list")))

	// Excluded routes still exist in Router.Routes() and serve HTTP traffic.
	assert.Len(t, r.Routes(), 4)
	for _, path := range []string{"/static/app.css", "/web", "/web/notes/list"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		r.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "path %s should still serve", path)
	}

	// OpenAPI document contains only the non-excluded API route.
	doc := openapi.Generate(r.Routes(), openapi.Config{Title: "Mixed App", Version: "1.0.0"})
	assert.Contains(t, doc.Paths, "/api/v1/health")
	assert.NotContains(t, doc.Paths, "/static/app.css")
	assert.NotContains(t, doc.Paths, "/web")
	assert.NotContains(t, doc.Paths, "/web/notes/list")
}
