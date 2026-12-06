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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/admin"
	"butterfly/api/pagination"
	"butterfly/app"
	"butterfly/auth"
	"butterfly/auth/flow"
	"butterfly/auth/identity"
	"butterfly/cli"
	"butterfly/config"
	"butterfly/middleware/ratelimit"
	"butterfly/openapi"
	"butterfly/tasks"
	"butterfly/testkit"
)

func TestStarter_EndToEndFullStack(t *testing.T) {
	t.Parallel()

	notesApp := NewNotesApp()
	storageDir := t.TempDir()

	ta := testkit.NewTestApp(t,
		testkit.WithConfig(func(c *config.Config) {
			c.Storage.LocalRoot = storageDir
			c.Security.AllowedOrigins = []string{"https://app.example.com"}
			c.Security.AllowCredentials = true
		}),
		testkit.WithOpenAPI(StarterOpenAPIConfig()),
		testkit.WithApps(StarterApps(notesApp, auth.WithRateLimit(auth.RateLimitConfig{
			RequestsPerMinute: 3,
			Burst:             3,
		}))...),
	)

	// 1. Health check endpoint works unauthenticated.
	health, hResp := testkit.Get[HealthResponse](t, ta.Client(), "/healthz")
	hResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "ok", health.Status)

	// 2. Register Alice and Bob via headless auth API.
	aliceAuth, resp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":    "alice@example.com",
		"password": "CorrectHorseBattery99!",
	})
	resp.RequireStatus(t, http.StatusCreated)
	aliceClient := ta.Client().WithBearerToken(aliceAuth.SessionToken)

	bobAuth, resp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":    "bob@example.com",
		"password": "CorrectHorseBattery99!",
	})
	resp.RequireStatus(t, http.StatusCreated)
	bobClient := ta.Client().WithBearerToken(bobAuth.SessionToken)

	// 3. Open a real HTTP SSE stream for Alice before creating a note.
	srv := httptest.NewServer(ta.Router())
	defer srv.Close()

	sseCtx, cancelSSE := context.WithCancel(t.Context())
	defer cancelSSE()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/realtime/events", nil)
	require.NoError(t, err)
	sseReq.Header.Set("Authorization", "Bearer "+aliceAuth.SessionToken)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := http.DefaultClient.Do(sseReq)
	require.NoError(t, err)
	defer func() { _ = sseResp.Body.Close() }()
	require.Equal(t, http.StatusOK, sseResp.StatusCode)

	sseReader := bufio.NewReader(sseResp.Body)
	for range 3 {
		_, err := sseReader.ReadString('\n') // retry + : connected + blank line
		require.NoError(t, err)
	}

	// 4. Alice creates a note -> enqueues transactional task + publishes live SSE event.
	created, createResp := testkit.Post[Note](t, aliceClient, "/api/v1/notes", CreateNoteRequest{
		Title:  "Launch Checklist",
		Body:   "Verify SQLite, Postgres, Angular, and Flutter.",
		Status: "active",
	})
	createResp.RequireStatus(t, http.StatusCreated)
	assert.Equal(t, aliceAuth.Identity.ID, created.OwnerID)

	// Verify SSE delivered note.created live!
	sseEvent := readStarterSSEFrame(t, sseReader)
	assert.Equal(t, "note.created", sseEvent["event"])
	assert.Contains(t, sseEvent["data"], created.ID)
	cancelSSE()

	// Drain queued background tasks (auth verification emails + notes.notify).
	mgr := app.MustResolve[*tasks.Manager](ta.Engine())
	drained, err := mgr.NewWorker(tasks.WorkerConfig{}).Drain(t.Context())
	require.NoError(t, err)
	assert.GreaterOrEqual(t, drained, 1)
	notified := notesApp.NotifiedEvents()
	require.Len(t, notified, 1)
	assert.Equal(t, created.ID, notified[0].NoteID)

	// 5. ETag caching: first GET returns ETag; second GET with If-None-Match returns 304.
	listPage, listResp := testkit.Get[pagination.OffsetPage[Note]](t, aliceClient, "/api/v1/notes?status=active")
	listResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, 1, listPage.Total)
	etag := listResp.Header.Get("ETag")
	require.NotEmpty(t, etag)

	aliceClient.WithHeader("If-None-Match", etag).Get(t, "/api/v1/notes?status=active").
		RequireStatus(t, http.StatusNotModified)

	// 6. Mass-assignment protection: unknown field (owner_id) rejected with 422.
	maProb := aliceClient.Post(t, "/api/v1/notes", map[string]any{
		"title":    "Spoofed",
		"owner_id": bobAuth.Identity.ID,
	}).RequireStatus(t, http.StatusUnprocessableEntity).Problem(t)
	assert.Contains(t, maProb.Errors, "owner_id")

	// 7. BOLA protection: Bob cannot view, update, attach, or delete Alice's note.
	bobClient.Get(t, "/api/v1/notes/"+created.ID).RequireStatus(t, http.StatusForbidden).Problem(t)
	bobClient.Patch(t, "/api/v1/notes/"+created.ID, map[string]string{"title": "Hacked"}).RequireStatus(t, http.StatusForbidden).Problem(t)
	bobClient.Delete(t, "/api/v1/notes/"+created.ID).RequireStatus(t, http.StatusForbidden).Problem(t)
	bobClient.Post(t, "/api/v1/notes/"+created.ID+"/attachment", map[string]string{
		"filename": "pwn.txt", "content_type": "text/plain",
	}).RequireStatus(t, http.StatusForbidden).Problem(t)

	// 8. Presigned file storage upload & download round-trip.
	attach, attachResp := testkit.Post[AttachmentResponse](t, aliceClient, "/api/v1/notes/"+created.ID+"/attachment", map[string]string{
		"filename":     "notes.txt",
		"content_type": "text/plain",
	})
	attachResp.RequireStatus(t, http.StatusOK)
	require.NotEmpty(t, attach.UploadURL)
	require.NotEmpty(t, attach.DownloadURL)

	ta.Client().WithHeader("Content-Type", "text/plain").
		Do(t, http.MethodPut, attach.UploadURL, "butterfly attachment body").
		RequireStatus(t, http.StatusOK)

	dlResp := ta.Client().Get(t, attach.DownloadURL).RequireStatus(t, http.StatusOK)
	assert.Equal(t, "butterfly attachment body", dlResp.String())

	// 9. Headless Admin API: non-staff Alice gets 403; superuser gets /admin/meta & full filtered CRUD.
	aliceClient.Get(t, "/admin/meta").RequireStatus(t, http.StatusForbidden).Problem(t)
	aliceClient.Get(t, "/admin/notes").RequireStatus(t, http.StatusForbidden).Problem(t)

	idStore := app.MustResolve[*identity.Store](ta.Engine())
	super := &identity.Identity{State: identity.StateActive, IsStaff: true, IsSuperuser: true, Traits: json.RawMessage(`{"email":"admin@example.com"}`)}
	require.NoError(t, idStore.Create(t.Context(), super))
	adminClient := testkit.ForceAuthenticate(ta.Client(), super, nil)

	siteMeta, metaResp := testkit.Get[admin.SiteMeta](t, adminClient, "/admin/meta")
	metaResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "Butterfly Starter Admin", siteMeta.Title)
	require.Len(t, siteMeta.Resources, 1)
	assert.Equal(t, "notes", siteMeta.Resources[0].Slug)

	adminList, adminListResp := testkit.Get[pagination.OffsetPage[Note]](t, adminClient, "/admin/notes?status=active&q=Launch")
	adminListResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, 1, adminList.Total)

	archived := "archived"
	updatedNote, patchResp := testkit.Patch[Note](t, adminClient, "/admin/notes/"+created.ID, AdminUpdateNoteInput{
		Status: &archived,
	})
	patchResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "archived", updatedNote.Status)

	adminClient.Delete(t, "/admin/notes/"+created.ID).RequireStatus(t, http.StatusNoContent)

	// 10. Pre-wired rate limiter on /auth/login returns 429 with Retry-After after burst=3.
	for range 3 {
		ta.Client().Post(t, "/auth/login", map[string]string{
			"email": "alice@example.com", "password": "wrongpassword",
		}).RequireStatus(t, http.StatusUnauthorized)
	}
	rlResp := ta.Client().Post(t, "/auth/login", map[string]string{
		"email": "alice@example.com", "password": "wrongpassword",
	}).RequireStatus(t, http.StatusTooManyRequests)
	assert.NotEmpty(t, rlResp.Header.Get(ratelimit.HeaderRetryAfter))
	assert.Equal(t, "https://butterfly.dev/problems/rate-limit-exceeded", rlResp.Problem(t).Type)
}

func TestStarter_CLIMigrateRoutesAndDeployCheck(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "starter.db")
	storageDir := filepath.Join(tmp, "storage")

	t.Setenv("DATABASE_URL", "")
	t.Setenv("BUTTERFLY_DATABASE_DRIVER", "sqlite")
	t.Setenv("BUTTERFLY_DATABASE_DSN", dbPath)
	t.Setenv("BUTTERFLY_STORAGE_LOCAL_ROOT", storageDir)

	runCLI := func(args ...string) (string, error) {
		root := cli.New(StarterCLIOptions(nil))
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), err
	}

	// 1. migrate applies all auth + tasks + notes migrations cleanly.
	out, err := runCLI("migrate")
	require.NoError(t, err)
	assert.Contains(t, out, "Applied auth.0001_jwk")
	assert.Contains(t, out, "Applied tasks.0001_initial")
	assert.Contains(t, out, "Applied notes.0001_initial")

	statusOut, err := runCLI("migrate", "--status")
	require.NoError(t, err)
	assert.Contains(t, statusOut, "[X]")
	assert.NotContains(t, statusOut, "[ ]")

	// 2. routes prints all registered endpoints.
	routesOut, err := runCLI("routes")
	require.NoError(t, err)
	for _, want := range []string{"/auth/login", "/api/v1/notes", "/admin/meta", "/realtime/events", "/realtime/ws", "/healthz"} {
		assert.Contains(t, routesOut, want)
	}

	// 3. check --deploy succeeds with zero Error/Critical findings under hardened production env.
	t.Setenv("BUTTERFLY_DATABASE_DSN", filepath.Join(tmp, "prod.db"))
	t.Setenv("BUTTERFLY_ENV", "production")
	t.Setenv("BUTTERFLY_DEBUG", "false")
	t.Setenv("BUTTERFLY_SECURITY_SECRET_KEY", "a9f8e7d6c5b4a39281706f5e4d3c2b1a0987654321fedcba")
	t.Setenv("BUTTERFLY_SECURITY_COOKIE_SECURE", "true")
	t.Setenv("BUTTERFLY_SECURITY_ALLOWED_ORIGINS", "https://app.example.com")

	_, err = runCLI("migrate")
	require.NoError(t, err)
	checkOut, err := runCLI("check", "--deploy")
	require.NoError(t, err, "deploy check output: %s", checkOut)
}

func TestStarter_OpenAPI31ClientCodegenVerification(t *testing.T) {
	// Export live spec via CLI and verify zero drift with checked-in examples/starter/openapi.json.
	t.Setenv("DATABASE_URL", "")
	t.Setenv("BUTTERFLY_STORAGE_LOCAL_ROOT", t.TempDir())

	root := cli.New(StarterCLIOptions(nil))
	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetArgs([]string{"openapi", "export"})
	require.NoError(t, root.Execute())

	checkedIn, err := os.ReadFile("openapi.json")
	require.NoError(t, err, "examples/starter/openapi.json must exist; run `go run ./examples/starter openapi export -o examples/starter/openapi.json`")
	assert.JSONEq(t, string(checkedIn), out.String(), "examples/starter/openapi.json drifted from registered routes")

	var doc openapi.Document
	require.NoError(t, json.Unmarshal(out.Bytes(), &doc))

	// 1. OpenAPI 3.1 root metadata & security schemes for Angular/Flutter auth interceptors.
	assert.Equal(t, "3.1.0", doc.OpenAPI)
	assert.NotEmpty(t, doc.Info.Title)
	assert.NotEmpty(t, doc.Info.Version)
	assert.NotEmpty(t, doc.Servers)
	require.NotNil(t, doc.Components)
	require.Contains(t, doc.Components.SecuritySchemes, "bearerAuth")
	require.Contains(t, doc.Components.SecuritySchemes, "sessionCookie")

	// 2. Every schema name must be a valid TypeScript interface & Dart class identifier.
	validIdent := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)
	for name, schema := range doc.Components.Schemas {
		assert.Regexp(t, validIdent, name, "schema name %q must be clean for TypeScript & Dart codegen", name)
		assert.NotNil(t, schema)
	}

	// Verify Identity.traits is an arbitrary JSON object (NOT base64 byte string) so Dart/TS clients decode cleanly.
	idSchema, ok := doc.Components.Schemas["Identity"]
	require.True(t, ok)
	require.Contains(t, idSchema.Properties, "traits")
	assert.Equal(t, "object", idSchema.Properties["traits"].Type)

	// 3. Validate every path & operation: unique operationIds, all {path} params declared, all $refs resolvable.
	pathParamRe := regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)
	seenOpIDs := make(map[string]string)

	for pathStr, methods := range doc.Paths {
		expectedParams := pathParamRe.FindAllStringSubmatch(pathStr, -1)
		for method, op := range methods {
			require.NotEmpty(t, op.OperationID, "%s %s missing operationId", method, pathStr)
			if prev, dup := seenOpIDs[op.OperationID]; dup {
				t.Errorf("duplicate operationId %q on %s %s and %s", op.OperationID, method, pathStr, prev)
			}
			seenOpIDs[op.OperationID] = method + " " + pathStr

			// Check all path template params are declared as required path parameters.
			declaredPathParams := make(map[string]bool)
			for _, p := range op.Parameters {
				if p.In == "path" {
					assert.True(t, p.Required, "%s %s path param %q must be required", method, pathStr, p.Name)
					declaredPathParams[p.Name] = true
				}
				verifyRefsExist(t, p.Schema, doc.Components.Schemas)
			}
			for _, m := range expectedParams {
				assert.True(t, declaredPathParams[m[1]], "%s %s missing required path parameter %q", method, pathStr, m[1])
			}

			if op.RequestBody != nil {
				for _, mt := range op.RequestBody.Content {
					verifyRefsExist(t, mt.Schema, doc.Components.Schemas)
				}
			}
			require.Contains(t, op.Responses, "default", "%s %s missing RFC 9457 default error response", method, pathStr)
			for _, r := range op.Responses {
				for _, mt := range r.Content {
					verifyRefsExist(t, mt.Schema, doc.Components.Schemas)
				}
			}
		}
	}
}

func BenchmarkStarter_ListNotes(b *testing.B) {
	notesApp := NewNotesApp()
	ta := testkit.NewTestApp(b,
		testkit.WithConfig(func(c *config.Config) {
			c.Storage.LocalRoot = b.TempDir()
		}),
		testkit.WithApps(StarterApps(notesApp, auth.WithRateLimitDisabled())...),
	)

	idStore := app.MustResolve[*identity.Store](ta.Engine())
	user := &identity.Identity{State: identity.StateActive, Traits: json.RawMessage(`{"email":"bench@example.com"}`)}
	require.NoError(b, idStore.Create(b.Context(), user))
	client := testkit.ForceAuthenticate(ta.Client(), user, nil)

	for range 10 {
		client.Post(b, "/api/v1/notes", CreateNoteRequest{Title: "Bench Note", Status: "active"}).
			RequireStatus(b, http.StatusCreated)
	}

	b.ResetTimer()
	for b.Loop() {
		client.Get(b, "/api/v1/notes?page=1&page_size=20").RequireStatus(b, http.StatusOK)
	}
}

func verifyRefsExist(t *testing.T, s *openapi.Schema, schemas map[string]*openapi.Schema) {
	t.Helper()
	if s == nil {
		return
	}
	if s.Ref != "" {
		const prefix = "#/components/schemas/"
		require.True(t, strings.HasPrefix(s.Ref, prefix), "unexpected $ref %q", s.Ref)
		target := strings.TrimPrefix(s.Ref, prefix)
		require.Contains(t, schemas, target, "unresolved $ref %q", s.Ref)
	}
	if s.Items != nil {
		verifyRefsExist(t, s.Items, schemas)
	}
	for _, prop := range s.Properties {
		verifyRefsExist(t, prop, schemas)
	}
	if ap, ok := s.AdditionalProperties.(*openapi.Schema); ok {
		verifyRefsExist(t, ap, schemas)
	}
}

func readStarterSSEFrame(t *testing.T, r *bufio.Reader) map[string]string {
	t.Helper()
	fields := make(map[string]string)
	for {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			require.NoError(t, err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(fields) > 0 {
				return fields
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			fields[k] = strings.TrimPrefix(v, " ")
		}
	}
}
