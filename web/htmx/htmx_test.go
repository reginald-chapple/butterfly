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

package htmx_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/session"
	"butterfly/middleware"
	"butterfly/openapi"
	"butterfly/web/htmx"
)

func sampleTemplateFS() fstest.MapFS {
	return fstest.MapFS{
		"layouts/base.html": &fstest.MapFile{
			Data: []byte(`<!doctype html><html><head><title>{{ .Title }}</title></head><body>{{ template "header" . }}<main>{{ template "content" . }}</main></body></html>`),
		},
		"partials/header.html": &fstest.MapFile{
			Data: []byte(`{{ define "header" }}<header>{{ if .Authenticated }}{{ .UserEmail }}{{ else }}Guest{{ end }}</header>{{ end }}`),
		},
		"partials/form.html": &fstest.MapFile{
			Data: []byte(`{{ define "note_form" }}<form method="post">{{ csrfField .CSRFToken }}{{ if .Errors.Detail }}<div class="alert">{{ .Errors.Detail }}</div>{{ end }}<input name="title">{{ if hasError .Errors "title" }}<span class="err">{{ firstError .Errors "title" }}</span>{{ end }}</form>{{ end }}`),
		},
		"pages/home.html": &fstest.MapFile{
			Data: []byte(`{{ define "content" }}<h1>{{ .Data }}</h1>{{ template "note_form" . }}{{ end }}`),
		},
	}
}

func TestRendererPagePartialXSSAndConcurrency(t *testing.T) {
	t.Parallel()

	r, err := htmx.NewRenderer(sampleTemplateFS())
	require.NoError(t, err)

	// Full page render with auto-escaped XSS payloads in both body data and CSRF token.
	req := httptest.NewRequest(http.MethodGet, "/notes", nil)
	id := &identity.Identity{
		ID:    "usr_1",
		State: identity.StateActive,
		VerifiableAddresses: []identity.VerifiableAddress{
			{Value: "alice@example.com", Via: "email", Verified: true},
		},
	}
	sess := &session.Session{
		ID:        "sess_1",
		Identity:  id,
		CSRFToken: `tok" onclick="alert(1)`,
	}
	req = req.WithContext(session.WithSession(req.Context(), sess))

	pd := htmx.NewPageData(req, "My Notes", `<script>alert("xss")</script>`)
	rec := httptest.NewRecorder()
	require.NoError(t, r.RenderPage(rec, req, http.StatusOK, "pages/home.html", pd))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, htmx.ContentTypeHTML, rec.Header().Get("Content-Type"))
	assert.Equal(t, htmx.HeaderHXRequest, rec.Header().Get("Vary"))

	body := rec.Body.String()
	assert.Contains(t, body, "<!doctype html>")
	assert.Contains(t, body, "alice@example.com")
	assert.NotContains(t, body, `<script>alert("xss")</script>`)
	assert.Contains(t, body, `&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;`)
	assert.NotContains(t, body, `onclick="alert(1)"`)
	assert.Contains(t, body, `name="_csrf" value="tok&#34; onclick=&#34;alert(1)"`)

	// Standalone partial render with RFC 9457 validation error -> 422 Unprocessable Entity.
	valErr := api.UnprocessableEntity("please fix the highlighted fields", map[string][]string{
		"title": {"must be at least 3 characters"},
	})
	pd.Errors = htmx.ExtractFormErrors(valErr)

	partRec := httptest.NewRecorder()
	require.NoError(t, r.RenderValidationError(partRec, req, "partials/form.html", "note_form", pd, valErr))
	assert.Equal(t, http.StatusUnprocessableEntity, partRec.Code)
	assert.NotContains(t, partRec.Body.String(), "<!doctype html>")
	assert.Contains(t, partRec.Body.String(), "must be at least 3 characters")

	// Path traversal in template path is rejected.
	err = r.RenderPage(httptest.NewRecorder(), req, http.StatusOK, "../etc/passwd", pd)
	require.Error(t, err)

	// Concurrent rendering is race-free.
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			assert.NoError(t, r.RenderPage(w, req, http.StatusOK, "pages/home.html", pd))
			assert.Equal(t, http.StatusOK, w.Code)
		})
	}
	wg.Wait()
}

func TestRendererDevReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "layouts"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "pages"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "layouts/base.html"), []byte(`{{ template "content" . }}`), 0o600))
	pageFile := filepath.Join(dir, "pages/index.html")
	require.NoError(t, os.WriteFile(pageFile, []byte(`{{ define "content" }}v1{{ end }}`), 0o600))

	r, err := htmx.NewRenderer(nil, htmx.WithDevReload(dir), htmx.WithPartials())
	require.NoError(t, err)

	rec1 := httptest.NewRecorder()
	require.NoError(t, r.RenderPage(rec1, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, "pages/index.html", nil))
	assert.Equal(t, "v1", rec1.Body.String())

	// Update template on disk and verify dev reload picks up v2 immediately.
	require.NoError(t, os.WriteFile(pageFile, []byte(`{{ define "content" }}v2{{ end }}`), 0o600))
	rec2 := httptest.NewRecorder()
	require.NoError(t, r.RenderPage(rec2, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, "pages/index.html", nil))
	assert.Equal(t, "v2", rec2.Body.String())
}

func TestExtractFormErrorsDoesNotLeakInternalErrors(t *testing.T) {
	t.Parallel()

	fe := htmx.ExtractFormErrors(errors.New("pq: password authentication failed for user root"))
	assert.True(t, fe.HasErrors())
	assert.Equal(t, http.StatusInternalServerError, fe.Status)
	assert.NotContains(t, fe.Detail, "password")
	assert.NotContains(t, fe.Detail, "root")
	assert.Equal(t, http.StatusInternalServerError, htmx.ValidationStatus(errors.New("boom")))

	prob := api.BadRequest("email already taken")
	feProb := htmx.ExtractFormErrors(prob)
	assert.Equal(t, "email already taken", feProb.Detail)
	assert.Equal(t, http.StatusUnprocessableEntity, htmx.ValidationStatus(prob))
}

func TestHeadersRedirectAndSafeRedirectTarget(t *testing.T) {
	t.Parallel()

	// Request helpers.
	hxReq := httptest.NewRequest(http.MethodPost, "/notes", nil)
	hxReq.Header.Set(htmx.HeaderHXRequest, "true")
	hxReq.Header.Set(htmx.HeaderHXBoosted, "true")
	hxReq.Header.Set(htmx.HeaderHXTarget, "notes-list")
	hxReq.Header.Set(htmx.HeaderHXCurrentURL, "http://localhost:8080/notes")

	assert.True(t, htmx.IsHTMX(hxReq))
	assert.True(t, htmx.IsBoosted(hxReq))
	assert.Equal(t, "notes-list", htmx.Target(hxReq))
	assert.Equal(t, "http://localhost:8080/notes", htmx.CurrentURL(hxReq))

	// Response trigger merging & toast helper.
	rec := httptest.NewRecorder()
	htmx.SetTrigger(rec, "notesChanged")
	htmx.SetToast(rec, "success", "Note saved")
	htmx.SetRetarget(rec, "#notes-list")
	htmx.SetReswap(rec, "outerHTML")
	htmx.SetPushURL(rec, "/notes")

	var trig map[string]any
	require.NoError(t, json.Unmarshal([]byte(rec.Header().Get(htmx.HeaderHXTriggerResp)), &trig))
	assert.Equal(t, true, trig["notesChanged"])
	toast, ok := trig["toast"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "success", toast["level"])
	assert.Equal(t, "Note saved", toast["message"])
	assert.Equal(t, "#notes-list", rec.Header().Get(htmx.HeaderHXRetarget))
	assert.Equal(t, "outerHTML", rec.Header().Get(htmx.HeaderHXReswap))
	assert.Equal(t, "/notes", rec.Header().Get(htmx.HeaderHXPushURL))

	// Redirect uses HX-Redirect for HTMX and 303 See Other for normal browser requests.
	hxRec := httptest.NewRecorder()
	htmx.Redirect(hxRec, hxReq, "/dashboard")
	assert.Equal(t, http.StatusOK, hxRec.Code)
	assert.Equal(t, "/dashboard", hxRec.Header().Get(htmx.HeaderHXRedirect))

	browserRec := httptest.NewRecorder()
	htmx.Redirect(browserRec, httptest.NewRequest(http.MethodPost, "/login", nil), "/dashboard")
	assert.Equal(t, http.StatusSeeOther, browserRec.Code)
	assert.Equal(t, "/dashboard", browserRec.Header().Get("Location"))

	// Open-redirect defenses.
	assert.Equal(t, "/notes?tab=open", htmx.SafeRedirectTarget("/notes?tab=open", "/"))
	for _, unsafe := range []string{
		"",
		"https://evil.example/phish",
		"http://evil.example",
		"//evil.example/phish",
		`/\evil.example`,
		"javascript:alert(1)",
		"/ok\r\nSet-Cookie: pwn=1",
		"relative/no-slash",
	} {
		assert.Equal(t, "/fallback", htmx.SafeRedirectTarget(unsafe, "/fallback"), "input %q must be rejected", unsafe)
	}
}

func TestRequireAuthAndCSPStaticAssets(t *testing.T) {
	t.Parallel()

	r := api.NewRouter()
	// Global API security headers enforce strict default-src 'none'.
	r.Use(middleware.SecurityHeaders(middleware.DefaultSecurityHeadersConfig()))

	v1 := r.Group("/api/v1")
	require.NoError(t, api.Get(v1, "/ping", func(context.Context, api.Empty) (map[string]string, error) {
		return map[string]string{"pong": "ok"}, nil
	}, api.WithName("api.ping")))

	require.NoError(t, htmx.MountStatic(r, "/static"))

	web := r.Group("", htmx.SecurityHeaders(), htmx.RequireAuth("/login")).ExcludeOpenAPI()
	require.NoError(t, web.HandleFunc(http.MethodGet, "/notes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", htmx.ContentTypeHTML)
		_, _ = w.Write([]byte("<h1>Protected Notes</h1>"))
	}, api.WithName("web.notes")))

	// 1. API route retains strict default-src 'none' CSP.
	apiRec := httptest.NewRecorder()
	r.ServeHTTP(apiRec, httptest.NewRequest(http.MethodGet, "/api/v1/ping", nil))
	assert.Equal(t, http.StatusOK, apiRec.Code)
	assert.Contains(t, apiRec.Header().Get("Content-Security-Policy"), "default-src 'none'")

	// 2. Unauthenticated browser request redirects to /login?next=%2Fnotes.
	unauthRec := httptest.NewRecorder()
	r.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/notes?filter=mine", nil))
	assert.Equal(t, http.StatusSeeOther, unauthRec.Code)
	assert.Equal(t, "/login?next=%2Fnotes%3Ffilter%3Dmine", unauthRec.Header().Get("Location"))

	// 3. Unauthenticated HTMX request receives HX-Redirect with 200.
	unauthHX := httptest.NewRequest(http.MethodGet, "/notes", nil)
	unauthHX.Header.Set(htmx.HeaderHXRequest, "true")
	unauthHXRec := httptest.NewRecorder()
	r.ServeHTTP(unauthHXRec, unauthHX)
	assert.Equal(t, http.StatusOK, unauthHXRec.Code)
	assert.Equal(t, "/login?next=%2Fnotes", unauthHXRec.Header().Get(htmx.HeaderHXRedirect))

	// 4. Authenticated browser request reaches handler with strict HTML CSP (script-src 'self').
	authReq := httptest.NewRequest(http.MethodGet, "/notes", nil)
	authReq = authReq.WithContext(session.WithIdentity(authReq.Context(), &identity.Identity{
		ID:    "usr_1",
		State: identity.StateActive,
	}))
	authRec := httptest.NewRecorder()
	r.ServeHTTP(authRec, authReq)
	assert.Equal(t, http.StatusOK, authRec.Code)
	assert.Contains(t, authRec.Body.String(), "Protected Notes")
	csp := authRec.Header().Get("Content-Security-Policy")
	assert.Contains(t, csp, "script-src 'self'")
	assert.Contains(t, csp, "frame-ancestors 'none'")
	assert.NotContains(t, csp, "unsafe-inline")

	// 5. Embedded static assets serve with 200 OK and cache headers (GET & HEAD).
	for _, asset := range []string{"/static/htmx.min.js", "/static/butterfly-htmx.js", "/static/butterfly.css"} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, asset, nil))
		assert.Equal(t, http.StatusOK, rec.Code, "asset %s", asset)
		assert.NotEmpty(t, rec.Body.Bytes())
		assert.Contains(t, rec.Header().Get("Cache-Control"), "max-age=")
		if asset == "/static/butterfly-htmx.js" {
			assert.Contains(t, rec.Body.String(), "data-bf-sse-url")
			assert.Contains(t, rec.Body.String(), "data-bf-sse-event")
			assert.Contains(t, rec.Body.String(), "EventSource")
		}

		headRec := httptest.NewRecorder()
		r.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, asset, nil))
		assert.Equal(t, http.StatusOK, headRec.Code, "HEAD asset %s", asset)
	}

	// 6. OpenAPI 3.1 output excludes /static/* and /notes completely.
	doc := openapi.Generate(r.Routes(), openapi.Config{Title: "Web+API", Version: "1.0.0"})
	assert.Contains(t, doc.Paths, "/api/v1/ping")
	assert.NotContains(t, doc.Paths, "/notes")
	assert.NotContains(t, doc.Paths, "/static/{path...}")
}
