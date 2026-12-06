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

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/app"
	"butterfly/config"
	"butterfly/log"
)

type createUserReq struct {
	TenantID string `path:"tenant_id" validate:"required"`
	DryRun   bool   `query:"dry_run"`
	TraceKey string `header:"X-Trace-Key"`
	Email    string `json:"email" validate:"required,email"`
	Name     string `json:"name" validate:"required,min=2,max=40"`
	Role     string `json:"role" validate:"oneof=member editor"`
}

func (r createUserReq) Validate() error {
	if strings.HasSuffix(r.Email, "@blocked.example") {
		fe := api.NewFieldErrors()
		fe.Add("email", "domain is not permitted")
		return fe
	}
	return nil
}

type createUserResp struct {
	TenantID string `json:"tenant_id"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	DryRun   bool   `json:"dry_run"`
	TraceKey string `json:"trace_key,omitempty"`
}

func TestRouter_TypedDecodeValidateAndReverseURL(t *testing.T) {
	r := api.NewRouter()
	v1 := r.Group("/api/v1")

	require.NoError(t, api.Post(v1, "/tenants/{tenant_id}/users",
		func(_ context.Context, req createUserReq) (createUserResp, error) {
			return createUserResp{
				TenantID: req.TenantID,
				Email:    req.Email,
				Name:     req.Name,
				DryRun:   req.DryRun,
				TraceKey: req.TraceKey,
			}, nil
		},
		api.WithName("users.create"),
		api.WithStatus(http.StatusCreated),
		api.WithSummary("Create a tenant user"),
		api.WithTags("users"),
	))

	require.NoError(t, api.Delete(v1, "/tenants/{tenant_id}/users/{id}",
		func(_ context.Context, _ api.Empty) (api.Empty, error) {
			return api.Empty{}, nil
		},
		api.WithName("users.delete"),
	))

	// Reverse URL lookup.
	u, err := r.URL("users.create", map[string]string{"tenant_id": "acme"})
	require.NoError(t, err)
	assert.Equal(t, "/api/v1/tenants/acme/users", u)

	_, err = r.URL("users.create", nil)
	assert.ErrorIs(t, err, api.ErrMissingPathParam)
	_, err = r.URL("unknown.route", nil)
	assert.ErrorIs(t, err, api.ErrRouteNotFound)

	// Duplicate route name rejected.
	err = api.Get(v1, "/dup", func(context.Context, api.Empty) (api.Empty, error) {
		return api.Empty{}, nil
	}, api.WithName("users.create"))
	assert.ErrorIs(t, err, api.ErrDuplicateRouteName)

	// Valid POST request.
	body := `{"email":"ada@example.com","name":"Ada Lovelace","role":"editor"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/users?dry_run=true", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Trace-Key", "tr_99")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusCreated, rec.Code)
	assert.Equal(t, api.ContentTypeJSON, rec.Header().Get("Content-Type"))

	var got createUserResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, createUserResp{
		TenantID: "acme",
		Email:    "ada@example.com",
		Name:     "Ada Lovelace",
		DryRun:   true,
		TraceKey: "tr_99",
	}, got)

	// Empty response defaults to 204 No Content.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/tenants/acme/users/1", nil)
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, delReq)
	assert.Equal(t, http.StatusNoContent, delRec.Code)
	assert.Empty(t, delRec.Body.Bytes())
}

func TestRouter_RFC9457ValidationAndMassAssignmentProtection(t *testing.T) {
	r := api.NewRouter()
	require.NoError(t, api.Post(r, "/users",
		func(_ context.Context, req createUserReq) (createUserResp, error) {
			return createUserResp{Email: req.Email}, nil
		},
	))

	t.Run("struct tag validation produces 422 problem+json with field errors", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`{"email":"not-an-email","name":"A","role":"superadmin"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		assert.Equal(t, api.ContentTypeProblemJSON, rec.Header().Get("Content-Type"))

		var prob api.Problem
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &prob))
		assert.Equal(t, http.StatusUnprocessableEntity, prob.Status)
		assert.Contains(t, prob.Errors, "email")
		assert.Contains(t, prob.Errors, "name")
		assert.Contains(t, prob.Errors, "role")
	})

	t.Run("custom Validator.Validate runs after tag rules", func(t *testing.T) {
		type simpleReq struct {
			Email string `json:"email" validate:"required,email"`
			Name  string `json:"name" validate:"required,min=2"`
		}
		// Wrap createUserReq on a path with tenant_id so tag rules pass first.
		r2 := api.NewRouter()
		require.NoError(t, api.Post(r2, "/tenants/{tenant_id}/users",
			func(_ context.Context, req createUserReq) (createUserResp, error) {
				return createUserResp{Email: req.Email}, nil
			},
		))
		_ = simpleReq{}

		req := httptest.NewRequest(http.MethodPost, "/tenants/acme/users", strings.NewReader(`{"email":"bad@blocked.example","name":"Grace"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r2.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		var prob api.Problem
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &prob))
		assert.Equal(t, []string{"domain is not permitted"}, prob.Errors["email"])
	})

	t.Run("rejects unknown fields to prevent mass assignment", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`{"email":"ada@example.com","name":"Ada","isAdmin":true}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		var prob api.Problem
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &prob))
		assert.Contains(t, prob.Errors, "isAdmin")
	})

	t.Run("rejects unsupported media type and trailing JSON garbage", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`email=ada@example.com`))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnsupportedMediaType, rec.Code)

		req2 := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`{"email":"a@b.com","name":"Ada"}{"extra":1}`))
		req2.Header.Set("Content-Type", "application/json")
		rec2 := httptest.NewRecorder()
		r.ServeHTTP(rec2, req2)
		assert.Equal(t, http.StatusBadRequest, rec2.Code)
	})
}

func TestRouter_404_405_AndInternalErrorMasking(t *testing.T) {
	r := api.NewRouter()
	require.NoError(t, api.Get(r, "/secret-boom", func(_ context.Context, _ api.Empty) (api.Empty, error) {
		return api.Empty{}, errors.New("sql: sensitive connection string leaked")
	}))

	// 500 masks internal error text.
	req := httptest.NewRequest(http.MethodGet, "/secret-boom", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, api.ContentTypeProblemJSON, rec.Header().Get("Content-Type"))
	assert.NotContains(t, rec.Body.String(), "sensitive connection string")

	// 404 returns RFC 9457 JSON.
	req404 := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	rec404 := httptest.NewRecorder()
	r.ServeHTTP(rec404, req404)
	assert.Equal(t, http.StatusNotFound, rec404.Code)
	assert.Equal(t, api.ContentTypeProblemJSON, rec404.Header().Get("Content-Type"))

	// 405 returns RFC 9457 JSON + Allow header.
	req405 := httptest.NewRequest(http.MethodPost, "/secret-boom", nil)
	rec405 := httptest.NewRecorder()
	r.ServeHTTP(rec405, req405)
	assert.Equal(t, http.StatusMethodNotAllowed, rec405.Code)
	assert.Equal(t, api.ContentTypeProblemJSON, rec405.Header().Get("Content-Type"))
	assert.Contains(t, rec405.Header().Get("Allow"), http.MethodGet)
}

type pingApp struct{}

func (pingApp) Name() string { return "ping" }

func (pingApp) RegisterRoutes(r *api.Router) error {
	return api.Get(r, "/health", func(_ context.Context, _ api.Empty) (map[string]string, error) {
		return map[string]string{"status": "ok"}, nil
	}, api.WithName("health"))
}

func TestApp_EngineDiscoveryAndLiveServer(t *testing.T) {
	apiApp := api.NewApp(
		api.WithListen(true),
		api.WithListenAddr("127.0.0.1:0"),
	)

	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(apiApp, pingApp{}),
	)
	require.NoError(t, err)
	require.NoError(t, e.Start(context.Background()))
	defer func() { require.NoError(t, e.Shutdown(context.Background())) }()

	require.NotEmpty(t, apiApp.Addr())
	router := app.MustResolve[*api.Router](e)
	assert.Len(t, router.Routes(), 1)

	resp, err := http.Get("http://" + apiApp.Addr() + "/health")
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var payload bytes.Buffer
	_, err = payload.ReadFrom(resp.Body)
	require.NoError(t, err)
	assert.JSONEq(t, `{"status":"ok"}`, payload.String())
}
