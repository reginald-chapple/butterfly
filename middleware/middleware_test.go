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

package middleware_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/config"
	"butterfly/log"
	"butterfly/middleware"
)

func TestDefaultStack_RequestIDLoggingHeadersAndRecover(t *testing.T) {
	var logBuf bytes.Buffer
	logger := log.New(log.WithWriter(&logBuf), log.WithFormat(config.LogFormatJSON))

	cfg := config.Default()
	cfg.Env = config.EnvProduction
	cfg.Security.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.Security.AllowedOrigins = []string{"https://app.example.com"}
	cfg.Security.AllowCredentials = true
	cfg.Server.MaxBodyBytes = 64

	r := api.NewRouter()
	r.Use(middleware.DefaultStack(cfg, logger)...)

	require.NoError(t, api.Get(r, "/ok", func(ctx context.Context, _ api.Empty) (map[string]string, error) {
		return map[string]string{"request_id": api.RequestIDFromContext(ctx)}, nil
	}))
	require.NoError(t, api.Get(r, "/panic", func(context.Context, api.Empty) (api.Empty, error) {
		panic("secret database password in panic")
	}))
	require.NoError(t, api.Post(r, "/echo", func(_ context.Context, req struct {
		Body string `json:"body"`
	}) (map[string]string, error) {
		return map[string]string{"body": req.Body}, nil
	}))

	t.Run("normal request gets security headers, HSTS on https, request id, and access log", func(t *testing.T) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/ok", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set(middleware.HeaderRequestID, "req_client_123")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "req_client_123", rec.Header().Get(middleware.HeaderRequestID))
		assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
		assert.Equal(t, "DENY", rec.Header().Get("X-Frame-Options"))
		assert.Equal(t, "no-referrer", rec.Header().Get("Referrer-Policy"))
		assert.Equal(t, "default-src 'none'; frame-ancestors 'none'", rec.Header().Get("Content-Security-Policy"))
		assert.Contains(t, rec.Header().Get("Strict-Transport-Security"), "max-age=31536000")

		var logEntry map[string]any
		require.NoError(t, json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &logEntry))
		assert.Equal(t, "http request", logEntry["msg"])
		assert.Equal(t, "req_client_123", logEntry[log.RequestIDKey])
		assert.Equal(t, float64(http.StatusOK), logEntry["status"])
	})

	t.Run("sanitizes unsafe incoming request ID header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ok", nil)
		req.Header.Set(middleware.HeaderRequestID, "bad id\r\nX-Injected: yes")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		generated := rec.Header().Get(middleware.HeaderRequestID)
		assert.Len(t, generated, 32)
		assert.NotContains(t, generated, "bad")
	})

	t.Run("recover catches panic without leaking panic message", func(t *testing.T) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/panic", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Equal(t, api.ContentTypeProblemJSON, rec.Header().Get("Content-Type"))
		assert.NotContains(t, rec.Body.String(), "secret database password")

		var prob api.Problem
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &prob))
		assert.NotEmpty(t, prob.RequestID)
	})

	t.Run("max body bytes rejects oversized JSON with 413 RFC 9457", func(t *testing.T) {
		oversized := `{"body":"` + strings.Repeat("x", 128) + `"}`
		req := httptest.NewRequest(http.MethodPost, "/echo", strings.NewReader(oversized))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
		assert.Equal(t, api.ContentTypeProblemJSON, rec.Header().Get("Content-Type"))
	})
}

func TestCORS_StrictAllowlistAndPreflight(t *testing.T) {
	r := api.NewRouter()
	r.Use(middleware.CORS(middleware.CORSConfig{
		AllowedOrigins:   []string{"https://app.example.com", "*"}, // '*' must be ignored when AllowCredentials is true
		AllowCredentials: true,
	}))
	require.NoError(t, api.Get(r, "/me", func(context.Context, api.Empty) (map[string]string, error) {
		return map[string]string{"user": "ada"}, nil
	}))

	t.Run("allowed origin preflight succeeds with 204 and credentials", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodOptions, "/me", nil)
		req.Header.Set("Origin", "https://app.example.com")
		req.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNoContent, rec.Code)
		assert.Equal(t, "https://app.example.com", rec.Header().Get("Access-Control-Allow-Origin"))
		assert.Equal(t, "true", rec.Header().Get("Access-Control-Allow-Credentials"))
		assert.Contains(t, rec.Header().Values("Vary"), "Origin")
	})

	t.Run("untrusted, prefix-spoofed, and null origins are blocked", func(t *testing.T) {
		badOrigins := []string{
			"https://evil.com",
			"https://app.example.com.evil.com",
			"http://app.example.com",
			"null",
		}
		for _, origin := range badOrigins {
			pre := httptest.NewRequest(http.MethodOptions, "/me", nil)
			pre.Header.Set("Origin", origin)
			pre.Header.Set("Access-Control-Request-Method", "GET")
			preRec := httptest.NewRecorder()
			r.ServeHTTP(preRec, pre)
			assert.Equal(t, http.StatusForbidden, preRec.Code, "origin %q preflight must be forbidden", origin)
			assert.Empty(t, preRec.Header().Get("Access-Control-Allow-Origin"))

			get := httptest.NewRequest(http.MethodGet, "/me", nil)
			get.Header.Set("Origin", origin)
			getRec := httptest.NewRecorder()
			r.ServeHTTP(getRec, get)
			assert.Empty(t, getRec.Header().Get("Access-Control-Allow-Origin"), "origin %q must not be reflected", origin)
		}
	})
}

func TestCompress_GzipEncoding(t *testing.T) {
	r := api.NewRouter()
	r.Use(middleware.Compress())
	require.NoError(t, api.Get(r, "/data", func(context.Context, api.Empty) (map[string]string, error) {
		return map[string]string{"payload": strings.Repeat("butterfly-", 20)}, nil
	}))
	require.NoError(t, api.Delete(r, "/empty", func(context.Context, api.Empty) (api.Empty, error) {
		return api.Empty{}, nil
	}))

	req := httptest.NewRequest(http.MethodGet, "/data", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
	assert.Contains(t, rec.Header().Values("Vary"), "Accept-Encoding")

	gzr, err := gzip.NewReader(rec.Body)
	require.NoError(t, err)
	defer gzr.Close()
	raw, err := io.ReadAll(gzr)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "butterfly-")

	// 204 No Content must not set Content-Encoding: gzip.
	delReq := httptest.NewRequest(http.MethodDelete, "/empty", nil)
	delReq.Header.Set("Accept-Encoding", "gzip")
	delRec := httptest.NewRecorder()
	r.ServeHTTP(delRec, delReq)
	assert.Equal(t, http.StatusNoContent, delRec.Code)
	assert.Empty(t, delRec.Header().Get("Content-Encoding"))
}
