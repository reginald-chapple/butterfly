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

// Package middleware provides Butterfly's standard HTTP middleware stack:
// request IDs, structured access logging, panic recovery, security headers,
// strict CORS, body size limits, and gzip compression.
package middleware

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"butterfly/api"
	"butterfly/config"
	"butterfly/log"
)

// HeaderRequestID is the HTTP header used to propagate request correlation IDs.
const HeaderRequestID = "X-Request-Id"

// DefaultStack returns Butterfly's recommended ordered middleware chain for
// headless JSON APIs:
//
//	RequestID -> Logger -> Recover -> SecurityHeaders -> CORS -> MaxBodyBytes -> Compress
func DefaultStack(cfg config.Config, logger *slog.Logger) []api.Middleware {
	secCfg := DefaultSecurityHeadersConfig()
	if cfg.IsProduction() {
		secCfg.HSTSMaxAge = 31536000 // 1 year
		secCfg.HSTSIncludeSubDomains = true
	}

	return []api.Middleware{
		RequestID(),
		Logger(logger),
		Recover(),
		SecurityHeaders(secCfg),
		CORS(CORSConfig{
			AllowedOrigins:   cfg.Security.AllowedOrigins,
			AllowCredentials: cfg.Security.AllowCredentials,
		}),
		MaxBodyBytes(cfg.Server.MaxBodyBytes),
		Compress(),
	}
}

// RequestID ensures every request has a safe correlation ID, attaches it to
// the response header, stores it in the request context, and enriches the
// context-scoped slog.Logger with request_id.
func RequestID() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := sanitizeRequestID(r.Header.Get(HeaderRequestID))
			if id == "" {
				id = generateRequestID()
			}

			w.Header().Set(HeaderRequestID, id)
			ctx := api.WithRequestID(r.Context(), id)
			ctx = log.WithRequestID(ctx, id)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// Logger attaches baseLogger to the request context (preserving any existing
// request_id) and emits a single structured access log record per HTTP request.
func Logger(baseLogger *slog.Logger) api.Middleware {
	if baseLogger == nil {
		baseLogger = slog.Default()
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			reqLogger := baseLogger
			if reqID := api.RequestIDFromContext(r.Context()); reqID != "" {
				reqLogger = reqLogger.With(slog.String(log.RequestIDKey, reqID))
			}

			ctx := log.WithContext(r.Context(), reqLogger)
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

			next.ServeHTTP(rec, r.WithContext(ctx))

			attrs := []any{
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", rec.status),
				slog.Int("bytes", rec.bytes),
				slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				slog.String("remote_addr", r.RemoteAddr),
			}

			switch {
			case rec.status >= http.StatusInternalServerError:
				reqLogger.Error("http request", attrs...)
			case rec.status >= http.StatusBadRequest:
				reqLogger.Warn("http request", attrs...)
			default:
				reqLogger.Info("http request", attrs...)
			}
		})
	}
}

// Recover catches panics in downstream handlers, logs the panic value and stack
// trace via slog, and writes a safe RFC 9457 500 Internal Server Error response
// without leaking internal details to the client.
func Recover() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					if rec == http.ErrAbortHandler {
						panic(rec)
					}
					log.FromContext(r.Context()).Error("http handler panicked",
						slog.String("method", r.Method),
						slog.String("path", r.URL.Path),
						slog.Any("panic", rec),
						slog.String("stack", string(debug.Stack())),
					)
					api.WriteProblem(w, r, api.InternalServerError())
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// MaxBodyBytes enforces a maximum request body size using http.MaxBytesReader.
// Non-positive limits disable the cap.
func MaxBodyBytes(limit int64) api.Middleware {
	return func(next http.Handler) http.Handler {
		if limit <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.status = code
	r.wroteHeader = true
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += n
	return n, err
}

// Unwrap allows http.ResponseController to access underlying ResponseWriter features.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func generateRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "req-fallback"
	}
	return hex.EncodeToString(b[:])
}

// sanitizeRequestID prevents log/header injection by accepting only short
// ASCII alphanumeric, hyphen, and underscore correlation IDs.
func sanitizeRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_'
		if !ok {
			return ""
		}
	}
	return s
}
