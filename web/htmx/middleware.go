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

package htmx

import (
	"net/http"
	"net/url"
	"strings"

	"butterfly/api"
	"butterfly/auth/session"
)

// SecurityHeadersConfig configures strict browser security headers scoped to
// server-rendered HTML/HTMX route groups (overriding Butterfly's headless API
// default `default-src 'none'` CSP for browser pages and embedded assets).
type SecurityHeadersConfig struct {
	ContentTypeNoSniff    bool
	FrameOptions          string
	ReferrerPolicy        string
	ContentSecurityPolicy string
	PermissionsPolicy     string
	CrossOriginResource   string
}

// DefaultSecurityHeadersConfig returns strict, zero-CDN HTML/HTMX security
// headers forbidding inline scripts and framing (`script-src 'self'`, `frame-ancestors 'none'`).
func DefaultSecurityHeadersConfig() SecurityHeadersConfig {
	return SecurityHeadersConfig{
		ContentTypeNoSniff: true,
		FrameOptions:       "DENY",
		ReferrerPolicy:     "strict-origin-when-cross-origin",
		ContentSecurityPolicy: "default-src 'self'; " +
			"script-src 'self'; " +
			"style-src 'self'; " +
			"img-src 'self' data:; " +
			"font-src 'self'; " +
			"connect-src 'self'; " +
			"form-action 'self'; " +
			"base-uri 'self'; " +
			"frame-ancestors 'none'",
		PermissionsPolicy:   "geolocation=(), microphone=(), camera=()",
		CrossOriginResource: "same-origin",
	}
}

// SecurityHeaders attaches HTML-appropriate defense-in-depth headers on a web
// route group without relaxing Butterfly's stricter `default-src 'none'` CSP
// on `/api/v1/*` JSON endpoints.
func SecurityHeaders(cfgs ...SecurityHeadersConfig) api.Middleware {
	cfg := DefaultSecurityHeadersConfig()
	if len(cfgs) > 0 {
		cfg = cfgs[0]
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			if cfg.ContentTypeNoSniff {
				h.Set("X-Content-Type-Options", "nosniff")
			}
			if cfg.FrameOptions != "" {
				h.Set("X-Frame-Options", cfg.FrameOptions)
			}
			if cfg.ReferrerPolicy != "" {
				h.Set("Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.ContentSecurityPolicy != "" {
				h.Set("Content-Security-Policy", cfg.ContentSecurityPolicy)
			}
			if cfg.PermissionsPolicy != "" {
				h.Set("Permissions-Policy", cfg.PermissionsPolicy)
			}
			if cfg.CrossOriginResource != "" {
				h.Set("Cross-Origin-Resource-Policy", cfg.CrossOriginResource)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAuth guards browser/HTMX routes by redirecting unauthenticated users
// to loginURL (using HX-Redirect for HTMX calls or 303 See Other for full page
// loads). For safe GET/HEAD requests, a validated relative `?next=` parameter
// is appended so the user returns to their destination after sign-in.
func RequireAuth(loginURL string) api.Middleware {
	loginPath := SafeRedirectTarget(loginURL, "/login")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := session.IdentityFromContext(r.Context()); ok {
				next.ServeHTTP(w, r)
				return
			}

			dest := loginPath
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				nextPath := SafeRedirectTarget(r.URL.RequestURI(), "/")
				if nextPath != "" && nextPath != loginPath && !strings.HasPrefix(nextPath, loginPath+"?") {
					sep := "?"
					if strings.Contains(dest, "?") {
						sep = "&"
					}
					dest = dest + sep + "next=" + url.QueryEscape(nextPath)
				}
			}
			Redirect(w, r, dest)
		})
	}
}
