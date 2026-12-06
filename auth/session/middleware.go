// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/session), Copyright © Ory Corp.
// Modifications: Dual-client HTTP authentication middleware supporting Angular
// HttpOnly cookies + CSRF header verification and Flutter Bearer/X-Session-Token
// + JWT tokenization, emitting RFC 9457 Problem Details errors.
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

package session

import (
	"context"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"butterfly/api"
)

// Header and form field names recognized by Butterfly's dual-client authentication middleware.
const (
	HeaderAuthorization = "Authorization"
	HeaderSessionToken  = "X-Session-Token"
	HeaderCSRFToken     = "X-CSRF-Token"
	HeaderXSRFToken     = "X-XSRF-Token"
	FormFieldCSRF       = "_csrf"
)

const maxMultipartCSRFMemory = 10 << 20 // 10 MiB

// SetBrowserCookies writes the HttpOnly session cookie and the JS-readable
// CSRF cookie (compatible with Angular's HttpClientXsrfModule) to w.
func (m *Manager) SetBrowserCookies(w http.ResponseWriter, sess *Session) {
	if w == nil || sess == nil || sess.Token == "" {
		return
	}
	maxAge := max(int(time.Until(sess.ExpiresAt).Seconds()), 0)

	http.SetCookie(w, &http.Cookie{
		Name:     m.cfg.CookieName,
		Value:    sess.Token,
		Path:     m.cfg.CookiePath,
		Domain:   m.cfg.CookieDomain,
		Expires:  sess.ExpiresAt.UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   m.cfg.CookieSecure,
		SameSite: m.cfg.CookieSameSite,
	})

	if sess.CSRFToken != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     m.cfg.CSRFCookieName,
			Value:    sess.CSRFToken,
			Path:     m.cfg.CookiePath,
			Domain:   m.cfg.CookieDomain,
			Expires:  sess.ExpiresAt.UTC(),
			MaxAge:   maxAge,
			HttpOnly: false, // Readable by SPA (e.g. Angular) to echo in X-CSRF-Token.
			Secure:   m.cfg.CookieSecure,
			SameSite: m.cfg.CookieSameSite,
		})
	}
}

// ClearBrowserCookies expires both the session and CSRF cookies in w.
func (m *Manager) ClearBrowserCookies(w http.ResponseWriter) {
	if w == nil {
		return
	}
	epoch := time.Unix(0, 0).UTC()
	for _, name := range []string{m.cfg.CookieName, m.cfg.CSRFCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     m.cfg.CookiePath,
			Domain:   m.cfg.CookieDomain,
			Expires:  epoch,
			MaxAge:   -1,
			HttpOnly: name == m.cfg.CookieName,
			Secure:   m.cfg.CookieSecure,
			SameSite: m.cfg.CookieSameSite,
		})
	}
}

// TokenVerifier is an optional secondary verifier for Bearer JWTs (for example
// OAuth2 access tokens verified by auth/oauth2).
type TokenVerifier func(ctx context.Context, rawToken string) (*Session, error)

// AuthenticatorOption customizes Authenticator middleware behavior.
type AuthenticatorOption func(*authenticatorConfig)

type authenticatorConfig struct {
	bearerFallbacks []TokenVerifier
}

// WithBearerFallback registers a secondary verifier invoked when an Authorization:
// Bearer JWT is not a session JWT (for instance, an OAuth2 access token).
func WithBearerFallback(fn TokenVerifier) AuthenticatorOption {
	return func(c *authenticatorConfig) {
		if fn != nil {
			c.bearerFallbacks = append(c.bearerFallbacks, fn)
		}
	}
}

// Authenticator returns Butterfly's HTTP authentication middleware.
//
// It inspects credentials in priority order:
//  1. Authorization: Bearer <token> (JWT or opaque session token — API mode)
//  2. X-Session-Token: <token> (opaque session token — API mode)
//  3. HttpOnly session cookie (Browser mode — enforces CSRF header on state-changing methods)
//
// Requests carrying no credential pass through unauthenticated so public routes
// work; protect routes with RequireAuth() or perm.Require(...). Requests carrying
// invalid/expired credentials fail immediately with RFC 9457 401; cookie-authenticated
// mutations with missing/invalid CSRF tokens fail with RFC 9457 403.
func (m *Manager) Authenticator(opts ...AuthenticatorOption) api.Middleware {
	var cfg authenticatorConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			meta := &RequestMeta{
				Writer:    w,
				Request:   r,
				IPAddress: clientIP(r),
				UserAgent: r.UserAgent(),
				AuthMode:  ClientModeAPI,
			}

			rawBearer, hasBearer := extractBearerToken(r)
			rawSessionHdr := strings.TrimSpace(r.Header.Get(HeaderSessionToken))
			var rawCookie string
			if ck, err := r.Cookie(m.cfg.CookieName); err == nil {
				rawCookie = strings.TrimSpace(ck.Value)
			}

			ctx := WithRequestMeta(r.Context(), meta)

			// Preserve force-authenticated test contexts when no explicit credential overrides them.
			if !hasBearer && rawSessionHdr == "" && rawCookie == "" {
				if _, hasID := IdentityFromContext(ctx); hasID {
					meta.ForceAuthed = true
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			var (
				sess *Session
				err  error
			)

			switch {
			case hasBearer:
				meta.AuthMode = ClientModeAPI
				meta.RawToken = rawBearer
				sess, err = m.authenticateBearer(ctx, rawBearer, cfg.bearerFallbacks)
			case rawSessionHdr != "":
				meta.AuthMode = ClientModeAPI
				meta.RawToken = rawSessionHdr
				sess, err = m.Validate(ctx, rawSessionHdr)
			case rawCookie != "":
				meta.AuthMode = ClientModeBrowser
				meta.UsedCookie = true
				meta.RawToken = rawCookie
				sess, err = m.Validate(ctx, rawCookie)
				if err == nil {
					if csrfCk, ckErr := r.Cookie(m.cfg.CSRFCookieName); ckErr == nil {
						if candidate := strings.TrimSpace(csrfCk.Value); candidate != "" && m.VerifyCSRF(sess, candidate) {
							sess.CSRFToken = candidate
							meta.CSRFToken = candidate
						}
					}
					if isUnsafeMethod(r.Method) {
						csrfToken := extractCSRFToken(r)
						if !m.VerifyCSRF(sess, csrfToken) {
							api.WriteProblem(w, r, api.Forbidden("missing or invalid CSRF token").
								WithType("https://butterfly.dev/problems/csrf-invalid"))
							return
						}
						if sess.CSRFToken == "" {
							sess.CSRFToken = csrfToken
							meta.CSRFToken = csrfToken
						}
					}
				}
			}

			if err != nil {
				api.WriteProblem(w, r, api.Unauthorized("authentication failed: invalid or expired credentials").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}

			ctx = WithSession(ctx, sess)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireAuth rejects unauthenticated requests with an RFC 9457 401 Problem.
func RequireAuth() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := IdentityFromContext(r.Context()); !ok {
				api.WriteProblem(w, r, api.Unauthorized("authentication is required to access this resource").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (m *Manager) authenticateBearer(ctx context.Context, token string, fallbacks []TokenVerifier) (*Session, error) {
	if isCompactJWT(token) {
		sess, err := m.ValidateJWT(ctx, token)
		if err == nil {
			return sess, nil
		}
		for _, fb := range fallbacks {
			if fbSess, fbErr := fb(ctx, token); fbErr == nil && fbSess != nil {
				return fbSess, nil
			}
		}
		return nil, err
	}
	return m.Validate(ctx, token)
}

func extractBearerToken(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get(HeaderAuthorization))
	if raw == "" {
		return "", false
	}
	scheme, token, ok := strings.Cut(raw, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	return token, true
}

func extractCSRFToken(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get(HeaderCSRFToken)); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get(HeaderXSRFToken)); v != "" {
		return v
	}
	return extractCSRFFormField(r)
}

// extractCSRFFormField reads the _csrf field strictly from the POST/form body
// (never URL query parameters) when the request carries a standard HTML form
// Content-Type, supporting progressive-enhancement HTML forms alongside HTMX.
func extractCSRFFormField(r *http.Request) string {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return ""
	}
	switch mediaType {
	case "application/x-www-form-urlencoded":
		if err := r.ParseForm(); err != nil {
			return ""
		}
		return strings.TrimSpace(r.PostForm.Get(FormFieldCSRF))
	case "multipart/form-data":
		if err := r.ParseMultipartForm(maxMultipartCSRFMemory); err != nil {
			return ""
		}
		return strings.TrimSpace(r.PostForm.Get(FormFieldCSRF))
	default:
		return ""
	}
}

func isUnsafeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	default:
		return true
	}
}

func isCompactJWT(token string) bool {
	return strings.Count(token, ".") == 2
}

func clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
