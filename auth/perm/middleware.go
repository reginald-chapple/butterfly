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

package perm

import (
	"fmt"
	"net/http"

	"butterfly/api"
	"butterfly/auth/session"
)

// Require returns route-level middleware requiring an authenticated active
// identity possessing ALL specified app.action permissions (e.g. "posts.write").
// Unauthenticated callers receive RFC 9457 401; unauthorized callers receive 403.
func Require(checker Checker, codenames ...string) api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := session.IdentityFromContext(r.Context())
			if !ok {
				api.WriteProblem(w, r, api.Unauthorized("authentication is required").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}
			if !actor.IsActive() {
				api.WriteProblem(w, r, api.Forbidden("account is inactive").
					WithType("https://butterfly.dev/problems/forbidden"))
				return
			}
			if checker == nil {
				api.WriteProblem(w, r, api.InternalServerError())
				return
			}
			for _, cn := range codenames {
				allowed, err := checker.HasPermission(r.Context(), actor, cn)
				if err != nil {
					api.WriteError(w, r, err)
					return
				}
				if !allowed {
					api.WriteProblem(w, r, api.Forbidden(fmt.Sprintf("missing required permission %q", cn)).
						WithType("https://butterfly.dev/problems/permission-denied"))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAny returns route-level middleware requiring at least ONE of codenames.
func RequireAny(checker Checker, codenames ...string) api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := session.IdentityFromContext(r.Context())
			if !ok {
				api.WriteProblem(w, r, api.Unauthorized("authentication is required").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}
			if !actor.IsActive() {
				api.WriteProblem(w, r, api.Forbidden("account is inactive").
					WithType("https://butterfly.dev/problems/forbidden"))
				return
			}
			if checker == nil {
				api.WriteProblem(w, r, api.InternalServerError())
				return
			}
			for _, cn := range codenames {
				allowed, err := checker.HasPermission(r.Context(), actor, cn)
				if err != nil {
					api.WriteError(w, r, err)
					return
				}
				if allowed {
					next.ServeHTTP(w, r)
					return
				}
			}
			api.WriteProblem(w, r, api.Forbidden("insufficient permissions").
				WithType("https://butterfly.dev/problems/permission-denied"))
		})
	}
}

// Require returns route-level middleware requiring an authenticated active
// identity possessing ALL specified app.action permissions.
func (s *Service) Require(codenames ...string) api.Middleware {
	return Require(s, codenames...)
}

// RequireAny returns route-level middleware requiring at least ONE of codenames.
func (s *Service) RequireAny(codenames ...string) api.Middleware {
	return RequireAny(s, codenames...)
}

// RequireAAL2 enforces that the current session has completed multi-factor
// authentication (Authenticator Assurance Level 2).
// Unauthenticated requests receive 401; AAL1 sessions receive 403 with problem
// type "https://butterfly.dev/problems/aal2-required".
func RequireAAL2() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sess, ok := session.SessionFromContext(r.Context())
			if !ok {
				api.WriteProblem(w, r, api.Unauthorized("authentication is required").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}
			if sess.AAL != session.AAL2 {
				api.WriteProblem(w, r, api.Forbidden("multi-factor authentication (AAL2) is required for this operation").
					WithType("https://butterfly.dev/problems/aal2-required"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireStaff enforces that the authenticated identity has IsStaff or IsSuperuser.
func RequireStaff() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := session.IdentityFromContext(r.Context())
			if !ok {
				api.WriteProblem(w, r, api.Unauthorized("authentication is required").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}
			if !actor.IsActive() || (!actor.IsStaff && !actor.IsSuperuser) {
				api.WriteProblem(w, r, api.Forbidden("staff privileges are required").
					WithType("https://butterfly.dev/problems/permission-denied"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireSuperuser enforces that the authenticated identity is an active superuser.
func RequireSuperuser() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := session.IdentityFromContext(r.Context())
			if !ok {
				api.WriteProblem(w, r, api.Unauthorized("authentication is required").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}
			if !actor.IsActive() || !actor.IsSuperuser {
				api.WriteProblem(w, r, api.Forbidden("superuser privileges are required").
					WithType("https://butterfly.dev/problems/permission-denied"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
