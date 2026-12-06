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

// Package auth provides Butterfly's built-in Ory-inspired single-binary
// authentication and authorization app, integrating password hashing, AEAD
// encryption at rest, JWK keysets, decoupled identities, dual-client sessions,
// headless self-service flows + TOTP MFA, RBAC/object-level policies, OAuth 2.1
// PKCE + rotating refresh tokens, system checks, and the createsuperuser CLI.
package auth

import (
	"context"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/session"
)

// Identity is an alias for identity.Identity for ergonomic top-level imports.
type Identity = identity.Identity

// Session is an alias for session.Session for ergonomic top-level imports.
type Session = session.Session

// WithIdentity attaches id to ctx.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return session.WithIdentity(ctx, id)
}

// IdentityFromContext retrieves the authenticated *Identity from ctx.
func IdentityFromContext(ctx context.Context) (*Identity, bool) {
	return session.IdentityFromContext(ctx)
}

// WithSession attaches sess (and its Identity if set) to ctx.
func WithSession(ctx context.Context, sess *Session) context.Context {
	return session.WithSession(ctx, sess)
}

// SessionFromContext retrieves the authenticated *Session from ctx.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	return session.SessionFromContext(ctx)
}

// Authenticator returns Butterfly's dual-client authentication middleware that
// injects *auth.Identity and *auth.Session into context.Context.
func Authenticator(mgr *session.Manager, opts ...session.AuthenticatorOption) api.Middleware {
	return mgr.Authenticator(opts...)
}

// RequireAuth returns middleware rejecting unauthenticated requests with RFC 9457 401.
func RequireAuth() api.Middleware {
	return session.RequireAuth()
}
