// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/session), Copyright © Ory Corp.
// Modifications: Adapted to Butterfly's dual-client (Angular browser cookie+CSRF
// and Flutter API Bearer/JWT) session model and context propagation helpers.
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

// Package session provides Butterfly's dual-client session lifecycle:
// issuance, WhoAmI validation, AAL1/AAL2 assurance tracking, single and
// all-device revocation, JWK-signed Session-to-JWT tokenization, browser
// HttpOnly cookie + CSRF protection, and API Bearer / X-Session-Token auth.
package session

import (
	"context"
	"errors"
	"net/http"
	"time"

	"butterfly/auth/identity"
)

// Sentinel errors returned by session operations.
var (
	ErrNotFound         = errors.New("session not found")
	ErrSessionInactive  = errors.New("session is inactive or revoked")
	ErrSessionExpired   = errors.New("session has expired")
	ErrInvalidToken     = errors.New("invalid session token")
	ErrCSRFMismatch     = errors.New("missing or invalid CSRF token")
	ErrUnauthenticated  = errors.New("authentication required")
	ErrIdentityInactive = errors.New("identity is inactive")
	ErrTokenizerMissing = errors.New("jwk store is required for session JWT tokenization")
)

// AAL represents NIST SP 800-63B Authenticator Assurance Level.
type AAL string

const (
	// AAL1 indicates single-factor authentication (e.g., password).
	AAL1 AAL = "aal1"
	// AAL2 indicates multi-factor authentication (e.g., password + TOTP).
	AAL2 AAL = "aal2"
)

// ClientMode identifies how the client authenticates with Butterfly.
type ClientMode string

const (
	// ClientModeAPI uses Authorization: Bearer or X-Session-Token headers (Flutter/mobile/CLI).
	ClientModeAPI ClientMode = "api"
	// ClientModeBrowser uses HttpOnly cookies paired with CSRF tokens (Angular/SPA).
	ClientModeBrowser ClientMode = "browser"
)

// AuthenticationMethod records a completed authentication factor in a session's AMR list.
type AuthenticationMethod struct {
	Method      string    `json:"method"`
	AAL         AAL       `json:"aal"`
	CompletedAt time.Time `json:"completed_at"`
}

// Session represents an authenticated user session.
type Session struct {
	ID              string                 `json:"id"`
	IdentityID      string                 `json:"identity_id"`
	Active          bool                   `json:"active"`
	AAL             AAL                    `json:"authenticator_assurance_level"`
	AMR             []AuthenticationMethod `json:"authentication_methods"`
	IssuedAt        time.Time              `json:"issued_at"`
	AuthenticatedAt time.Time              `json:"authenticated_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
	RevokedAt       *time.Time             `json:"revoked_at,omitempty"`
	IPAddress       string                 `json:"ip_address,omitempty"`
	UserAgent       string                 `json:"user_agent,omitempty"`
	Identity        *identity.Identity     `json:"identity,omitempty"`
	// Tokenized holds an optional short-lived JWT representation signed by auth/jwk.
	Tokenized string `json:"tokenized,omitempty"`

	// Token and CSRFToken hold plaintext secrets ONLY when newly issued or rotated;
	// they are never serialized into default Session JSON responses and are stored
	// strictly as SHA-256 hashes in the database.
	Token     string `json:"-"`
	CSRFToken string `json:"-"`

	// csrfTokenHash stores the SHA-256 hex digest loaded from DB for constant-time CSRF checks.
	csrfTokenHash string
}

// IsValidAt reports whether s is active and has not expired at t.
func (s *Session) IsValidAt(t time.Time) bool {
	return s != nil && s.Active && s.RevokedAt == nil && t.Before(s.ExpiresAt)
}

type (
	sessionContextKey     struct{}
	identityContextKey    struct{}
	requestMetaContextKey struct{}
)

// RequestMeta carries per-request HTTP context (client IP, User-Agent, auth mode,
// and ResponseWriter cookie access) so typed api.HandlerFunc endpoints can set or
// clear HttpOnly session cookies without abandoning Butterfly's typed handler contract.
type RequestMeta struct {
	Writer      http.ResponseWriter
	Request     *http.Request
	IPAddress   string
	UserAgent   string
	AuthMode    ClientMode
	UsedCookie  bool
	RawToken    string
	CSRFToken   string
	ForceAuthed bool
}

// WithSession attaches sess (and sess.Identity if present) to ctx.
func WithSession(ctx context.Context, sess *Session) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithValue(ctx, sessionContextKey{}, sess)
	if sess != nil && sess.Identity != nil {
		ctx = context.WithValue(ctx, identityContextKey{}, sess.Identity)
	}
	return ctx
}

// SessionFromContext retrieves the authenticated *Session from ctx, if any.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	if ctx == nil {
		return nil, false
	}
	sess, ok := ctx.Value(sessionContextKey{}).(*Session)
	return sess, ok && sess != nil
}

// WithIdentity attaches id to ctx.
func WithIdentity(ctx context.Context, id *identity.Identity) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, identityContextKey{}, id)
}

// IdentityFromContext retrieves the authenticated *identity.Identity from ctx,
// falling back to the Identity embedded in an active Session if present.
func IdentityFromContext(ctx context.Context) (*identity.Identity, bool) {
	if ctx == nil {
		return nil, false
	}
	if id, ok := ctx.Value(identityContextKey{}).(*identity.Identity); ok && id != nil {
		return id, true
	}
	if sess, ok := SessionFromContext(ctx); ok && sess.Identity != nil {
		return sess.Identity, true
	}
	return nil, false
}

// WithRequestMeta attaches per-request HTTP metadata to ctx.
func WithRequestMeta(ctx context.Context, meta *RequestMeta) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestMetaContextKey{}, meta)
}

// RequestMetaFromContext retrieves per-request HTTP metadata from ctx.
func RequestMetaFromContext(ctx context.Context) (*RequestMeta, bool) {
	if ctx == nil {
		return nil, false
	}
	meta, ok := ctx.Value(requestMetaContextKey{}).(*RequestMeta)
	return meta, ok && meta != nil
}

// CSRFTokenFromContext returns the verified plaintext CSRF token associated
// with the current authenticated browser session, or an empty string when
// unavailable (e.g. unauthenticated or non-browser API requests).
func CSRFTokenFromContext(ctx context.Context) string {
	if sess, ok := SessionFromContext(ctx); ok && sess.CSRFToken != "" {
		return sess.CSRFToken
	}
	if meta, ok := RequestMetaFromContext(ctx); ok && meta.CSRFToken != "" {
		return meta.CSRFToken
	}
	return ""
}
