// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/session), Copyright © Ory Corp.
// Modifications: Implemented SQLite/PostgreSQL hashed-token session persistence,
// atomic AAL2 upgrade with token rotation, all-device revocation, and JWK-backed
// Session-to-JWT tokenization with revocation verification.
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
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/identity"
	"butterfly/auth/jwk"
	"butterfly/db"
	"butterfly/db/migrate"
)

const (
	timeFormat         = "2006-01-02T15:04:05.000000000Z"
	sessionTokenPrefix = "bf_sess_"
	tokenEntropyBytes  = 32
)

// Migration returns the database migration creating the auth_sessions table.
// Compatible with both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         "auth",
		ID:          "0003_session",
		Description: "Create auth_sessions table for hashed opaque sessions and AAL tracking",
		Dependencies: []migrate.Key{
			{App: "auth", ID: "0002_identity"},
		},
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS auth_sessions (
	id              TEXT    PRIMARY KEY,
	identity_id     TEXT    NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	token_hash      TEXT    NOT NULL UNIQUE,
	csrf_token_hash TEXT    NOT NULL,
	active          BOOLEAN NOT NULL DEFAULT TRUE,
	aal             TEXT    NOT NULL DEFAULT 'aal1',
	amr_json        TEXT    NOT NULL DEFAULT '[]',
	issued_at       TEXT    NOT NULL,
	authenticated_at TEXT   NOT NULL,
	expires_at      TEXT    NOT NULL,
	revoked_at      TEXT,
	ip_address      TEXT    NOT NULL DEFAULT '',
	user_agent      TEXT    NOT NULL DEFAULT '',
	created_at      TEXT    NOT NULL,
	updated_at      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_identity ON auth_sessions (identity_id, active);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions (expires_at);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS auth_sessions;`,
		},
	}
}

// Config controls session lifetimes, cookie attributes, and JWT tokenization.
type Config struct {
	Issuer         string
	Audience       string
	JWKSetName     string
	SessionTTL     time.Duration
	JWTTTL         time.Duration
	CookieName     string
	CSRFCookieName string
	CookiePath     string
	CookieDomain   string
	CookieSecure   bool
	CookieSameSite http.SameSite
}

// DefaultConfig returns secure defaults for dual-client sessions.
func DefaultConfig() Config {
	return Config{
		Issuer:         "butterfly",
		JWKSetName:     jwk.DefaultSetName,
		SessionTTL:     24 * time.Hour,
		JWTTTL:         15 * time.Minute,
		CookieName:     "bf_session",
		CSRFCookieName: "bf_csrf",
		CookiePath:     "/",
		CookieSecure:   false,
		CookieSameSite: http.SameSiteLaxMode,
	}
}

func (c Config) normalized() Config {
	def := DefaultConfig()
	if strings.TrimSpace(c.Issuer) == "" {
		c.Issuer = def.Issuer
	}
	if strings.TrimSpace(c.JWKSetName) == "" {
		c.JWKSetName = def.JWKSetName
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = def.SessionTTL
	}
	if c.JWTTTL <= 0 {
		c.JWTTTL = def.JWTTTL
	}
	if strings.TrimSpace(c.CookieName) == "" {
		c.CookieName = def.CookieName
	}
	if strings.TrimSpace(c.CSRFCookieName) == "" {
		c.CSRFCookieName = def.CSRFCookieName
	}
	if strings.TrimSpace(c.CookiePath) == "" {
		c.CookiePath = def.CookiePath
	}
	if c.CookieSameSite == 0 {
		c.CookieSameSite = def.CookieSameSite
	}
	return c
}

// IssueOptions carries optional metadata when issuing a new session.
type IssueOptions struct {
	AAL       AAL
	IPAddress string
	UserAgent string
	TTL       time.Duration
}

// Manager handles session issuance, validation, AAL2 step-up, revocation,
// browser cookies/CSRF, and JWK-signed JWT tokenization.
type Manager struct {
	db         *db.DB
	identities *identity.Store
	jwks       *jwk.Store
	cfg        Config
	now        func() time.Time
}

// NewManager creates a session Manager. jwks may be nil if JWT tokenization is not used.
func NewManager(database *db.DB, identities *identity.Store, jwks *jwk.Store, cfg Config) (*Manager, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	if identities == nil {
		return nil, fmt.Errorf("identity store must not be nil")
	}
	return &Manager{
		db:         database,
		identities: identities,
		jwks:       jwks,
		cfg:        cfg.normalized(),
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

// Config returns the active normalized session Config.
func (m *Manager) Config() Config {
	return m.cfg
}

// SetNowFunc overrides the clock (for deterministic tests).
func (m *Manager) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		m.now = fn
	}
}

// Issue creates a new active session for identityID, persisting only SHA-256
// hashes of the session token and CSRF token. The returned Session includes
// the plaintext Token and CSRFToken once for delivery to the client.
func (m *Manager) Issue(ctx context.Context, identityID, method string, opts IssueOptions) (*Session, error) {
	id, err := m.identities.Get(ctx, identityID)
	if err != nil {
		return nil, err
	}
	if !id.IsActive() {
		return nil, ErrIdentityInactive
	}

	rawSuffix, err := authcrypto.RandomToken(tokenEntropyBytes)
	if err != nil {
		return nil, fmt.Errorf("generating session token: %w", err)
	}
	rawToken := sessionTokenPrefix + rawSuffix

	csrfToken, err := authcrypto.RandomToken(tokenEntropyBytes)
	if err != nil {
		return nil, fmt.Errorf("generating csrf token: %w", err)
	}

	now := m.now()
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = m.cfg.SessionTTL
	}
	aal := opts.AAL
	if aal == "" {
		aal = AAL1
	}
	if strings.TrimSpace(method) == "" {
		method = "password"
	}

	amr := []AuthenticationMethod{
		{Method: method, AAL: aal, CompletedAt: now},
	}
	amrBytes, err := json.Marshal(amr)
	if err != nil {
		return nil, fmt.Errorf("marshaling AMR: %w", err)
	}

	csrfHash := authcrypto.SHA256Hex(csrfToken)
	sess := &Session{
		ID:              uuid.NewString(),
		IdentityID:      id.ID,
		Active:          true,
		AAL:             aal,
		AMR:             amr,
		IssuedAt:        now,
		AuthenticatedAt: now,
		ExpiresAt:       now.Add(ttl),
		IPAddress:       opts.IPAddress,
		UserAgent:       opts.UserAgent,
		Identity:        id,
		Token:           rawToken,
		CSRFToken:       csrfToken,
		csrfTokenHash:   csrfHash,
	}

	_, err = m.db.ExecContext(ctx, `
INSERT INTO auth_sessions (
	id, identity_id, token_hash, csrf_token_hash, active, aal, amr_json,
	issued_at, authenticated_at, expires_at, ip_address, user_agent, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID,
		sess.IdentityID,
		authcrypto.SHA256Hex(rawToken),
		csrfHash,
		true,
		string(sess.AAL),
		string(amrBytes),
		sess.IssuedAt.UTC().Format(timeFormat),
		sess.AuthenticatedAt.UTC().Format(timeFormat),
		sess.ExpiresAt.UTC().Format(timeFormat),
		sess.IPAddress,
		sess.UserAgent,
		now.UTC().Format(timeFormat),
		now.UTC().Format(timeFormat),
	)
	if err != nil {
		return nil, fmt.Errorf("inserting session: %w", err)
	}
	return sess, nil
}

// Get loads a session by ID and hydrates its Identity.
func (m *Manager) Get(ctx context.Context, sessionID string) (*Session, error) {
	row := m.db.QueryRowContext(ctx, `
SELECT id, identity_id, csrf_token_hash, active, aal, amr_json,
       issued_at, authenticated_at, expires_at, revoked_at, ip_address, user_agent
FROM auth_sessions
WHERE id = ?`, sessionID)
	return m.scanAndHydrate(ctx, row)
}

// Validate verifies an opaque session token, ensuring the session is active and
// non-expired and that the owning Identity is active.
func (m *Manager) Validate(ctx context.Context, rawToken string) (*Session, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, ErrInvalidToken
	}

	row := m.db.QueryRowContext(ctx, `
SELECT id, identity_id, csrf_token_hash, active, aal, amr_json,
       issued_at, authenticated_at, expires_at, revoked_at, ip_address, user_agent
FROM auth_sessions
WHERE token_hash = ?`, authcrypto.SHA256Hex(rawToken))

	sess, err := m.scanAndHydrate(ctx, row)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}
	return m.checkActive(sess)
}

// WhoAmI is an alias for Validate matching Ory Kratos's session inspection terminology.
func (m *Manager) WhoAmI(ctx context.Context, rawToken string) (*Session, error) {
	return m.Validate(ctx, rawToken)
}

// VerifyCSRF compares presentedToken against the session's bound CSRF token hash
// in constant time.
func (m *Manager) VerifyCSRF(sess *Session, presentedToken string) bool {
	if sess == nil || sess.csrfTokenHash == "" || strings.TrimSpace(presentedToken) == "" {
		return false
	}
	presentedHash := authcrypto.SHA256Hex(strings.TrimSpace(presentedToken))
	return subtle.ConstantTimeCompare([]byte(sess.csrfTokenHash), []byte(presentedHash)) == 1
}

// UpgradeAAL2 elevates an active session to AAL2 (e.g. after TOTP verification),
// appends the authentication method to AMR, and rotates both the session token
// and CSRF token to prevent session fixation attacks.
func (m *Manager) UpgradeAAL2(ctx context.Context, sessionID, method string) (*Session, error) {
	if strings.TrimSpace(method) == "" {
		method = "totp"
	}

	var upgraded *Session
	err := m.db.Atomic(ctx, func(txCtx context.Context) error {
		sess, err := m.Get(txCtx, sessionID)
		if err != nil {
			return err
		}
		if _, err := m.checkActive(sess); err != nil {
			return err
		}

		rawSuffix, err := authcrypto.RandomToken(tokenEntropyBytes)
		if err != nil {
			return fmt.Errorf("generating rotated session token: %w", err)
		}
		newToken := sessionTokenPrefix + rawSuffix

		newCSRF, err := authcrypto.RandomToken(tokenEntropyBytes)
		if err != nil {
			return fmt.Errorf("generating rotated csrf token: %w", err)
		}
		newCSRFHash := authcrypto.SHA256Hex(newCSRF)

		now := m.now()
		sess.AAL = AAL2
		sess.AuthenticatedAt = now
		sess.AMR = append(sess.AMR, AuthenticationMethod{
			Method:      method,
			AAL:         AAL2,
			CompletedAt: now,
		})
		amrBytes, err := json.Marshal(sess.AMR)
		if err != nil {
			return fmt.Errorf("marshaling AMR: %w", err)
		}

		res, err := m.db.ExecContext(txCtx, `
UPDATE auth_sessions
SET token_hash = ?, csrf_token_hash = ?, aal = ?, amr_json = ?, authenticated_at = ?, updated_at = ?
WHERE id = ? AND active = TRUE AND revoked_at IS NULL`,
			authcrypto.SHA256Hex(newToken),
			newCSRFHash,
			string(AAL2),
			string(amrBytes),
			now.UTC().Format(timeFormat),
			now.UTC().Format(timeFormat),
			sessionID,
		)
		if err != nil {
			return fmt.Errorf("upgrading session to AAL2: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrSessionInactive
		}

		sess.Token = newToken
		sess.CSRFToken = newCSRF
		sess.csrfTokenHash = newCSRFHash
		upgraded = sess
		return nil
	})
	if err != nil {
		return nil, err
	}
	return upgraded, nil
}

// Revoke deactivates a single session by ID.
func (m *Manager) Revoke(ctx context.Context, sessionID string) error {
	now := m.now().UTC().Format(timeFormat)
	res, err := m.db.ExecContext(ctx, `
UPDATE auth_sessions
SET active = FALSE, revoked_at = ?, updated_at = ?
WHERE id = ? AND active = TRUE`, now, now, sessionID)
	if err != nil {
		return fmt.Errorf("revoking session: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Check whether session exists at all vs already revoked.
		var exists int
		if qErr := m.db.QueryRowContext(ctx, `SELECT 1 FROM auth_sessions WHERE id = ?`, sessionID).Scan(&exists); errors.Is(qErr, sql.ErrNoRows) {
			return ErrNotFound
		}
	}
	return nil
}

// RevokeByToken deactivates the session identified by rawToken.
func (m *Manager) RevokeByToken(ctx context.Context, rawToken string) error {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return ErrInvalidToken
	}
	now := m.now().UTC().Format(timeFormat)
	_, err := m.db.ExecContext(ctx, `
UPDATE auth_sessions
SET active = FALSE, revoked_at = ?, updated_at = ?
WHERE token_hash = ? AND active = TRUE`, now, now, authcrypto.SHA256Hex(rawToken))
	if err != nil {
		return fmt.Errorf("revoking session by token: %w", err)
	}
	return nil
}

// RevokeAllForIdentity revokes all active sessions belonging to identityID.
// If exceptSessionID is non-empty, that session remains active.
func (m *Manager) RevokeAllForIdentity(ctx context.Context, identityID, exceptSessionID string) error {
	now := m.now().UTC().Format(timeFormat)
	var err error
	if strings.TrimSpace(exceptSessionID) != "" {
		_, err = m.db.ExecContext(ctx, `
UPDATE auth_sessions
SET active = FALSE, revoked_at = ?, updated_at = ?
WHERE identity_id = ? AND active = TRUE AND id <> ?`,
			now, now, identityID, exceptSessionID,
		)
	} else {
		_, err = m.db.ExecContext(ctx, `
UPDATE auth_sessions
SET active = FALSE, revoked_at = ?, updated_at = ?
WHERE identity_id = ? AND active = TRUE`,
			now, now, identityID,
		)
	}
	if err != nil {
		return fmt.Errorf("revoking sessions for identity: %w", err)
	}
	return nil
}

// ListForIdentity returns all sessions for identityID ordered newest-first.
func (m *Manager) ListForIdentity(ctx context.Context, identityID string) ([]*Session, error) {
	rows, err := m.db.QueryContext(ctx, `
SELECT id, identity_id, csrf_token_hash, active, aal, amr_json,
       issued_at, authenticated_at, expires_at, revoked_at, ip_address, user_agent
FROM auth_sessions
WHERE identity_id = ?
ORDER BY issued_at DESC, id DESC`, identityID)
	if err != nil {
		return nil, fmt.Errorf("listing sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Session
	for rows.Next() {
		sess, err := scanSessionRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// Tokenize converts an active Session into a short-lived JWK-signed JWT
// suitable for Flutter / mobile / microservice Bearer authorization.
func (m *Manager) Tokenize(ctx context.Context, sess *Session) (string, error) {
	if m.jwks == nil {
		return "", ErrTokenizerMissing
	}
	if _, err := m.checkActive(sess); err != nil {
		return "", err
	}

	now := m.now()
	exp := now.Add(m.cfg.JWTTTL)
	if sess.ExpiresAt.Before(exp) {
		exp = sess.ExpiresAt
	}

	amrNames := make([]string, 0, len(sess.AMR))
	for _, entry := range sess.AMR {
		amrNames = append(amrNames, entry.Method)
	}

	claims := jwk.MapClaims{
		"jti":       uuid.NewString(),
		"iss":       m.cfg.Issuer,
		"sub":       sess.IdentityID,
		"sid":       sess.ID,
		"aal":       string(sess.AAL),
		"amr":       amrNames,
		"token_use": "session",
		"iat":       now.Unix(),
		"nbf":       now.Unix(),
		"exp":       exp.Unix(),
	}
	if m.cfg.Audience != "" {
		claims["aud"] = m.cfg.Audience
	}

	signed, err := m.jwks.SignJWT(ctx, m.cfg.JWKSetName, claims)
	if err != nil {
		return "", fmt.Errorf("signing session JWT: %w", err)
	}
	sess.Tokenized = signed
	return signed, nil
}

// ValidateJWT verifies a session JWT's signature and claims via auth/jwk and
// checks that its underlying session ("sid") and identity remain active in the
// database so revocation takes effect immediately.
func (m *Manager) ValidateJWT(ctx context.Context, rawJWT string) (*Session, error) {
	if m.jwks == nil {
		return nil, ErrTokenizerMissing
	}

	claims, err := m.jwks.VerifyJWT(ctx, m.cfg.JWKSetName, rawJWT, jwk.VerifyOptions{
		Issuer:   m.cfg.Issuer,
		Audience: m.cfg.Audience,
		NowFunc:  m.now,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	sid := claims.String("sid")
	sub := claims.String("sub")
	if sid == "" || sub == "" {
		return nil, fmt.Errorf("%w: missing sid or sub claim", ErrInvalidToken)
	}

	sess, err := m.Get(ctx, sid)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrSessionInactive
		}
		return nil, err
	}
	if sess.IdentityID != sub {
		return nil, ErrInvalidToken
	}
	if _, err := m.checkActive(sess); err != nil {
		return nil, err
	}
	sess.Tokenized = rawJWT
	return sess, nil
}

func (m *Manager) checkActive(sess *Session) (*Session, error) {
	if sess == nil {
		return nil, ErrNotFound
	}
	if !sess.Active || sess.RevokedAt != nil {
		return nil, ErrSessionInactive
	}
	if !m.now().Before(sess.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	if sess.Identity != nil && !sess.Identity.IsActive() {
		return nil, ErrIdentityInactive
	}
	return sess, nil
}

func (m *Manager) scanAndHydrate(ctx context.Context, row *sql.Row) (*Session, error) {
	sess, err := scanSessionRow(row)
	if err != nil {
		return nil, err
	}
	id, err := m.identities.Get(ctx, sess.IdentityID)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return nil, ErrSessionInactive
		}
		return nil, err
	}
	sess.Identity = id
	return sess, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSessionRow(row rowScanner) (*Session, error) {
	var (
		sess       Session
		aalRaw     string
		amrRaw     string
		issuedRaw  string
		authRaw    string
		expiresRaw string
		revokedRaw sql.NullString
	)
	if err := row.Scan(
		&sess.ID,
		&sess.IdentityID,
		&sess.csrfTokenHash,
		&sess.Active,
		&aalRaw,
		&amrRaw,
		&issuedRaw,
		&authRaw,
		&expiresRaw,
		&revokedRaw,
		&sess.IPAddress,
		&sess.UserAgent,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scanning session: %w", err)
	}

	sess.AAL = AAL(aalRaw)
	if amrRaw != "" {
		_ = json.Unmarshal([]byte(amrRaw), &sess.AMR)
	}
	sess.IssuedAt, _ = time.Parse(timeFormat, issuedRaw)
	sess.AuthenticatedAt, _ = time.Parse(timeFormat, authRaw)
	sess.ExpiresAt, _ = time.Parse(timeFormat, expiresRaw)
	if revokedRaw.Valid && revokedRaw.String != "" {
		if t, err := time.Parse(timeFormat, revokedRaw.String); err == nil {
			sess.RevokedAt = &t
		}
	}
	return &sess, nil
}
