// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra and Ory Fosite
// (https://github.com/ory/hydra/oauth2), Copyright © Ory Corp.
// Modifications: Single-binary OAuth 2.1 Authorization Code + PKCE (S256),
// rotating refresh tokens with family-wide reuse detection, auth-code replay
// revocation, RFC 7009 token revocation, and SQLite/PostgreSQL persistence.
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

// Package oauth2 provides Butterfly's standards-compliant OAuth 2.1 / PKCE (S256)
// authorization server with rotating refresh tokens, family-wide reuse detection,
// and RFC 7009 token revocation.
package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/identity"
	"butterfly/auth/jwk"
	"butterfly/auth/session"
	"butterfly/db"
	"butterfly/db/migrate"
)

const (
	timeFormat         = "2006-01-02T15:04:05.000000000Z"
	authCodePrefix     = "bf_ac_"
	refreshTokenPrefix = "bf_rt_"
	clientSecretPrefix = "bf_cs_"
	tokenEntropyBytes  = 32

	// RFC 7636 PKCE verifier/challenge bounds.
	minPKCELength = 43
	maxPKCELength = 128

	// Grant types.
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"
)

// Sentinel errors returned by OAuth2 flows.
var (
	ErrInvalidClient        = errors.New("invalid or inactive oauth2 client")
	ErrInvalidRedirectURI   = errors.New("redirect_uri is not registered for this client")
	ErrInvalidScope         = errors.New("requested scope is not permitted for this client")
	ErrInvalidPKCE          = errors.New("PKCE S256 code_challenge or code_verifier is invalid")
	ErrInvalidGrant         = errors.New("authorization code or refresh token is invalid, expired, or revoked")
	ErrRefreshTokenReused   = errors.New("refresh token reuse detected; token family revoked")
	ErrUnsupportedGrantType = errors.New("unsupported grant_type")
	ErrUnsupportedResponse  = errors.New("unsupported response_type (only 'code' is supported)")
	ErrInvalidRequest       = errors.New("invalid oauth2 request")
	ErrAccessTokenRevoked   = errors.New("access token has been revoked")
)

// Client represents a registered OAuth2 client (public SPA/native or confidential server).
type Client struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Public       bool      `json:"public"`
	RedirectURIs []string  `json:"redirect_uris"`
	GrantTypes   []string  `json:"grant_types"`
	Scopes       []string  `json:"scopes"`
	Active       bool      `json:"active"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`

	// Secret is populated ONLY when newly created for confidential clients.
	Secret     string `json:"client_secret,omitempty"`
	secretHash string
}

// Config configures OAuth2 token lifetimes and issuer metadata.
type Config struct {
	Issuer          string
	JWKSetName      string
	AuthCodeTTL     time.Duration
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
}

// DefaultConfig returns OAuth 2.1 security-first defaults.
func DefaultConfig() Config {
	return Config{
		Issuer:          "butterfly",
		JWKSetName:      jwk.DefaultSetName,
		AuthCodeTTL:     5 * time.Minute,
		AccessTokenTTL:  15 * time.Minute,
		RefreshTokenTTL: 30 * 24 * time.Hour,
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
	if c.AuthCodeTTL <= 0 {
		c.AuthCodeTTL = def.AuthCodeTTL
	}
	if c.AccessTokenTTL <= 0 {
		c.AccessTokenTTL = def.AccessTokenTTL
	}
	if c.RefreshTokenTTL <= 0 {
		c.RefreshTokenTTL = def.RefreshTokenTTL
	}
	return c
}

// Migration returns the database migration creating Butterfly's OAuth2 tables.
// Compatible with both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         "auth",
		ID:          "0006_oauth2",
		Description: "Create OAuth2 clients, PKCE auth codes, rotating refresh tokens, and access token revocation tables",
		Dependencies: []migrate.Key{
			{App: "auth", ID: "0002_identity"},
		},
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS auth_oauth2_clients (
	id                 TEXT    PRIMARY KEY,
	name               TEXT    NOT NULL,
	secret_hash        TEXT    NOT NULL DEFAULT '',
	is_public          BOOLEAN NOT NULL DEFAULT TRUE,
	redirect_uris_json TEXT    NOT NULL DEFAULT '[]',
	grant_types_json   TEXT    NOT NULL DEFAULT '[]',
	scopes_json        TEXT    NOT NULL DEFAULT '[]',
	active             BOOLEAN NOT NULL DEFAULT TRUE,
	created_at         TEXT    NOT NULL,
	updated_at         TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_oauth2_auth_codes (
	code_hash             TEXT PRIMARY KEY,
	client_id             TEXT NOT NULL REFERENCES auth_oauth2_clients(id) ON DELETE CASCADE,
	identity_id           TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	redirect_uri          TEXT NOT NULL,
	scope                 TEXT NOT NULL DEFAULT '',
	code_challenge        TEXT NOT NULL,
	code_challenge_method TEXT NOT NULL,
	nonce                 TEXT NOT NULL DEFAULT '',
	family_id             TEXT NOT NULL DEFAULT '',
	expires_at            TEXT NOT NULL,
	used_at               TEXT,
	created_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_oauth2_refresh_tokens (
	token_hash        TEXT PRIMARY KEY,
	family_id         TEXT NOT NULL,
	parent_token_hash TEXT NOT NULL DEFAULT '',
	client_id         TEXT NOT NULL REFERENCES auth_oauth2_clients(id) ON DELETE CASCADE,
	identity_id       TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	scope             TEXT NOT NULL DEFAULT '',
	expires_at        TEXT NOT NULL,
	rotated_at        TEXT,
	revoked_at        TEXT,
	created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_rt_family ON auth_oauth2_refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_rt_identity ON auth_oauth2_refresh_tokens (identity_id);

CREATE TABLE IF NOT EXISTS auth_oauth2_access_tokens (
	jti         TEXT PRIMARY KEY,
	family_id   TEXT NOT NULL,
	client_id   TEXT NOT NULL REFERENCES auth_oauth2_clients(id) ON DELETE CASCADE,
	identity_id TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	scope       TEXT NOT NULL DEFAULT '',
	expires_at  TEXT NOT NULL,
	revoked_at  TEXT,
	created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_oauth2_at_family ON auth_oauth2_access_tokens (family_id);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `
DROP TABLE IF EXISTS auth_oauth2_access_tokens;
DROP TABLE IF EXISTS auth_oauth2_refresh_tokens;
DROP TABLE IF EXISTS auth_oauth2_auth_codes;
DROP TABLE IF EXISTS auth_oauth2_clients;
`,
		},
	}
}

// Service implements OAuth 2.1 Authorization Code + PKCE (S256), rotating
// refresh tokens with family-wide reuse detection, and token revocation.
type Service struct {
	db         *db.DB
	identities *identity.Store
	jwks       *jwk.Store
	cfg        Config
	now        func() time.Time
}

// NewService creates an OAuth2 Service.
func NewService(database *db.DB, identities *identity.Store, jwks *jwk.Store, cfg Config) (*Service, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	if identities == nil {
		return nil, fmt.Errorf("identity store must not be nil")
	}
	if jwks == nil {
		return nil, fmt.Errorf("jwk store must not be nil")
	}
	return &Service{
		db:         database,
		identities: identities,
		jwks:       jwks,
		cfg:        cfg.normalized(),
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

// SetNowFunc overrides the service clock for deterministic testing.
func (s *Service) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// ComputePKCEChallenge computes the RFC 7636 S256 code_challenge for verifier.
func ComputePKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// RegisterClient creates a new OAuth2 client. For confidential clients
// (Public == false), if client.Secret is empty a 256-bit secret is generated
// and returned once in the returned Client; only its SHA-256 hash is persisted.
func (s *Service) RegisterClient(ctx context.Context, client Client) (*Client, error) {
	if strings.TrimSpace(client.Name) == "" {
		return nil, fmt.Errorf("%w: client name is required", ErrInvalidRequest)
	}
	if len(client.RedirectURIs) == 0 {
		return nil, fmt.Errorf("%w: at least one redirect_uri is required", ErrInvalidRequest)
	}
	for _, uri := range client.RedirectURIs {
		if !isValidRedirectURI(uri) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidRedirectURI, uri)
		}
	}

	if strings.TrimSpace(client.ID) == "" {
		client.ID = uuid.NewString()
	}
	if len(client.GrantTypes) == 0 {
		client.GrantTypes = []string{GrantTypeAuthorizationCode, GrantTypeRefreshToken}
	}
	if len(client.Scopes) == 0 {
		client.Scopes = []string{"openid", "profile", "email", "offline_access"}
	}
	client.Active = true

	var secretHash string
	if !client.Public {
		if strings.TrimSpace(client.Secret) == "" {
			raw, err := authcrypto.RandomToken(tokenEntropyBytes)
			if err != nil {
				return nil, fmt.Errorf("generating client secret: %w", err)
			}
			client.Secret = clientSecretPrefix + raw
		}
		secretHash = authcrypto.SHA256Hex(client.Secret)
	} else {
		client.Secret = ""
	}

	now := s.now()
	client.CreatedAt = now
	client.UpdatedAt = now
	client.secretHash = secretHash

	redirectsJSON, _ := json.Marshal(client.RedirectURIs)
	grantsJSON, _ := json.Marshal(client.GrantTypes)
	scopesJSON, _ := json.Marshal(client.Scopes)

	_, err := s.db.ExecContext(ctx, `
INSERT INTO auth_oauth2_clients (
	id, name, secret_hash, is_public, redirect_uris_json, grant_types_json, scopes_json, active, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		client.ID,
		strings.TrimSpace(client.Name),
		secretHash,
		client.Public,
		string(redirectsJSON),
		string(grantsJSON),
		string(scopesJSON),
		client.Active,
		now.Format(timeFormat),
		now.Format(timeFormat),
	)
	if err != nil {
		return nil, fmt.Errorf("registering oauth2 client: %w", err)
	}
	return &client, nil
}

// GetClient loads a registered OAuth2 client by ID.
func (s *Service) GetClient(ctx context.Context, clientID string) (*Client, error) {
	var (
		c             Client
		redirectsJSON string
		grantsJSON    string
		scopesJSON    string
		createdRaw    string
		updatedRaw    string
	)
	err := s.db.QueryRowContext(ctx, `
SELECT id, name, secret_hash, is_public, redirect_uris_json, grant_types_json, scopes_json, active, created_at, updated_at
FROM auth_oauth2_clients
WHERE id = ?`, strings.TrimSpace(clientID)).Scan(
		&c.ID, &c.Name, &c.secretHash, &c.Public, &redirectsJSON, &grantsJSON, &scopesJSON, &c.Active, &createdRaw, &updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalidClient
		}
		return nil, fmt.Errorf("loading oauth2 client: %w", err)
	}
	_ = json.Unmarshal([]byte(redirectsJSON), &c.RedirectURIs)
	_ = json.Unmarshal([]byte(grantsJSON), &c.GrantTypes)
	_ = json.Unmarshal([]byte(scopesJSON), &c.Scopes)
	c.CreatedAt, _ = time.Parse(timeFormat, createdRaw)
	c.UpdatedAt, _ = time.Parse(timeFormat, updatedRaw)
	return &c, nil
}

// AuthorizeInput holds parameters for an OAuth 2.1 PKCE authorization request.
type AuthorizeInput struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
}

// AuthorizeOutput is returned upon successful authorization code issuance.
type AuthorizeOutput struct {
	Code        string    `json:"code"`
	State       string    `json:"state,omitempty"`
	RedirectURI string    `json:"redirect_uri"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Authorize validates client, exact redirect_uri, scopes, and PKCE S256
// parameters for an authenticated user and issues a short-lived single-use code.
func (s *Service) Authorize(ctx context.Context, actor *identity.Identity, in AuthorizeInput) (*AuthorizeOutput, error) {
	if actor == nil || !actor.IsActive() {
		return nil, session.ErrUnauthenticated
	}
	if in.ResponseType != "code" {
		return nil, ErrUnsupportedResponse
	}

	client, err := s.GetClient(ctx, in.ClientID)
	if err != nil || !client.Active {
		return nil, ErrInvalidClient
	}
	if !slices.Contains(client.GrantTypes, GrantTypeAuthorizationCode) {
		return nil, ErrUnsupportedGrantType
	}
	// Exact redirect_uri match prevents open-redirect and code-theft attacks.
	if !slices.Contains(client.RedirectURIs, in.RedirectURI) {
		return nil, ErrInvalidRedirectURI
	}

	// Enforce PKCE S256 strictly (reject plain and missing challenges).
	if in.CodeChallengeMethod != "S256" {
		return nil, fmt.Errorf("%w: code_challenge_method must be S256", ErrInvalidPKCE)
	}
	if !isValidPKCEParam(in.CodeChallenge) {
		return nil, fmt.Errorf("%w: invalid code_challenge format", ErrInvalidPKCE)
	}

	grantedScope, err := validateScopes(in.Scope, client.Scopes)
	if err != nil {
		return nil, err
	}

	rawSuffix, err := authcrypto.RandomToken(tokenEntropyBytes)
	if err != nil {
		return nil, fmt.Errorf("generating authorization code: %w", err)
	}
	rawCode := authCodePrefix + rawSuffix
	now := s.now()
	expiresAt := now.Add(s.cfg.AuthCodeTTL)

	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_oauth2_auth_codes (
	code_hash, client_id, identity_id, redirect_uri, scope,
	code_challenge, code_challenge_method, nonce, family_id, expires_at, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		authcrypto.SHA256Hex(rawCode),
		client.ID,
		actor.ID,
		in.RedirectURI,
		grantedScope,
		in.CodeChallenge,
		"S256",
		in.Nonce,
		"",
		expiresAt.Format(timeFormat),
		now.Format(timeFormat),
	)
	if err != nil {
		return nil, fmt.Errorf("persisting authorization code: %w", err)
	}

	return &AuthorizeOutput{
		Code:        rawCode,
		State:       in.State,
		RedirectURI: in.RedirectURI,
		ExpiresAt:   expiresAt,
	}, nil
}

// TokenInput holds parameters for POST /oauth2/token.
type TokenInput struct {
	GrantType    string
	ClientID     string
	ClientSecret string
	Code         string
	RedirectURI  string
	CodeVerifier string
	RefreshToken string
	Scope        string
}

// TokenOutput is the RFC 6749 token response.
type TokenOutput struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// ExchangeToken processes authorization_code (with PKCE S256) and refresh_token
// (with rotation and family-wide reuse detection) grants.
func (s *Service) ExchangeToken(ctx context.Context, in TokenInput) (*TokenOutput, error) {
	switch in.GrantType {
	case GrantTypeAuthorizationCode:
		return s.exchangeAuthCode(ctx, in)
	case GrantTypeRefreshToken:
		return s.exchangeRefreshToken(ctx, in)
	default:
		return nil, ErrUnsupportedGrantType
	}
}

func (s *Service) exchangeAuthCode(ctx context.Context, in TokenInput) (*TokenOutput, error) {
	client, err := s.authenticateClient(ctx, in.ClientID, in.ClientSecret)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(client.GrantTypes, GrantTypeAuthorizationCode) {
		return nil, ErrUnsupportedGrantType
	}
	if strings.TrimSpace(in.Code) == "" || !isValidPKCEParam(in.CodeVerifier) {
		return nil, ErrInvalidPKCE
	}

	codeHash := authcrypto.SHA256Hex(strings.TrimSpace(in.Code))
	var (
		out      *TokenOutput
		replayed bool
		familyID string
	)

	err = s.db.Atomic(ctx, func(txCtx context.Context) error {
		var (
			storedClientID string
			identityID     string
			redirectURI    string
			scope          string
			codeChallenge  string
			method         string
			storedFamily   string
			expiresRaw     string
			usedRaw        sql.NullString
		)
		err := s.db.QueryRowContext(txCtx, `
SELECT client_id, identity_id, redirect_uri, scope, code_challenge, code_challenge_method, family_id, expires_at, used_at
FROM auth_oauth2_auth_codes
WHERE code_hash = ?`, codeHash).Scan(
			&storedClientID, &identityID, &redirectURI, &scope, &codeChallenge, &method, &storedFamily, &expiresRaw, &usedRaw,
		)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidGrant
			}
			return fmt.Errorf("loading authorization code: %w", err)
		}

		// Replay detection per RFC 6749 §4.1.2: if code was already used, revoke its token family!
		if usedRaw.Valid && usedRaw.String != "" {
			replayed = true
			familyID = storedFamily
			return nil
		}

		if storedClientID != client.ID || redirectURI != in.RedirectURI {
			return ErrInvalidGrant
		}
		expiresAt, err := time.Parse(timeFormat, expiresRaw)
		if err != nil || !s.now().Before(expiresAt) {
			return ErrInvalidGrant
		}

		// Verify PKCE S256 in constant time.
		if method != "S256" {
			return ErrInvalidPKCE
		}
		computed := ComputePKCEChallenge(in.CodeVerifier)
		if subtle.ConstantTimeCompare([]byte(computed), []byte(codeChallenge)) != 1 {
			return ErrInvalidPKCE
		}

		user, err := s.identities.Get(txCtx, identityID)
		if err != nil || !user.IsActive() {
			return ErrInvalidGrant
		}

		newFamilyID := uuid.NewString()
		now := s.now()

		// Atomically mark authorization code consumed and record its family_id.
		res, err := s.db.ExecContext(txCtx, `
UPDATE auth_oauth2_auth_codes
SET used_at = ?, family_id = ?
WHERE code_hash = ? AND used_at IS NULL`,
			now.Format(timeFormat), newFamilyID, codeHash,
		)
		if err != nil {
			return fmt.Errorf("consuming authorization code: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			replayed = true
			familyID = storedFamily
			return nil
		}

		issueRefresh := slices.Contains(client.GrantTypes, GrantTypeRefreshToken)
		out, err = s.issueTokenPairTx(txCtx, newFamilyID, "", client.ID, identityID, scope, issueRefresh)
		return err
	})
	if err != nil {
		return nil, err
	}
	if replayed {
		if familyID != "" {
			_ = s.revokeFamily(ctx, familyID)
		}
		return nil, ErrInvalidGrant
	}
	return out, nil
}

func (s *Service) exchangeRefreshToken(ctx context.Context, in TokenInput) (*TokenOutput, error) {
	client, err := s.authenticateClient(ctx, in.ClientID, in.ClientSecret)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(client.GrantTypes, GrantTypeRefreshToken) {
		return nil, ErrUnsupportedGrantType
	}
	rawRT := strings.TrimSpace(in.RefreshToken)
	if rawRT == "" {
		return nil, ErrInvalidGrant
	}

	tokenHash := authcrypto.SHA256Hex(rawRT)
	var (
		out           *TokenOutput
		reuseDetected bool
		reuseFamilyID string
	)

	err = s.db.Atomic(ctx, func(txCtx context.Context) error {
		var (
			familyID       string
			storedClientID string
			identityID     string
			scope          string
			expiresRaw     string
			rotatedRaw     sql.NullString
			revokedRaw     sql.NullString
		)
		err := s.db.QueryRowContext(txCtx, `
SELECT family_id, client_id, identity_id, scope, expires_at, rotated_at, revoked_at
FROM auth_oauth2_refresh_tokens
WHERE token_hash = ?`, tokenHash).Scan(
			&familyID, &storedClientID, &identityID, &scope, &expiresRaw, &rotatedRaw, &revokedRaw,
		)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidGrant
			}
			return fmt.Errorf("loading refresh token: %w", err)
		}

		if storedClientID != client.ID {
			return ErrInvalidGrant
		}

		// REUSE DETECTION (OAuth 2.1 / RFC 9700):
		// Presenting an already-rotated or revoked refresh token signals token
		// theft or replay -> revoke the ENTIRE token family immediately!
		if (rotatedRaw.Valid && rotatedRaw.String != "") || (revokedRaw.Valid && revokedRaw.String != "") {
			reuseDetected = true
			reuseFamilyID = familyID
			return nil
		}

		expiresAt, err := time.Parse(timeFormat, expiresRaw)
		if err != nil || !s.now().Before(expiresAt) {
			return ErrInvalidGrant
		}

		user, err := s.identities.Get(txCtx, identityID)
		if err != nil || !user.IsActive() {
			return ErrInvalidGrant
		}

		// Optional scope narrowing on refresh (never allow scope escalation).
		effectiveScope := scope
		if strings.TrimSpace(in.Scope) != "" {
			allowed := strings.Fields(scope)
			effectiveScope, err = validateScopes(in.Scope, allowed)
			if err != nil {
				return err
			}
		}

		now := s.now()
		// Atomic CAS marking this refresh token as rotated; if 0 rows affected,
		// a concurrent replay raced us -> trigger family-wide revocation!
		res, err := s.db.ExecContext(txCtx, `
UPDATE auth_oauth2_refresh_tokens
SET rotated_at = ?
WHERE token_hash = ? AND rotated_at IS NULL AND revoked_at IS NULL`,
			now.Format(timeFormat), tokenHash,
		)
		if err != nil {
			return fmt.Errorf("rotating refresh token: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			reuseDetected = true
			reuseFamilyID = familyID
			return nil
		}

		out, err = s.issueTokenPairTx(txCtx, familyID, tokenHash, client.ID, identityID, effectiveScope, true)
		return err
	})
	if err != nil {
		return nil, err
	}
	if reuseDetected {
		// Commit-safe family revocation outside the rolled-back/committed tx.
		_ = s.revokeFamily(ctx, reuseFamilyID)
		return nil, ErrRefreshTokenReused
	}
	return out, nil
}

// RevokeToken implements RFC 7009 token revocation for refresh tokens (revoking
// the entire token family + associated access tokens) and JWT access tokens.
// Unknown tokens succeed silently per RFC 7009 §2.2.
func (s *Service) RevokeToken(ctx context.Context, clientID, clientSecret, rawToken string) error {
	client, err := s.authenticateClient(ctx, clientID, clientSecret)
	if err != nil {
		return err
	}
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil
	}

	// 1. Check if rawToken is a refresh token owned by client.
	var familyID string
	err = s.db.QueryRowContext(ctx, `
SELECT family_id FROM auth_oauth2_refresh_tokens
WHERE token_hash = ? AND client_id = ?`, authcrypto.SHA256Hex(rawToken), client.ID).Scan(&familyID)
	if err == nil && familyID != "" {
		return s.revokeFamily(ctx, familyID)
	}

	// 2. Check if rawToken is a JWT access token owned by client.
	if strings.Count(rawToken, ".") == 2 {
		claims, vErr := s.jwks.VerifyJWT(ctx, s.cfg.JWKSetName, rawToken, jwk.VerifyOptions{
			Issuer:  s.cfg.Issuer,
			NowFunc: s.now,
		})
		if vErr == nil && claims.String("client_id") == client.ID {
			if jti := claims.String("jti"); jti != "" {
				now := s.now().Format(timeFormat)
				_, _ = s.db.ExecContext(ctx, `
UPDATE auth_oauth2_access_tokens
SET revoked_at = ?
WHERE jti = ? AND client_id = ? AND revoked_at IS NULL`, now, jti, client.ID)
			}
		}
	}

	return nil
}

// VerifyAccessToken validates an OAuth2 JWT access token via auth/jwk, checks
// revocation in auth_oauth2_access_tokens, verifies the owning identity is active,
// and returns a hydrated *session.Session suitable for Authenticator fallback.
func (s *Service) VerifyAccessToken(ctx context.Context, rawJWT string) (*session.Session, error) {
	claims, err := s.jwks.VerifyJWT(ctx, s.cfg.JWKSetName, rawJWT, jwk.VerifyOptions{
		Issuer:  s.cfg.Issuer,
		NowFunc: s.now,
	})
	if err != nil {
		return nil, err
	}
	if claims.String("token_use") != "access" {
		return nil, ErrInvalidGrant
	}

	jti := claims.String("jti")
	sub := claims.String("sub")
	if jti == "" || sub == "" {
		return nil, ErrInvalidGrant
	}

	var revokedRaw sql.NullString
	err = s.db.QueryRowContext(ctx, `
SELECT revoked_at FROM auth_oauth2_access_tokens WHERE jti = ?`, jti).Scan(&revokedRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrAccessTokenRevoked
		}
		return nil, fmt.Errorf("checking access token status: %w", err)
	}
	if revokedRaw.Valid && revokedRaw.String != "" {
		return nil, ErrAccessTokenRevoked
	}

	user, err := s.identities.Get(ctx, sub)
	if err != nil || !user.IsActive() {
		return nil, ErrInvalidGrant
	}

	iat, _ := claims.Int64("iat")
	exp, _ := claims.Int64("exp")
	issuedAt := time.Unix(iat, 0).UTC()
	return &session.Session{
		ID:              jti,
		IdentityID:      user.ID,
		Active:          true,
		AAL:             session.AAL1,
		AMR:             []session.AuthenticationMethod{{Method: "oauth2", AAL: session.AAL1, CompletedAt: issuedAt}},
		IssuedAt:        issuedAt,
		AuthenticatedAt: issuedAt,
		ExpiresAt:       time.Unix(exp, 0).UTC(),
		Identity:        user,
		Tokenized:       rawJWT,
	}, nil
}

func (s *Service) issueTokenPairTx(
	ctx context.Context,
	familyID, parentHash, clientID, identityID, scope string,
	issueRefresh bool,
) (*TokenOutput, error) {
	now := s.now()
	jti := uuid.NewString()
	accessExp := now.Add(s.cfg.AccessTokenTTL)

	claims := jwk.MapClaims{
		"jti":       jti,
		"iss":       s.cfg.Issuer,
		"sub":       identityID,
		"aud":       clientID,
		"client_id": clientID,
		"scope":     scope,
		"token_use": "access",
		"iat":       now.Unix(),
		"nbf":       now.Unix(),
		"exp":       accessExp.Unix(),
	}
	accessToken, err := s.jwks.SignJWT(ctx, s.cfg.JWKSetName, claims)
	if err != nil {
		return nil, fmt.Errorf("signing oauth2 access token: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_oauth2_access_tokens (jti, family_id, client_id, identity_id, scope, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		jti, familyID, clientID, identityID, scope, accessExp.Format(timeFormat), now.Format(timeFormat),
	)
	if err != nil {
		return nil, fmt.Errorf("recording oauth2 access token: %w", err)
	}

	var rawRefresh string
	if issueRefresh {
		suffix, err := authcrypto.RandomToken(tokenEntropyBytes)
		if err != nil {
			return nil, fmt.Errorf("generating refresh token: %w", err)
		}
		rawRefresh = refreshTokenPrefix + suffix
		refreshExp := now.Add(s.cfg.RefreshTokenTTL)

		_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_oauth2_refresh_tokens (
	token_hash, family_id, parent_token_hash, client_id, identity_id, scope, expires_at, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			authcrypto.SHA256Hex(rawRefresh),
			familyID,
			parentHash,
			clientID,
			identityID,
			scope,
			refreshExp.Format(timeFormat),
			now.Format(timeFormat),
		)
		if err != nil {
			return nil, fmt.Errorf("persisting refresh token: %w", err)
		}
	}

	return &TokenOutput{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.cfg.AccessTokenTTL.Seconds()),
		RefreshToken: rawRefresh,
		Scope:        scope,
	}, nil
}

func (s *Service) revokeFamily(ctx context.Context, familyID string) error {
	now := s.now().Format(timeFormat)
	return s.db.Atomic(ctx, func(txCtx context.Context) error {
		if _, err := s.db.ExecContext(txCtx, `
UPDATE auth_oauth2_refresh_tokens
SET revoked_at = ?
WHERE family_id = ? AND revoked_at IS NULL`, now, familyID); err != nil {
			return fmt.Errorf("revoking refresh token family: %w", err)
		}
		if _, err := s.db.ExecContext(txCtx, `
UPDATE auth_oauth2_access_tokens
SET revoked_at = ?
WHERE family_id = ? AND revoked_at IS NULL`, now, familyID); err != nil {
			return fmt.Errorf("revoking access token family: %w", err)
		}
		return nil
	})
}

func (s *Service) authenticateClient(ctx context.Context, clientID, clientSecret string) (*Client, error) {
	client, err := s.GetClient(ctx, clientID)
	if err != nil || !client.Active {
		return nil, ErrInvalidClient
	}
	if !client.Public {
		if strings.TrimSpace(clientSecret) == "" {
			return nil, ErrInvalidClient
		}
		presentedHash := authcrypto.SHA256Hex(clientSecret)
		if subtle.ConstantTimeCompare([]byte(client.secretHash), []byte(presentedHash)) != 1 {
			return nil, ErrInvalidClient
		}
	}
	return client, nil
}

func isValidPKCEParam(s string) bool {
	if len(s) < minPKCELength || len(s) > maxPKCELength {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

func isValidRedirectURI(raw string) bool {
	if strings.TrimSpace(raw) == "" || strings.ContainsAny(raw, "\r\n\x00") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	lowerScheme := strings.ToLower(u.Scheme)
	if lowerScheme == "javascript" || lowerScheme == "data" || lowerScheme == "vbscript" {
		return false
	}
	// Custom native app schemes (e.g. myapp://callback) and http/https are valid;
	// http/https must include a host.
	if (lowerScheme == "http" || lowerScheme == "https") && u.Host == "" {
		return false
	}
	return true
}

func validateScopes(requested string, allowed []string) (string, error) {
	fields := strings.Fields(requested)
	if len(fields) == 0 {
		return strings.Join(allowed, " "), nil
	}
	var granted []string
	for _, sc := range fields {
		if !slices.Contains(allowed, sc) {
			return "", fmt.Errorf("%w: %q", ErrInvalidScope, sc)
		}
		if !slices.Contains(granted, sc) {
			granted = append(granted, sc)
		}
	}
	return strings.Join(granted, " "), nil
}
