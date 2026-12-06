// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/selfservice/flow), Copyright © Ory Corp.
// Modifications: Headless JSON self-service registration, login, logout,
// verification, recovery, and TOTP MFA step-up flows for Butterfly with atomic
// single-use token consumption, timing-safe credential checks, and open-redirect defense.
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

package flow

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/hash"
	"butterfly/auth/identity"
	"butterfly/auth/session"
	"butterfly/db"
	"butterfly/db/migrate"
)

const (
	timeFormat           = "2006-01-02T15:04:05.000000000Z"
	defaultMinPassword   = 8
	defaultMaxPassword   = 128
	defaultVerifyTTL     = 24 * time.Hour
	defaultRecoveryTTL   = 1 * time.Hour
	defaultFlowTokenSize = 32
)

// Sentinel errors returned by self-service flows.
var (
	ErrInvalidCredentials    = errors.New("invalid email or password")
	ErrWeakPassword          = errors.New("password does not meet policy requirements")
	ErrInvalidFlowToken      = errors.New("verification or recovery token is invalid, expired, or already used")
	ErrTOTPNotConfigured     = errors.New("TOTP MFA is not configured for this account")
	ErrTOTPAlreadyConfigured = errors.New("AAL2 verification is required to reconfigure an existing TOTP authenticator")
	ErrInvalidTOTPCode       = errors.New("invalid or already-used TOTP code")
	ErrUnsafeReturnTo        = errors.New("return_to URL is not allowed")
	ErrIdentityDisabled      = errors.New("account is disabled")
	ErrEmailHeaderInjected   = errors.New("input contains illegal control characters")
)

// TokenPurpose distinguishes single-use flow tokens in auth_flow_tokens.
type TokenPurpose string

const (
	PurposeVerifyEmail   TokenPurpose = "verify_email"
	PurposePasswordReset TokenPurpose = "password_reset"
)

// CodeEvent describes an out-of-band verification or recovery token dispatched
// to a user (delivered via email in Wave 4 or captured in MemoryCodeSender in tests).
type CodeEvent struct {
	Purpose    TokenPurpose
	IdentityID string
	Email      string
	Token      string
	ExpiresAt  time.Time
}

// CodeSender delivers verification and recovery tokens out-of-band.
type CodeSender interface {
	SendCode(ctx context.Context, event CodeEvent) error
}

// CodeSenderFunc adapts a function to CodeSender.
type CodeSenderFunc func(ctx context.Context, event CodeEvent) error

// SendCode invokes f.
func (f CodeSenderFunc) SendCode(ctx context.Context, event CodeEvent) error {
	return f(ctx, event)
}

// MemoryCodeSender records dispatched CodeEvents in memory for testing.
type MemoryCodeSender struct {
	mu     sync.Mutex
	events []CodeEvent
}

// SendCode appends event to the in-memory log.
func (m *MemoryCodeSender) SendCode(_ context.Context, event CodeEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

// Events returns a copy of all recorded events.
func (m *MemoryCodeSender) Events() []CodeEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.events)
}

// LastFor returns the most recent event matching purpose and email.
func (m *MemoryCodeSender) LastFor(purpose TokenPurpose, email string) (CodeEvent, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	norm := strings.ToLower(strings.TrimSpace(email))
	for i := len(m.events) - 1; i >= 0; i-- {
		ev := m.events[i]
		if ev.Purpose == purpose && strings.EqualFold(ev.Email, norm) {
			return ev, true
		}
	}
	return CodeEvent{}, false
}

// Migration returns the database migration creating auth_flow_tokens.
// Compatible with both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         "auth",
		ID:          "0004_flow",
		Description: "Create auth_flow_tokens table for single-use verification and recovery tokens",
		Dependencies: []migrate.Key{
			{App: "auth", ID: "0002_identity"},
		},
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS auth_flow_tokens (
	id          TEXT PRIMARY KEY,
	identity_id TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	purpose     TEXT NOT NULL,
	target      TEXT NOT NULL,
	token_hash  TEXT NOT NULL UNIQUE,
	expires_at  TEXT NOT NULL,
	used_at     TEXT,
	created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_flow_tokens_identity_purpose ON auth_flow_tokens (identity_id, purpose);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS auth_flow_tokens;`,
		},
	}
}

// Config configures self-service auth flow security policies and TTLs.
type Config struct {
	Issuer                 string
	MinPasswordLength      int
	MaxPasswordLength      int
	VerifyTokenTTL         time.Duration
	RecoveryTokenTTL       time.Duration
	TOTPSkewSteps          int64
	AllowedReturnToOrigins []string
	CodeSender             CodeSender
}

// DefaultConfig returns secure defaults for auth flows.
func DefaultConfig() Config {
	return Config{
		Issuer:            "Butterfly",
		MinPasswordLength: defaultMinPassword,
		MaxPasswordLength: defaultMaxPassword,
		VerifyTokenTTL:    defaultVerifyTTL,
		RecoveryTokenTTL:  defaultRecoveryTTL,
		TOTPSkewSteps:     1,
	}
}

func (c Config) normalized() Config {
	def := DefaultConfig()
	if strings.TrimSpace(c.Issuer) == "" {
		c.Issuer = def.Issuer
	}
	if c.MinPasswordLength <= 0 {
		c.MinPasswordLength = def.MinPasswordLength
	}
	if c.MaxPasswordLength <= 0 {
		c.MaxPasswordLength = def.MaxPasswordLength
	}
	if c.VerifyTokenTTL <= 0 {
		c.VerifyTokenTTL = def.VerifyTokenTTL
	}
	if c.RecoveryTokenTTL <= 0 {
		c.RecoveryTokenTTL = def.RecoveryTokenTTL
	}
	if c.TOTPSkewSteps < 0 {
		c.TOTPSkewSteps = 0
	}
	return c
}

// Service implements Butterfly's headless self-service authentication flows.
type Service struct {
	db         *db.DB
	identities *identity.Store
	sessions   *session.Manager
	hasher     hash.Hasher
	cipher     authcrypto.Cipher
	cfg        Config
	now        func() time.Time
	dummyHash  []byte
}

// NewService constructs a self-service flow Service.
func NewService(
	database *db.DB,
	identities *identity.Store,
	sessions *session.Manager,
	hasher hash.Hasher,
	cipher authcrypto.Cipher,
	cfg Config,
) (*Service, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	if identities == nil {
		return nil, fmt.Errorf("identity store must not be nil")
	}
	if sessions == nil {
		return nil, fmt.Errorf("session manager must not be nil")
	}
	if hasher == nil {
		hasher = hash.DefaultHasher()
	}
	if cipher == nil {
		return nil, authcrypto.ErrNoKeys
	}

	// Precompute a dummy hash with the configured hasher for constant-time
	// nonexistent-account login mitigation.
	dummy, err := hasher.Generate(context.Background(), []byte("butterfly-dummy-timing-password"))
	if err != nil {
		return nil, fmt.Errorf("generating dummy password hash: %w", err)
	}

	return &Service{
		db:         database,
		identities: identities,
		sessions:   sessions,
		hasher:     hasher,
		cipher:     cipher,
		cfg:        cfg.normalized(),
		now:        func() time.Time { return time.Now().UTC() },
		dummyHash:  dummy,
	}, nil
}

// SetNowFunc overrides the service clock for deterministic tests.
func (s *Service) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// SetCodeSender replaces the out-of-band CodeSender (useful for Wave 4 mail wiring).
func (s *Service) SetCodeSender(sender CodeSender) {
	s.cfg.CodeSender = sender
}

// HasCodeSender reports whether an out-of-band CodeSender is currently configured.
func (s *Service) HasCodeSender() bool {
	return s.cfg.CodeSender != nil
}

// AuthResult is returned by Register and Login flows.
type AuthResult struct {
	Identity    *identity.Identity
	Session     *session.Session
	Tokenized   string
	MFARequired bool
}

// Register creates a new active identity with an Argon2id password credential,
// creates an unverified email VerifiableAddress, optionally dispatches an email
// verification token, and issues an AAL1 session.
func (s *Service) Register(
	ctx context.Context,
	email, password string,
	traits map[string]any,
	tokenize bool,
	issueOpts session.IssueOptions,
) (*AuthResult, error) {
	normEmail, err := identity.NormalizeIdentifier(email)
	if err != nil {
		return nil, err
	}
	if err := s.validatePassword(password); err != nil {
		return nil, err
	}

	hashed, err := s.hasher.Generate(ctx, []byte(password))
	if err != nil {
		return nil, fmt.Errorf("hashing password: %w", err)
	}
	pwCfg, err := json.Marshal(identity.PasswordCredentialConfig{HashedPassword: string(hashed)})
	if err != nil {
		return nil, err
	}

	mergedTraits := make(map[string]any, len(traits)+1)
	for k, v := range traits {
		mergedTraits[k] = v
	}
	mergedTraits["email"] = normEmail
	traitsJSON, err := json.Marshal(mergedTraits)
	if err != nil {
		return nil, fmt.Errorf("marshaling traits: %w", err)
	}

	user := &identity.Identity{
		State:  identity.StateActive,
		Traits: traitsJSON,
		VerifiableAddresses: []identity.VerifiableAddress{
			{Value: normEmail, Via: "email", Verified: false, Status: identity.AddressStatusPending},
		},
		Credentials: map[identity.CredentialType]identity.Credential{
			identity.CredentialTypePassword: {
				Type:        identity.CredentialTypePassword,
				Identifiers: []string{normEmail},
				Config:      pwCfg,
			},
		},
	}

	if err := s.identities.Create(ctx, user); err != nil {
		return nil, err
	}

	issueOpts.AAL = session.AAL1
	sess, err := s.sessions.Issue(ctx, user.ID, "password", issueOpts)
	if err != nil {
		return nil, err
	}

	var tokenized string
	if tokenize {
		tokenized, err = s.sessions.Tokenize(ctx, sess)
		if err != nil {
			return nil, err
		}
	}

	// Automatically enqueue/dispatch initial verification code if a CodeSender is configured.
	if s.cfg.CodeSender != nil {
		_ = s.issueAndSendFlowToken(ctx, user.ID, normEmail, PurposeVerifyEmail, s.cfg.VerifyTokenTTL)
	}

	return &AuthResult{
		Identity:  user,
		Session:   sess,
		Tokenized: tokenized,
	}, nil
}

// Login authenticates an identity by email + password, transparently rehashing
// outdated hashes, and issues an AAL1 session. If the user has confirmed TOTP
// MFA enabled, MFARequired is true so the client can prompt for /auth/mfa/totp/verify.
func (s *Service) Login(
	ctx context.Context,
	email, password string,
	tokenize bool,
	issueOpts session.IssueOptions,
) (*AuthResult, error) {
	normEmail, err := identity.NormalizeIdentifier(email)
	if err != nil {
		return nil, ErrInvalidCredentials
	}

	user, err := s.identities.GetByIdentifier(ctx, identity.CredentialTypePassword, normEmail)
	if err != nil {
		// Perform constant-time dummy verification to prevent timing-based user enumeration.
		_ = s.hasher.Compare(ctx, []byte(password), s.dummyHash)
		if errors.Is(err, identity.ErrNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	cred, ok := user.Credentials[identity.CredentialTypePassword]
	if !ok {
		_ = s.hasher.Compare(ctx, []byte(password), s.dummyHash)
		return nil, ErrInvalidCredentials
	}

	var pwCfg identity.PasswordCredentialConfig
	if err := json.Unmarshal(cred.Config, &pwCfg); err != nil || pwCfg.HashedPassword == "" {
		_ = s.hasher.Compare(ctx, []byte(password), s.dummyHash)
		return nil, ErrInvalidCredentials
	}

	if err := s.hasher.Compare(ctx, []byte(password), []byte(pwCfg.HashedPassword)); err != nil {
		return nil, ErrInvalidCredentials
	}

	if !user.IsActive() {
		return nil, ErrIdentityDisabled
	}

	// Transparent password hash upgrade when algorithm/parameters changed.
	if s.hasher.NeedsRehash([]byte(pwCfg.HashedPassword)) {
		if upgraded, err := s.hasher.Generate(ctx, []byte(password)); err == nil {
			if newCfg, err := json.Marshal(identity.PasswordCredentialConfig{HashedPassword: string(upgraded)}); err == nil {
				cred.Config = newCfg
				_ = s.identities.UpsertCredential(ctx, user.ID, cred)
			}
		}
	}

	issueOpts.AAL = session.AAL1
	sess, err := s.sessions.Issue(ctx, user.ID, "password", issueOpts)
	if err != nil {
		return nil, err
	}

	var tokenized string
	if tokenize {
		tokenized, err = s.sessions.Tokenize(ctx, sess)
		if err != nil {
			return nil, err
		}
	}

	return &AuthResult{
		Identity:    user,
		Session:     sess,
		Tokenized:   tokenized,
		MFARequired: user.HasConfirmedTOTP(),
	}, nil
}

// Logout revokes the current session (or all sessions for that identity when allDevices is true).
func (s *Service) Logout(ctx context.Context, sess *session.Session, allDevices bool) error {
	if sess == nil {
		return session.ErrUnauthenticated
	}
	if allDevices {
		return s.sessions.RevokeAllForIdentity(ctx, sess.IdentityID, "")
	}
	return s.sessions.Revoke(ctx, sess.ID)
}

// RequestVerification issues a single-use email verification token for email
// if a matching active account exists. Always succeeds silently for unknown
// addresses to prevent user enumeration.
func (s *Service) RequestVerification(ctx context.Context, email string) error {
	normEmail, err := identity.NormalizeIdentifier(email)
	if err != nil {
		return err
	}
	user, err := s.identities.GetByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return nil
		}
		return err
	}
	if !user.IsActive() {
		return nil
	}
	return s.issueAndSendFlowToken(ctx, user.ID, normEmail, PurposeVerifyEmail, s.cfg.VerifyTokenTTL)
}

// ConfirmVerification atomically consumes a single-use verification token and
// marks the target email address as verified.
func (s *Service) ConfirmVerification(ctx context.Context, rawToken string) (*identity.Identity, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, ErrInvalidFlowToken
	}

	var updated *identity.Identity
	err := s.db.Atomic(ctx, func(txCtx context.Context) error {
		identityID, target, err := s.consumeFlowTokenTx(txCtx, PurposeVerifyEmail, rawToken)
		if err != nil {
			return err
		}
		if err := s.identities.MarkAddressVerified(txCtx, identityID, "email", target); err != nil {
			return err
		}
		updated, err = s.identities.Get(txCtx, identityID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// RequestRecovery issues a single-use password recovery token for email if an
// active account exists. Always succeeds silently for unknown addresses to
// prevent account enumeration.
func (s *Service) RequestRecovery(ctx context.Context, email string) error {
	normEmail, err := identity.NormalizeIdentifier(email)
	if err != nil {
		return err
	}
	user, err := s.identities.GetByEmail(ctx, normEmail)
	if err != nil {
		if errors.Is(err, identity.ErrNotFound) {
			return nil
		}
		return err
	}
	if !user.IsActive() {
		return nil
	}
	return s.issueAndSendFlowToken(ctx, user.ID, normEmail, PurposePasswordReset, s.cfg.RecoveryTokenTTL)
}

// ConfirmRecovery atomically consumes a single-use recovery token, updates the
// user's password credential, and revokes all existing sessions for that identity.
func (s *Service) ConfirmRecovery(ctx context.Context, rawToken, newPassword string) error {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return ErrInvalidFlowToken
	}
	if err := s.validatePassword(newPassword); err != nil {
		return err
	}

	hashed, err := s.hasher.Generate(ctx, []byte(newPassword))
	if err != nil {
		return fmt.Errorf("hashing new password: %w", err)
	}
	pwCfg, err := json.Marshal(identity.PasswordCredentialConfig{HashedPassword: string(hashed)})
	if err != nil {
		return err
	}

	return s.db.Atomic(ctx, func(txCtx context.Context) error {
		identityID, targetEmail, err := s.consumeFlowTokenTx(txCtx, PurposePasswordReset, rawToken)
		if err != nil {
			return err
		}
		user, err := s.identities.Get(txCtx, identityID)
		if err != nil {
			return err
		}
		if !user.IsActive() {
			return ErrIdentityDisabled
		}

		identifiers := []string{targetEmail}
		if existing, ok := user.Credentials[identity.CredentialTypePassword]; ok && len(existing.Identifiers) > 0 {
			identifiers = existing.Identifiers
		}
		if err := s.identities.UpsertCredential(txCtx, user.ID, identity.Credential{
			Type:        identity.CredentialTypePassword,
			Identifiers: identifiers,
			Config:      pwCfg,
		}); err != nil {
			return err
		}

		// Revoke all existing sessions on password reset to evict any compromised sessions.
		return s.sessions.RevokeAllForIdentity(txCtx, user.ID, "")
	})
}

// TOTPSetupResult holds the newly generated Base32 secret and otpauth provisioning URI.
type TOTPSetupResult struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	Issuer     string `json:"issuer"`
}

// SetupTOTP generates a fresh 160-bit TOTP secret, encrypts it at rest with AAD
// bound to identityID, and stores it in unconfirmed state until VerifyTOTP succeeds.
// If the account already has a confirmed TOTP credential, the caller must hold an
// active AAL2 session in ctx to prevent AAL1 attackers from overwriting 2FA.
func (s *Service) SetupTOTP(ctx context.Context, user *identity.Identity) (*TOTPSetupResult, error) {
	if user == nil {
		return nil, session.ErrUnauthenticated
	}
	freshUser, err := s.identities.Get(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if !freshUser.IsActive() {
		return nil, ErrIdentityDisabled
	}
	if freshUser.HasConfirmedTOTP() {
		sess, ok := session.SessionFromContext(ctx)
		if !ok || sess.AAL != session.AAL2 {
			return nil, ErrTOTPAlreadyConfigured
		}
	}

	secret, err := GenerateTOTPSecret()
	if err != nil {
		return nil, err
	}
	ciphertext, err := s.cipher.Encrypt(ctx, []byte(secret), totpAAD(freshUser.ID))
	if err != nil {
		return nil, fmt.Errorf("encrypting TOTP secret: %w", err)
	}

	cfgBytes, err := json.Marshal(identity.TOTPCredentialConfig{
		SecretCiphertext: ciphertext,
		Confirmed:        false,
	})
	if err != nil {
		return nil, err
	}

	if err := s.identities.UpsertCredential(ctx, freshUser.ID, identity.Credential{
		Type:   identity.CredentialTypeTOTP,
		Config: cfgBytes,
	}); err != nil {
		return nil, err
	}

	account := freshUser.PrimaryEmail()
	if account == "" {
		account = freshUser.ID
	}

	return &TOTPSetupResult{
		Secret:     secret,
		OTPAuthURI: BuildTOTPURI(s.cfg.Issuer, account, secret),
		Issuer:     s.cfg.Issuer,
	}, nil
}

// VerifyTOTP validates a 6-digit TOTP code against the user's encrypted TOTP
// seed, prevents code replay within the same time step, confirms pending TOTP
// enrollment, and upgrades the current session to AAL2 (rotating its token).
func (s *Service) VerifyTOTP(ctx context.Context, sess *session.Session, code string, tokenize bool) (*AuthResult, error) {
	if sess == nil {
		return nil, session.ErrUnauthenticated
	}

	var result *AuthResult
	err := s.db.Atomic(ctx, func(txCtx context.Context) error {
		user, err := s.identities.Get(txCtx, sess.IdentityID)
		if err != nil {
			return err
		}
		if !user.IsActive() {
			return ErrIdentityDisabled
		}

		cred, ok := user.Credentials[identity.CredentialTypeTOTP]
		if !ok || len(cred.Config) == 0 {
			return ErrTOTPNotConfigured
		}

		var totpCfg identity.TOTPCredentialConfig
		if err := json.Unmarshal(cred.Config, &totpCfg); err != nil || totpCfg.SecretCiphertext == "" {
			return ErrTOTPNotConfigured
		}

		secretBytes, err := s.cipher.Decrypt(txCtx, totpCfg.SecretCiphertext, totpAAD(user.ID))
		if err != nil {
			return fmt.Errorf("decrypting TOTP secret: %w", err)
		}

		matchedStep, valid := VerifyTOTPCode(string(secretBytes), code, s.now(), s.cfg.TOTPSkewSteps, totpCfg.LastUsedStep)
		if !valid {
			return ErrInvalidTOTPCode
		}

		totpCfg.Confirmed = true
		totpCfg.LastUsedStep = matchedStep
		updatedCfg, err := json.Marshal(totpCfg)
		if err != nil {
			return err
		}
		if err := s.identities.UpsertCredential(txCtx, user.ID, identity.Credential{
			Type:   identity.CredentialTypeTOTP,
			Config: updatedCfg,
		}); err != nil {
			return err
		}

		upgradedSess, err := s.sessions.UpgradeAAL2(txCtx, sess.ID, "totp")
		if err != nil {
			return err
		}

		var tokenized string
		if tokenize {
			tokenized, err = s.sessions.Tokenize(txCtx, upgradedSess)
			if err != nil {
				return err
			}
		}

		result = &AuthResult{
			Identity:  upgradedSess.Identity,
			Session:   upgradedSess,
			Tokenized: tokenized,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// CreateSuperuser creates an active, email-verified superuser + staff identity
// with an Argon2id password credential (invoked by `butterfly createsuperuser`).
func (s *Service) CreateSuperuser(ctx context.Context, email, password, name string) (*identity.Identity, error) {
	normEmail, err := identity.NormalizeIdentifier(email)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		return nil, ErrEmailHeaderInjected
	}
	if err := s.validatePassword(password); err != nil {
		return nil, err
	}

	hashed, err := s.hasher.Generate(ctx, []byte(password))
	if err != nil {
		return nil, fmt.Errorf("hashing superuser password: %w", err)
	}
	pwCfg, err := json.Marshal(identity.PasswordCredentialConfig{HashedPassword: string(hashed)})
	if err != nil {
		return nil, err
	}

	traits := map[string]any{"email": normEmail}
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		traits["name"] = trimmed
	}
	traitsJSON, err := json.Marshal(traits)
	if err != nil {
		return nil, err
	}

	now := s.now()
	user := &identity.Identity{
		State:       identity.StateActive,
		Traits:      traitsJSON,
		IsSuperuser: true,
		IsStaff:     true,
		VerifiableAddresses: []identity.VerifiableAddress{
			{
				Value:      normEmail,
				Via:        "email",
				Verified:   true,
				Status:     identity.AddressStatusCompleted,
				VerifiedAt: &now,
			},
		},
		Credentials: map[identity.CredentialType]identity.Credential{
			identity.CredentialTypePassword: {
				Type:        identity.CredentialTypePassword,
				Identifiers: []string{normEmail},
				Config:      pwCfg,
			},
		},
	}

	if err := s.identities.Create(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}

// ValidateReturnTo guards against open-redirect and header-injection attacks on
// optional return_to URLs. Relative paths starting with a single "/" are allowed;
// absolute URLs must match one of allowedOrigins by exact scheme+host.
func ValidateReturnTo(raw string, allowedOrigins []string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00\\") {
		return ErrUnsafeReturnTo
	}

	// Safe relative path (e.g. "/dashboard"), rejecting protocol-relative "//evil.com".
	if strings.HasPrefix(trimmed, "/") {
		if strings.HasPrefix(trimmed, "//") {
			return ErrUnsafeReturnTo
		}
		return nil
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return ErrUnsafeReturnTo
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ErrUnsafeReturnTo
	}

	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	for _, allowed := range allowedOrigins {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(allowed), "/"), origin) {
			return nil
		}
	}
	return ErrUnsafeReturnTo
}

func (s *Service) validatePassword(password string) error {
	length := len([]rune(password))
	if length < s.cfg.MinPasswordLength {
		return fmt.Errorf("%w: must be at least %d characters", ErrWeakPassword, s.cfg.MinPasswordLength)
	}
	if length > s.cfg.MaxPasswordLength {
		return fmt.Errorf("%w: must be at most %d characters", ErrWeakPassword, s.cfg.MaxPasswordLength)
	}
	return nil
}

func (s *Service) issueAndSendFlowToken(ctx context.Context, identityID, email string, purpose TokenPurpose, ttl time.Duration) error {
	rawToken, err := authcrypto.RandomToken(defaultFlowTokenSize)
	if err != nil {
		return fmt.Errorf("generating flow token: %w", err)
	}

	now := s.now()
	expiresAt := now.Add(ttl)

	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_flow_tokens (id, identity_id, purpose, target, token_hash, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewString(),
		identityID,
		string(purpose),
		email,
		authcrypto.SHA256Hex(rawToken),
		expiresAt.UTC().Format(timeFormat),
		now.UTC().Format(timeFormat),
	)
	if err != nil {
		return fmt.Errorf("persisting flow token: %w", err)
	}

	if s.cfg.CodeSender != nil {
		ev := CodeEvent{
			Purpose:    purpose,
			IdentityID: identityID,
			Email:      email,
			Token:      rawToken,
			ExpiresAt:  expiresAt,
		}
		if err := db.OnCommit(ctx, func(cbCtx context.Context) error {
			return s.cfg.CodeSender.SendCode(cbCtx, ev)
		}); err != nil {
			return fmt.Errorf("dispatching %s code: %w", purpose, err)
		}
	}
	return nil
}

func (s *Service) consumeFlowTokenTx(ctx context.Context, purpose TokenPurpose, rawToken string) (identityID, target string, err error) {
	tokenHash := authcrypto.SHA256Hex(rawToken)
	now := s.now().UTC().Format(timeFormat)

	var (
		tokenID    string
		expiresRaw string
		usedRaw    sql.NullString
	)
	err = s.db.QueryRowContext(ctx, `
SELECT id, identity_id, target, expires_at, used_at
FROM auth_flow_tokens
WHERE token_hash = ? AND purpose = ?`, tokenHash, string(purpose)).Scan(&tokenID, &identityID, &target, &expiresRaw, &usedRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrInvalidFlowToken
		}
		return "", "", fmt.Errorf("looking up flow token: %w", err)
	}
	if usedRaw.Valid && usedRaw.String != "" {
		return "", "", ErrInvalidFlowToken
	}
	expiresAt, err := time.Parse(timeFormat, expiresRaw)
	if err != nil || !s.now().Before(expiresAt) {
		return "", "", ErrInvalidFlowToken
	}

	// Atomic single-use CAS update to prevent concurrent replay race conditions.
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_flow_tokens
SET used_at = ?
WHERE id = ? AND used_at IS NULL`, now, tokenID)
	if err != nil {
		return "", "", fmt.Errorf("consuming flow token: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", "", ErrInvalidFlowToken
	}
	return identityID, target, nil
}

func totpAAD(identityID string) []byte {
	return []byte("butterfly:totp:" + identityID)
}
