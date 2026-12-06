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

package auth

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"butterfly/api"
	"butterfly/app"
	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/flow"
	"butterfly/auth/hash"
	"butterfly/auth/identity"
	"butterfly/auth/jwk"
	"butterfly/auth/oauth2"
	"butterfly/auth/perm"
	"butterfly/auth/session"
	"butterfly/checks"
	"butterfly/cli"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/middleware/ratelimit"
)

// AppName is the canonical registry name for Butterfly's built-in auth app.
const AppName = "auth"

// devFallbackSecret is used ONLY in development/test when no explicit encryption
// key or security.secret_key is configured; auth.E001 aborts deployment if relied upon.
const devFallbackSecret = "butterfly-dev-only-ephemeral-cipher-secret-do-not-use-in-prod"

// RateLimitConfig configures token-bucket rate limiting pre-wired on auth endpoints.
type RateLimitConfig struct {
	Enabled           *bool
	Store             ratelimit.Store
	RequestsPerMinute float64
	Burst             int
	TrustedProxies    []string
}

// Config configures the unified Butterfly auth App.
type Config struct {
	Issuer         string
	KeyAlgorithm   jwk.Algorithm
	JWKSetName     string
	EncryptionKeys [][]byte
	UseAESGCM      bool
	Argon2Config   *hash.Argon2Config
	Hasher         hash.Hasher
	Session        session.Config
	Flow           flow.Config
	OAuth2         oauth2.Config
	CookieSecure   *bool
	AutoMiddleware bool
	RateLimit      RateLimitConfig
}

// DefaultConfig returns secure defaults for Butterfly's built-in auth stack.
func DefaultConfig() Config {
	return Config{
		Issuer:         "butterfly",
		KeyAlgorithm:   jwk.AlgEdDSA,
		JWKSetName:     jwk.DefaultSetName,
		Session:        session.DefaultConfig(),
		Flow:           flow.DefaultConfig(),
		OAuth2:         oauth2.DefaultConfig(),
		AutoMiddleware: true,
	}
}

// Option customizes auth.App construction.
type Option func(*Config)

// WithIssuer sets the JWT/TOTP/OAuth2 issuer identifier.
func WithIssuer(issuer string) Option {
	return func(c *Config) {
		if strings.TrimSpace(issuer) != "" {
			c.Issuer = issuer
			c.Session.Issuer = issuer
			c.Flow.Issuer = issuer
			c.OAuth2.Issuer = issuer
		}
	}
}

// WithKeyAlgorithm selects the JWK signing algorithm (EdDSA, ES256, or RS256).
func WithKeyAlgorithm(alg jwk.Algorithm) Option {
	return func(c *Config) { c.KeyAlgorithm = alg }
}

// WithEncryptionKeys configures one or more 32-byte AEAD keys ordered newest-first
// for zero-downtime key rotation.
func WithEncryptionKeys(keys ...[]byte) Option {
	return func(c *Config) {
		c.EncryptionKeys = make([][]byte, len(keys))
		for i, k := range keys {
			c.EncryptionKeys[i] = slices.Clone(k)
		}
	}
}

// WithAESGCM switches the at-rest AEAD cipher from XChaCha20-Poly1305 to FIPS 197 AES-256-GCM.
func WithAESGCM() Option {
	return func(c *Config) { c.UseAESGCM = true }
}

// WithArgon2Config overrides Argon2id password hashing parameters (e.g. hash.TestArgon2Config() in tests).
func WithArgon2Config(cfg hash.Argon2Config) Option {
	return func(c *Config) {
		cp := cfg
		c.Argon2Config = &cp
	}
}

// WithHasher supplies a custom password Hasher.
func WithHasher(h hash.Hasher) Option {
	return func(c *Config) { c.Hasher = h }
}

// WithCodeSender configures delivery of email verification and password recovery codes.
func WithCodeSender(sender flow.CodeSender) Option {
	return func(c *Config) { c.Flow.CodeSender = sender }
}

// WithAllowedReturnToOrigins configures trusted origins for optional return_to URLs.
func WithAllowedReturnToOrigins(origins ...string) Option {
	return func(c *Config) {
		c.Flow.AllowedReturnToOrigins = append(c.Flow.AllowedReturnToOrigins, origins...)
	}
}

// WithSessionTTL overrides the session duration.
func WithSessionTTL(ttl time.Duration) Option {
	return func(c *Config) { c.Session.SessionTTL = ttl }
}

// WithJWTTTL overrides the tokenized session JWT and OAuth2 access token TTL.
func WithJWTTTL(ttl time.Duration) Option {
	return func(c *Config) {
		c.Session.JWTTTL = ttl
		c.OAuth2.AccessTokenTTL = ttl
	}
}

// WithCookieSecure explicitly sets the Secure attribute on auth cookies.
func WithCookieSecure(secure bool) Option {
	return func(c *Config) { c.CookieSecure = &secure }
}

// WithCookieSameSite overrides the SameSite attribute on auth cookies.
func WithCookieSameSite(sameSite http.SameSite) Option {
	return func(c *Config) { c.Session.CookieSameSite = sameSite }
}

// WithAutoMiddleware controls whether RegisterRoutes mounts Authenticator globally on *api.Router.
func WithAutoMiddleware(enabled bool) Option {
	return func(c *Config) { c.AutoMiddleware = enabled }
}

// WithRateLimit customizes the pre-wired token-bucket rate limiter on auth endpoints.
func WithRateLimit(cfg RateLimitConfig) Option {
	return func(c *Config) { c.RateLimit = cfg }
}

// WithRateLimitStore injects a custom ratelimit.Store (e.g. RedisStore or a test MemoryStore).
func WithRateLimitStore(store ratelimit.Store) Option {
	return func(c *Config) { c.RateLimit.Store = store }
}

// WithRateLimitDisabled disables automatic rate limiting on auth endpoints.
func WithRateLimitDisabled() Option {
	return func(c *Config) {
		disabled := false
		c.RateLimit.Enabled = &disabled
	}
}

// App is Butterfly's pluggable single-binary authentication & authorization app.
type App struct {
	cfg Config

	engine         *app.Engine
	hasher         hash.Hasher
	cipher         authcrypto.RotatableCipher
	jwks           *jwk.Store
	identities     *identity.Store
	sessions       *session.Manager
	perms          *perm.Service
	flows          *flow.Service
	oauth2         *oauth2.Service
	rateLimitStore ratelimit.Store
	ownedRLStore   bool
}

var (
	_ app.App              = (*App)(nil)
	_ app.Initializer      = (*App)(nil)
	_ app.Readier          = (*App)(nil)
	_ app.Shutdowner       = (*App)(nil)
	_ migrate.Registrar    = (*App)(nil)
	_ api.RouteRegistrar   = (*App)(nil)
	_ checks.Registrar     = (*App)(nil)
	_ cli.CommandRegistrar = (*App)(nil)
)

// NewApp constructs a pluggable auth.App ready to register on *app.Engine.
func NewApp(opts ...Option) *App {
	cfg := DefaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &App{cfg: cfg}
}

// Name returns "auth".
func (a *App) Name() string { return AppName }

// Hasher returns the wired password Hasher after Init.
func (a *App) Hasher() hash.Hasher { return a.hasher }

// Cipher returns the wired AEAD Cipher after Init.
func (a *App) Cipher() authcrypto.RotatableCipher { return a.cipher }

// JWKStore returns the wired *jwk.Store after Init.
func (a *App) JWKStore() *jwk.Store { return a.jwks }

// IdentityStore returns the wired *identity.Store after Init.
func (a *App) IdentityStore() *identity.Store { return a.identities }

// SessionManager returns the wired *session.Manager after Init.
func (a *App) SessionManager() *session.Manager { return a.sessions }

// PermService returns the wired *perm.Service after Init.
func (a *App) PermService() *perm.Service { return a.perms }

// FlowService returns the wired *flow.Service after Init.
func (a *App) FlowService() *flow.Service { return a.flows }

// OAuth2Service returns the wired *oauth2.Service after Init.
func (a *App) OAuth2Service() *oauth2.Service { return a.oauth2 }

// RateLimitStore returns the wired ratelimit.Store (nil if rate limiting is disabled).
func (a *App) RateLimitStore() ratelimit.Store { return a.rateLimitStore }

// Authenticator returns Butterfly's dual-client authentication middleware with
// OAuth2 access token Bearer fallback pre-wired.
func (a *App) Authenticator() api.Middleware {
	return a.sessions.Authenticator(session.WithBearerFallback(a.oauth2.VerifyAccessToken))
}

// Init wires all Wave 3 cryptographic primitives, stores, and services and
// provides them into the Engine's typed dependency container.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	a.engine = e

	database, ok := app.Resolve[*db.DB](e)
	if !ok {
		return fmt.Errorf("auth app requires *db.DB to be registered on engine before auth")
	}

	// 1. Build AEAD key ring and cipher.
	ring, err := a.buildKeyRing(e)
	if err != nil {
		return fmt.Errorf("initializing auth cipher keyring: %w", err)
	}
	if a.cfg.UseAESGCM {
		a.cipher = authcrypto.NewAESGCM(ring)
	} else {
		a.cipher = authcrypto.NewXChaCha20Poly1305(ring)
	}

	// 2. Build password hasher (Argon2id primary + Bcrypt fallback).
	if a.cfg.Hasher != nil {
		a.hasher = a.cfg.Hasher
	} else {
		argonCfg := hash.DefaultArgon2Config()
		if a.cfg.Argon2Config != nil {
			argonCfg = *a.cfg.Argon2Config
		} else if e.Config().IsTest() {
			argonCfg = hash.TestArgon2Config()
		}
		primary, err := hash.NewArgon2(argonCfg)
		if err != nil {
			return fmt.Errorf("initializing argon2 hasher: %w", err)
		}
		bcFallback, err := hash.NewBcrypt(hash.DefaultBcryptConfig())
		if err != nil {
			return fmt.Errorf("initializing bcrypt fallback hasher: %w", err)
		}
		a.hasher, err = hash.NewMultiHasher(primary, bcFallback)
		if err != nil {
			return fmt.Errorf("initializing multi hasher: %w", err)
		}
	}

	// 3. Build stores and services.
	a.jwks, err = jwk.NewStore(database, a.cipher)
	if err != nil {
		return fmt.Errorf("initializing jwk store: %w", err)
	}

	a.identities, err = identity.NewStore(database)
	if err != nil {
		return fmt.Errorf("initializing identity store: %w", err)
	}

	sessCfg := a.cfg.Session
	sessCfg.CookieSecure = a.effectiveCookieSecure(e)
	if sessCfg.JWKSetName == "" {
		sessCfg.JWKSetName = a.cfg.JWKSetName
	}
	a.sessions, err = session.NewManager(database, a.identities, a.jwks, sessCfg)
	if err != nil {
		return fmt.Errorf("initializing session manager: %w", err)
	}

	a.perms, err = perm.NewService(database)
	if err != nil {
		return fmt.Errorf("initializing perm service: %w", err)
	}

	flowCfg := a.cfg.Flow
	if len(flowCfg.AllowedReturnToOrigins) == 0 && len(e.Config().Security.AllowedOrigins) > 0 {
		flowCfg.AllowedReturnToOrigins = slices.Clone(e.Config().Security.AllowedOrigins)
	}
	a.flows, err = flow.NewService(database, a.identities, a.sessions, a.hasher, a.cipher, flowCfg)
	if err != nil {
		return fmt.Errorf("initializing flow service: %w", err)
	}

	oaCfg := a.cfg.OAuth2
	if oaCfg.JWKSetName == "" {
		oaCfg.JWKSetName = a.cfg.JWKSetName
	}
	a.oauth2, err = oauth2.NewService(database, a.identities, a.jwks, oaCfg)
	if err != nil {
		return fmt.Errorf("initializing oauth2 service: %w", err)
	}

	if a.rateLimitingEnabled(e) {
		if a.cfg.RateLimit.Store != nil {
			a.rateLimitStore = a.cfg.RateLimit.Store
		} else {
			rlCfg := e.Config().RateLimit
			if strings.EqualFold(strings.TrimSpace(rlCfg.Backend), config.RateLimitBackendRedis) && strings.TrimSpace(rlCfg.RedisURL) != "" {
				rs, err := ratelimit.NewRedisStore(ratelimit.RedisConfig{
					URL:       rlCfg.RedisURL,
					KeyPrefix: rlCfg.KeyPrefix,
				})
				if err != nil {
					return fmt.Errorf("initializing auth redis rate limit store: %w", err)
				}
				a.rateLimitStore = rs
				a.ownedRLStore = true
			} else {
				a.rateLimitStore = ratelimit.NewMemoryStore(ratelimit.MemoryConfig{})
				a.ownedRLStore = true
			}
		}
	}

	// 4. Provide all services into Engine's typed dependency container.
	providers := []func() error{
		func() error { return app.Provide(e, a) },
		func() error { return app.Provide[hash.Hasher](e, a.hasher) },
		func() error { return app.Provide[authcrypto.Cipher](e, a.cipher) },
		func() error { return app.Provide(e, a.jwks) },
		func() error { return app.Provide(e, a.identities) },
		func() error { return app.Provide(e, a.sessions) },
		func() error { return app.Provide(e, a.perms) },
		func() error { return app.Provide(e, a.flows) },
		func() error { return app.Provide(e, a.oauth2) },
	}
	for _, p := range providers {
		if err := p(); err != nil {
			return fmt.Errorf("providing auth service: %w", err)
		}
	}
	return nil
}

// Ready ensures an active JWK signing key exists in the database if the auth_jwks
// migration has already been applied.
func (a *App) Ready(ctx context.Context) error {
	if a.jwks == nil {
		return nil
	}
	// If migrations haven't run yet (e.g. during `butterfly migrate` before tables exist),
	// check gracefully so CLI management commands can still boot and apply migrations.
	database, ok := app.Resolve[*db.DB](a.engine)
	if !ok {
		return nil
	}
	if !tableExists(ctx, database, "auth_jwks") {
		return nil
	}
	_, err := a.jwks.EnsureActiveKey(ctx, a.cfg.JWKSetName, a.cfg.KeyAlgorithm)
	if err != nil {
		return fmt.Errorf("ensuring active JWK signing key: %w", err)
	}
	return nil
}

// Shutdown closes any rate-limit store owned by auth.App.
func (a *App) Shutdown(_ context.Context) error {
	if a.ownedRLStore && a.rateLimitStore != nil {
		return a.rateLimitStore.Close()
	}
	return nil
}

// RegisterMigrations contributes all Wave 3 auth database migrations in dependency order.
func (a *App) RegisterMigrations(r *migrate.Registry) error {
	return r.Register(
		jwk.Migration(),
		identity.Migration(),
		session.Migration(),
		flow.Migration(),
		perm.Migration(),
		oauth2.Migration(),
	)
}

// RegisterRoutes mounts the Authenticator middleware (if enabled), the public
// /.well-known/jwks.json endpoint, /auth/* self-service flows, and /oauth2/* endpoints
// with pre-wired token-bucket rate limiting on sensitive auth endpoints.
func (a *App) RegisterRoutes(r *api.Router) error {
	if a.cfg.AutoMiddleware {
		r.Use(a.Authenticator())
	}
	if err := jwk.RegisterRoutes(r, a.jwks, a.cfg.JWKSetName); err != nil {
		return err
	}

	var flowOpts []flow.RouteOption
	var oauthOpts []oauth2.RouteOption

	if a.rateLimitStore != nil {
		rpm, burst, proxies := a.effectiveRateLimitParams()
		rate := ratelimit.PerMinute(rpm)

		ipScoped := []string{
			"auth.register",
			"auth.login",
			"auth.verify.request",
			"auth.verify.confirm",
			"auth.recovery.request",
			"auth.recovery.confirm",
		}
		for _, ep := range ipScoped {
			lim, err := ratelimit.New(ratelimit.Config{
				Store:   a.rateLimitStore,
				Rate:    rate,
				Burst:   burst,
				KeyFunc: ratelimit.WithScope(ep, ratelimit.KeyByIP(proxies...)),
			})
			if err != nil {
				return fmt.Errorf("wiring rate limiter for %s: %w", ep, err)
			}
			flowOpts = append(flowOpts, flow.WithEndpointMiddleware(ep, lim.Middleware()))
		}

		mfaLim, err := ratelimit.New(ratelimit.Config{
			Store:   a.rateLimitStore,
			Rate:    rate,
			Burst:   burst,
			KeyFunc: ratelimit.WithScope("auth.mfa.totp.verify", ratelimit.KeyByIdentityOrIP(proxies...)),
		})
		if err != nil {
			return fmt.Errorf("wiring rate limiter for auth.mfa.totp.verify: %w", err)
		}
		flowOpts = append(flowOpts, flow.WithEndpointMiddleware("auth.mfa.totp.verify", mfaLim.Middleware()))

		for _, ep := range []string{"oauth2.token", "oauth2.revoke"} {
			lim, err := ratelimit.New(ratelimit.Config{
				Store:   a.rateLimitStore,
				Rate:    rate,
				Burst:   burst,
				KeyFunc: ratelimit.WithScope(ep, ratelimit.KeyByIP(proxies...)),
			})
			if err != nil {
				return fmt.Errorf("wiring rate limiter for %s: %w", ep, err)
			}
			oauthOpts = append(oauthOpts, oauth2.WithEndpointMiddleware(ep, lim.Middleware()))
		}
	}

	if err := flow.RegisterRoutes(r, a.flows, flowOpts...); err != nil {
		return err
	}
	if err := oauth2.RegisterRoutes(r, a.oauth2, oauthOpts...); err != nil {
		return err
	}
	return nil
}

func (a *App) rateLimitingEnabled(e *app.Engine) bool {
	if a.cfg.RateLimit.Enabled != nil {
		return *a.cfg.RateLimit.Enabled
	}
	if e != nil {
		return e.Config().RateLimit.Enabled
	}
	return true
}

func (a *App) effectiveRateLimitParams() (rpm float64, burst int, proxies []string) {
	rpm = a.cfg.RateLimit.RequestsPerMinute
	burst = a.cfg.RateLimit.Burst
	proxies = a.cfg.RateLimit.TrustedProxies

	if a.engine != nil {
		cfgRL := a.engine.Config().RateLimit
		if rpm <= 0 {
			rpm = cfgRL.AuthPerMinute
		}
		if burst <= 0 {
			burst = cfgRL.AuthBurst
		}
		if len(proxies) == 0 {
			proxies = cfgRL.TrustedProxies
		}
	}
	if rpm <= 0 {
		rpm = 10
	}
	if burst <= 0 {
		burst = 10
	}
	return rpm, burst, proxies
}

func (a *App) buildKeyRing(e *app.Engine) (*authcrypto.StaticKeyRing, error) {
	if len(a.cfg.EncryptionKeys) > 0 {
		return authcrypto.NewKeyRing(a.cfg.EncryptionKeys...)
	}
	secret := strings.TrimSpace(e.Config().Security.SecretKey)
	if secret == "" {
		if e.Config().IsProduction() {
			return nil, authcrypto.ErrNoKeys
		}
		secret = devFallbackSecret
	}
	derived, err := authcrypto.DeriveKey([]byte(secret), []byte("butterfly-auth-v1"), []byte("aead-at-rest"))
	if err != nil {
		return nil, err
	}
	return authcrypto.NewKeyRing(derived)
}

func (a *App) effectiveCookieSecure(e *app.Engine) bool {
	if a.cfg.CookieSecure != nil {
		return *a.cfg.CookieSecure
	}
	if e != nil {
		return e.Config().Security.CookieSecure
	}
	return a.cfg.Session.CookieSecure
}

func tableExists(ctx context.Context, database *db.DB, table string) bool {
	var name string
	if database.Dialect().IsPostgres() {
		err := database.QueryRowContext(ctx,
			`SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?`,
			table,
		).Scan(&name)
		return err == nil && name == table
	}
	err := database.QueryRowContext(ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`,
		table,
	).Scan(&name)
	return err == nil && name == table
}
