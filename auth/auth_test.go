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

package auth_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/app"
	"butterfly/auth"
	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/flow"
	"butterfly/auth/hash"
	"butterfly/auth/jwk"
	"butterfly/auth/oauth2"
	"butterfly/auth/perm"
	"butterfly/checks"
	"butterfly/cli"
	"butterfly/config"
	"butterfly/db/migrate"
	"butterfly/openapi"
	"butterfly/testkit"
)

func TestUnifiedAuthAppEndToEndAndMigrationsRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	sender := &flow.MemoryCodeSender{}
	authApp := auth.NewApp(
		auth.WithIssuer("https://butterfly.test"),
		auth.WithArgon2Config(hash.TestArgon2Config()),
		auth.WithCodeSender(sender),
	)

	ta := testkit.NewTestApp(t, testkit.WithApps(authApp))

	// Mount a custom domain route protected by RBAC + AAL2.
	type secretResp struct {
		OK bool `json:"ok"`
	}
	require.NoError(t, api.Get(ta.Router(), "/domain/secret", func(_ context.Context, _ api.Empty) (secretResp, error) {
		return secretResp{OK: true}, nil
	}, api.WithRouteMiddleware(
		authApp.PermService().Require("domain.read"),
		perm.RequireAAL2(),
	)))

	// 1. Public JWKS endpoint is live with an automatically initialized EdDSA key.
	jwksDoc, jwksResp := testkit.Get[jwk.PublicJWKS](t, ta.Client(), jwk.WellKnownJWKSPath)
	jwksResp.RequireStatus(t, http.StatusOK)
	require.Len(t, jwksDoc.Keys, 1)
	assert.Equal(t, string(jwk.AlgEdDSA), jwksDoc.Keys[0].Alg)

	// 2. Register, verify email, enroll TOTP -> step up to AAL2, grant role -> access domain route.
	reg, resp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":    "alice@example.com",
		"password": "StrongPassword123!",
		"tokenize": true,
	})
	resp.RequireStatus(t, http.StatusCreated)

	// Grant domain.read via role.
	_, err := authApp.PermService().CreateRole(ctx, "analyst", "Analyst role")
	require.NoError(t, err)
	require.NoError(t, authApp.PermService().GrantPermissionToRole(ctx, "analyst", "domain.read"))
	require.NoError(t, authApp.PermService().AssignRole(ctx, reg.Identity.ID, "analyst"))

	// AAL1 session is blocked by RequireAAL2.
	ta.Client().WithBearerToken(reg.SessionToken).Get(t, "/domain/secret").RequireStatus(t, http.StatusForbidden)

	// Complete TOTP setup + step-up to AAL2.
	totpSetup, setupResp := testkit.Post[flow.TOTPSetupResult](t, ta.Client().WithBearerToken(reg.SessionToken), "/auth/mfa/totp/setup", nil)
	setupResp.RequireStatus(t, http.StatusOK)
	code, err := flow.GenerateTOTPCode(totpSetup.Secret, time.Now().UTC())
	require.NoError(t, err)

	stepUp, stepResp := testkit.Post[flow.AuthResponse](t, ta.Client().WithBearerToken(reg.SessionToken), "/auth/mfa/totp/verify", map[string]any{
		"code":     code,
		"tokenize": true,
	})
	stepResp.RequireStatus(t, http.StatusOK)

	// AAL2 + analyst role passes both middleware gates!
	ta.Client().WithBearerToken(stepUp.Tokenized).Get(t, "/domain/secret").RequireStatus(t, http.StatusOK)

	// 3. OAuth2 PKCE access token authenticates via Authenticator Bearer fallback.
	client, err := authApp.OAuth2Service().RegisterClient(ctx, oauth2.Client{
		ID:           "spa-client",
		Name:         "Angular SPA",
		Public:       true,
		RedirectURIs: []string{"https://app.example.com/cb"},
	})
	require.NoError(t, err)

	verifier := "super-random-pkce-code-verifier-string-0123456789abcdef"
	authCode, authResp := testkit.Post[oauth2.AuthorizeOutput](t, ta.Client().WithBearerToken(stepUp.SessionToken), "/oauth2/authorize", map[string]any{
		"client_id":             client.ID,
		"redirect_uri":          "https://app.example.com/cb",
		"response_type":         "code",
		"code_challenge":        oauth2.ComputePKCEChallenge(verifier),
		"code_challenge_method": "S256",
	})
	authResp.RequireStatus(t, http.StatusOK)

	tok, tokResp := testkit.Post[oauth2.TokenOutput](t, ta.Client(), "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     client.ID,
		"code":          authCode.Code,
		"redirect_uri":  "https://app.example.com/cb",
		"code_verifier": verifier,
	})
	tokResp.RequireStatus(t, http.StatusOK)
	ta.Client().WithBearerToken(tok.AccessToken).Get(t, "/auth/whoami").RequireStatus(t, http.StatusOK)

	// 4. OpenAPI 3.1 spec includes JWKS, all 10 auth flow routes, and all 3 OAuth2 routes.
	oaDoc := openapi.Generate(ta.Router().Routes(), openapi.DefaultConfig())
	for _, p := range []string{
		jwk.WellKnownJWKSPath,
		"/auth/register",
		"/auth/login",
		"/auth/logout",
		"/auth/whoami",
		"/auth/verify/request",
		"/auth/verify/confirm",
		"/auth/recovery/request",
		"/auth/recovery/confirm",
		"/auth/mfa/totp/setup",
		"/auth/mfa/totp/verify",
		"/oauth2/authorize",
		"/oauth2/token",
		"/oauth2/revoke",
	} {
		assert.Contains(t, oaDoc.Paths, p, "OpenAPI spec missing %s", p)
	}

	// 5. All 6 auth migrations roll back cleanly.
	runner := migrate.NewRunner(ta.DB(), ta.Migrations())
	rolled, err := runner.Rollback(ctx, 6)
	require.NoError(t, err)
	assert.Len(t, rolled, 6)
}

func TestCreateSuperuserCLIAndCheckDeploy(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "cli_auth.db")

	// 1. Run `butterfly migrate` then `butterfly createsuperuser`.
	root := cli.New(cli.Options{
		Apps: []app.App{
			auth.NewApp(auth.WithArgon2Config(hash.TestArgon2Config())),
		},
		ConfigOptions: []config.Option{
			config.WithOverrides(map[string]any{
				"database.driver": "sqlite",
				"database.dsn":    dbPath,
			}),
		},
	})

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"migrate"})
	require.NoError(t, root.Execute(), "migrate output: %s", out.String())

	out.Reset()
	root.SetArgs([]string{
		"createsuperuser",
		"--email", "boss@example.com",
		"--password", "BossPassword123!",
		"--name", "Big Boss",
	})
	require.NoError(t, root.Execute(), "createsuperuser output: %s", out.String())
	assert.Contains(t, out.String(), "boss@example.com")
	assert.NotContains(t, out.String(), "BossPassword123!", "CLI must never echo plaintext password")

	// 2. Verify the created superuser can log in and has IsSuperuser=true + verified email.
	authApp := auth.NewApp(auth.WithArgon2Config(hash.TestArgon2Config()))
	ta := testkit.NewTestApp(t,
		testkit.WithConfig(func(c *config.Config) {
			c.Database.DSN = dbPath
		}),
		testkit.WithApps(authApp),
	)
	loginBody, loginResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/login", map[string]any{
		"email":    "boss@example.com",
		"password": "BossPassword123!",
	})
	loginResp.RequireStatus(t, http.StatusOK)
	assert.True(t, loginBody.Identity.IsSuperuser)
	assert.True(t, loginBody.Identity.IsStaff)
	assert.True(t, loginBody.Identity.HasVerifiedEmail())
}

func TestAuthSystemChecksE001ThroughW003(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// Case 1: Insecure deployment config triggers auth.E001, auth.E002, auth.W001, auth.W002, auth.W003.
	badAuth := auth.NewApp(
		auth.WithArgon2Config(hash.TestArgon2Config()),
		auth.WithJWTTTL(2*time.Hour),
		auth.WithSessionTTL(45*24*time.Hour),
		auth.WithCookieSecure(false),
	)
	ta := testkit.NewTestApp(t,
		testkit.WithSkipChecks(true),
		testkit.WithApps(badAuth),
	)
	reg, ok := app.Resolve[*checks.Registry](ta.Engine())
	require.True(t, ok)

	report := reg.Run(ctx, ta.Engine(), checks.RunOptions{
		Deploy: true,
		Tags:   []string{checks.TagAuth},
	})
	ids := make(map[string]checks.Severity)
	for _, m := range report.Messages {
		ids[m.ID] = m.Severity
	}
	assert.Equal(t, checks.SeverityError, ids[auth.CheckIDCipherKey], "expected auth.E001 error")
	assert.Equal(t, checks.SeverityError, ids[auth.CheckIDCookieSecurity], "expected auth.E002 error")
	assert.Equal(t, checks.SeverityWarning, ids[auth.CheckIDJWTTTLWarn], "expected auth.W001 warning")
	assert.Equal(t, checks.SeverityWarning, ids[auth.CheckIDSessionTTLWarn], "expected auth.W002 warning")
	assert.Equal(t, checks.SeverityWarning, ids[auth.CheckIDHasherStrength], "expected auth.W003 warning")

	// Case 2: Invalid explicit key length + SameSite=None without Secure triggers E001 & E002 even outside --deploy.
	invalidApp := auth.NewApp(
		auth.WithEncryptionKeys([]byte("short")),
		auth.WithCookieSameSite(http.SameSiteNoneMode),
		auth.WithCookieSecure(false),
	)
	reg2 := checks.NewRegistry()
	require.NoError(t, invalidApp.RegisterChecks(reg2))
	rep2 := reg2.Run(ctx, nil, checks.RunOptions{Deploy: false})
	ids2 := make(map[string]bool)
	for _, m := range rep2.Messages {
		ids2[m.ID] = true
	}
	assert.True(t, ids2[auth.CheckIDCipherKey])
	assert.True(t, ids2[auth.CheckIDCookieSecurity])

	// Case 3: Production-hardened auth config passes --deploy checks with ZERO auth issues!
	strongKey, err := authcrypto.RandomBytes(authcrypto.KeySize)
	require.NoError(t, err)
	goodAuth := auth.NewApp(
		auth.WithEncryptionKeys(strongKey),
		auth.WithArgon2Config(hash.DefaultArgon2Config()),
		auth.WithCookieSecure(true),
		auth.WithJWTTTL(15*time.Minute),
		auth.WithSessionTTL(7*24*time.Hour),
	)
	taGood := testkit.NewTestApp(t,
		testkit.WithConfig(func(c *config.Config) {
			c.Env = config.EnvProduction
			c.Debug = false
			c.Security.SecretKey = "0123456789abcdef0123456789abcdef0123456789abcdef"
			c.Security.CookieSecure = true
			c.Log.Format = config.LogFormatJSON
		}),
		testkit.WithApps(goodAuth),
	)
	goodReg, ok := app.Resolve[*checks.Registry](taGood.Engine())
	require.True(t, ok)
	goodReport := goodReg.Run(ctx, taGood.Engine(), checks.RunOptions{
		Deploy: true,
		Tags:   []string{checks.TagAuth},
	})
	assert.Empty(t, goodReport.Messages, "hardened auth config should pass --deploy checks cleanly: %s", goodReport.Format())
}

func TestAuthPostgresParity(t *testing.T) {
	pgURL := strings.TrimSpace(os.Getenv("TEST_POSTGRES_URL"))
	if pgURL == "" {
		t.Skip("TEST_POSTGRES_URL not set; skipping PostgreSQL parity test")
	}

	authApp := auth.NewApp(
		auth.WithIssuer("https://pg.butterfly.test"),
		auth.WithArgon2Config(hash.TestArgon2Config()),
	)
	ta := testkit.NewTestApp(t,
		testkit.WithConfig(func(c *config.Config) {
			c.Database.Driver = config.DriverPostgres
			c.Database.DSN = pgURL
		}),
		testkit.WithApps(authApp),
	)
	t.Cleanup(func() {
		_, _ = migrate.NewRunner(ta.DB(), ta.Migrations()).Rollback(context.Background(), 6)
	})

	reg, resp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":    "pg-user@example.com",
		"password": "PostgresPassword123!",
		"tokenize": true,
	})
	resp.RequireStatus(t, http.StatusCreated)
	ta.Client().WithBearerToken(reg.Tokenized).Get(t, "/auth/whoami").RequireStatus(t, http.StatusOK)
}
