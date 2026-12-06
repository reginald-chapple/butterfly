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

package flow_test

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/flow"
	"butterfly/auth/hash"
	"butterfly/auth/identity"
	"butterfly/auth/jwk"
	"butterfly/auth/session"
	"butterfly/openapi"
	"butterfly/testkit"
)

func setupFlowTestApp(t *testing.T) (*testkit.TestApp, *flow.Service, *flow.MemoryCodeSender, *session.Manager) {
	t.Helper()
	ctx := t.Context()

	ta := testkit.NewTestApp(t, testkit.WithMigrations(
		jwk.Migration(),
		identity.Migration(),
		session.Migration(),
		flow.Migration(),
	))

	encKey, err := authcrypto.RandomBytes(authcrypto.KeySize)
	require.NoError(t, err)
	ring, err := authcrypto.NewKeyRing(encKey)
	require.NoError(t, err)
	cipher := authcrypto.NewXChaCha20Poly1305(ring)

	jwkStore, err := jwk.NewStore(ta.DB(), cipher)
	require.NoError(t, err)
	_, err = jwkStore.EnsureActiveKey(ctx, jwk.DefaultSetName, jwk.AlgEdDSA)
	require.NoError(t, err)

	idStore, err := identity.NewStore(ta.DB())
	require.NoError(t, err)

	sessCfg := session.DefaultConfig()
	sessCfg.Issuer = "https://butterfly.test"
	sessMgr, err := session.NewManager(ta.DB(), idStore, jwkStore, sessCfg)
	require.NoError(t, err)

	argon, err := hash.NewArgon2(hash.TestArgon2Config())
	require.NoError(t, err)

	sender := &flow.MemoryCodeSender{}
	flowCfg := flow.DefaultConfig()
	flowCfg.Issuer = "ButterflyTest"
	flowCfg.AllowedReturnToOrigins = []string{"https://app.example.com"}
	flowCfg.CodeSender = sender

	svc, err := flow.NewService(ta.DB(), idStore, sessMgr, argon, cipher, flowCfg)
	require.NoError(t, err)

	ta.Router().Use(sessMgr.Authenticator())
	require.NoError(t, flow.RegisterRoutes(ta.Router(), svc))

	return ta, svc, sender, sessMgr
}

func TestEndToEndAPIFlow_Flutter(t *testing.T) {
	t.Parallel()
	ta, _, sender, _ := setupFlowTestApp(t)

	// 1. Register (API mode with JWT tokenization).
	regBody, regResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":       "flutter@example.com",
		"password":    "Sup3rS3cretPass!",
		"client_type": "api",
		"tokenize":    true,
		"traits":      map[string]any{"name": "Flutter User"},
	})
	regResp.RequireStatus(t, http.StatusCreated)
	require.NotEmpty(t, regBody.SessionToken)
	require.NotEmpty(t, regBody.Tokenized)
	assert.Equal(t, session.AAL1, regBody.Session.AAL)
	assert.False(t, regBody.Identity.HasVerifiedEmail())

	// 2. Verify email using dispatched single-use token.
	ev, ok := sender.LastFor(flow.PurposeVerifyEmail, "flutter@example.com")
	require.True(t, ok, "expected initial verification token to be sent")

	ta.Client().Post(t, "/auth/verify/confirm", map[string]any{
		"token": ev.Token,
	}).RequireStatus(t, http.StatusOK)

	// Replaying verification token fails.
	ta.Client().Post(t, "/auth/verify/confirm", map[string]any{
		"token": ev.Token,
	}).RequireStatus(t, http.StatusBadRequest)

	// 3. WhoAmI via Bearer JWT confirms verified email.
	whoBody, whoResp := testkit.Get[session.Session](t, ta.Client().WithBearerToken(regBody.Tokenized), "/auth/whoami?tokenize=true")
	whoResp.RequireStatus(t, http.StatusOK)
	assert.True(t, whoBody.Identity.HasVerifiedEmail())
	assert.NotEmpty(t, whoBody.Tokenized)

	// 4. TOTP setup & step-up to AAL2.
	apiClient := ta.Client().WithBearerToken(regBody.SessionToken)
	totpSetup, setupResp := testkit.Post[flow.TOTPSetupResult](t, apiClient, "/auth/mfa/totp/setup", nil)
	setupResp.RequireStatus(t, http.StatusOK)
	require.NotEmpty(t, totpSetup.Secret)
	assert.Contains(t, totpSetup.OTPAuthURI, "otpauth://totp/")

	code, err := flow.GenerateTOTPCode(totpSetup.Secret, time.Now().UTC())
	require.NoError(t, err)

	stepUp, stepResp := testkit.Post[flow.AuthResponse](t, apiClient, "/auth/mfa/totp/verify", map[string]any{
		"code":     code,
		"tokenize": true,
	})
	stepResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, session.AAL2, stepUp.Session.AAL)
	assert.NotEqual(t, regBody.SessionToken, stepUp.SessionToken, "session token must rotate on AAL2 step-up")

	// Old AAL1 token is now invalidated; rotated AAL2 token works.
	ta.Client().WithBearerToken(regBody.SessionToken).Get(t, "/auth/whoami").RequireStatus(t, http.StatusUnauthorized)
	ta.Client().WithBearerToken(stepUp.SessionToken).Get(t, "/auth/whoami").RequireStatus(t, http.StatusOK)

	// Replaying the same TOTP code within the same 30s window MUST fail!
	ta.Client().WithBearerToken(stepUp.SessionToken).Post(t, "/auth/mfa/totp/verify", map[string]any{
		"code": code,
	}).RequireStatus(t, http.StatusUnauthorized)

	// 5. Login with MFA enabled returns mfa_required=true.
	loginBody, loginResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/login", map[string]any{
		"email":    "flutter@example.com",
		"password": "Sup3rS3cretPass!",
	})
	loginResp.RequireStatus(t, http.StatusOK)
	assert.True(t, loginBody.MFARequired)

	// 6. Password recovery revokes all existing sessions.
	ta.Client().Post(t, "/auth/recovery/request", map[string]any{
		"email": "flutter@example.com",
	}).RequireStatus(t, http.StatusAccepted)

	recEv, ok := sender.LastFor(flow.PurposePasswordReset, "flutter@example.com")
	require.True(t, ok)

	ta.Client().Post(t, "/auth/recovery/confirm", map[string]any{
		"token":        recEv.Token,
		"new_password": "NewRecoveredPassword99!",
	}).RequireStatus(t, http.StatusOK)

	// Previously issued sessions are revoked after recovery.
	ta.Client().WithBearerToken(stepUp.SessionToken).Get(t, "/auth/whoami").RequireStatus(t, http.StatusUnauthorized)
	ta.Client().WithBearerToken(loginBody.SessionToken).Get(t, "/auth/whoami").RequireStatus(t, http.StatusUnauthorized)

	// Old password fails; new password logs in cleanly.
	ta.Client().Post(t, "/auth/login", map[string]any{
		"email":    "flutter@example.com",
		"password": "Sup3rS3cretPass!",
	}).RequireStatus(t, http.StatusUnauthorized)

	freshLogin, freshResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/login", map[string]any{
		"email":    "flutter@example.com",
		"password": "NewRecoveredPassword99!",
	})
	freshResp.RequireStatus(t, http.StatusOK)

	// 7. Logout revokes session.
	ta.Client().WithBearerToken(freshLogin.SessionToken).Post(t, "/auth/logout", map[string]any{}).RequireStatus(t, http.StatusOK)
	ta.Client().WithBearerToken(freshLogin.SessionToken).Get(t, "/auth/whoami").RequireStatus(t, http.StatusUnauthorized)
}

func TestEndToEndBrowserFlow_AngularCookieAndCSRF(t *testing.T) {
	t.Parallel()
	ta, _, _, sessMgr := setupFlowTestApp(t)

	regBody, regResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":       "angular@example.com",
		"password":    "AngularPass123!",
		"client_type": "browser",
		"return_to":   "https://app.example.com/welcome",
	})
	regResp.RequireStatus(t, http.StatusCreated)
	assert.Empty(t, regBody.SessionToken, "browser mode must not leak raw session token in JSON body")
	require.NotEmpty(t, regBody.CSRFToken)

	// Verify Set-Cookie headers include HttpOnly session cookie + readable CSRF cookie.
	var sessCookie, csrfCookie *http.Cookie
	for _, ck := range regResp.Cookies() {
		switch ck.Name {
		case sessMgr.Config().CookieName:
			sessCookie = ck
		case sessMgr.Config().CSRFCookieName:
			csrfCookie = ck
		}
	}
	require.NotNil(t, sessCookie)
	assert.True(t, sessCookie.HttpOnly)
	require.NotNil(t, csrfCookie)
	assert.False(t, csrfCookie.HttpOnly)
	assert.Equal(t, regBody.CSRFToken, csrfCookie.Value)

	browser := ta.Client().WithCookie(sessCookie)

	// GET /auth/whoami works with HttpOnly cookie.
	browser.Get(t, "/auth/whoami").RequireStatus(t, http.StatusOK)

	// POST /auth/logout without CSRF header fails with 403.
	browser.Post(t, "/auth/logout", map[string]any{}).RequireStatus(t, http.StatusForbidden)

	// Browser TOTP setup & step-up to AAL2 rotates BOTH session and CSRF cookies!
	totpSetup, setupResp := testkit.Post[flow.TOTPSetupResult](t,
		browser.WithHeader(session.HeaderXSRFToken, csrfCookie.Value),
		"/auth/mfa/totp/setup", nil,
	)
	setupResp.RequireStatus(t, http.StatusOK)

	code, err := flow.GenerateTOTPCode(totpSetup.Secret, time.Now().UTC())
	require.NoError(t, err)
	stepBody, stepResp := testkit.Post[flow.AuthResponse](t,
		browser.WithHeader(session.HeaderXSRFToken, csrfCookie.Value),
		"/auth/mfa/totp/verify",
		map[string]any{"code": code},
	)
	stepResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, session.AAL2, stepBody.Session.AAL)
	assert.Empty(t, stepBody.SessionToken, "browser TOTP step-up must stay cookie-only")

	var rotatedSessCookie, rotatedCSRFCookie *http.Cookie
	for _, ck := range stepResp.Cookies() {
		switch ck.Name {
		case sessMgr.Config().CookieName:
			rotatedSessCookie = ck
		case sessMgr.Config().CSRFCookieName:
			rotatedCSRFCookie = ck
		}
	}
	require.NotNil(t, rotatedSessCookie)
	require.NotNil(t, rotatedCSRFCookie)
	assert.NotEqual(t, sessCookie.Value, rotatedSessCookie.Value)
	assert.NotEqual(t, csrfCookie.Value, rotatedCSRFCookie.Value)

	// Old pre-step-up cookie is now rejected; new AAL2 cookie + rotated CSRF succeeds.
	browser.Get(t, "/auth/whoami").RequireStatus(t, http.StatusUnauthorized)
	browserAAL2 := ta.Client().WithCookie(rotatedSessCookie)
	browserAAL2.Get(t, "/auth/whoami").RequireStatus(t, http.StatusOK)

	// An AAL1 login on a TOTP-protected account MUST NOT be allowed to overwrite TOTP via /setup!
	freshAAL1, freshResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/login", map[string]any{
		"email":    "angular@example.com",
		"password": "AngularPass123!",
	})
	freshResp.RequireStatus(t, http.StatusOK)
	assert.True(t, freshAAL1.MFARequired)
	ta.Client().WithBearerToken(freshAAL1.SessionToken).Post(t, "/auth/mfa/totp/setup", nil).RequireStatus(t, http.StatusForbidden)
	// Whereas an AAL2 session CAN reconfigure TOTP!
	browserAAL2.WithHeader(session.HeaderXSRFToken, rotatedCSRFCookie.Value).Post(t, "/auth/mfa/totp/setup", nil).RequireStatus(t, http.StatusOK)

	// POST /auth/logout with Angular X-XSRF-Token succeeds and clears cookies.
	logoutResp := browserAAL2.WithHeader(session.HeaderXSRFToken, rotatedCSRFCookie.Value).Post(t, "/auth/logout", map[string]any{})
	logoutResp.RequireStatus(t, http.StatusOK)
	var cleared bool
	for _, ck := range logoutResp.Cookies() {
		if ck.Name == sessMgr.Config().CookieName && ck.MaxAge < 0 {
			cleared = true
		}
	}
	assert.True(t, cleared, "logout in browser mode must expire session cookie")
	browserAAL2.Get(t, "/auth/whoami").RequireStatus(t, http.StatusUnauthorized)
}

func TestSecurityOpenRedirectRaceConditionAndOpenAPI(t *testing.T) {
	t.Parallel()
	ta, _, sender, _ := setupFlowTestApp(t)

	// 1. Open redirect payloads MUST be rejected.
	badReturnTos := []string{
		"https://evil.attacker.com/phish",
		"//evil.attacker.com",
		"javascript:alert(1)",
		"https://app.example.com@evil.com",
		"/ok\r\nSet-Cookie: evil=1",
	}
	for _, bad := range badReturnTos {
		resp := ta.Client().Post(t, "/auth/login", map[string]any{
			"email":     "nobody@example.com",
			"password":  "SomePassword123",
			"return_to": bad,
		})
		resp.RequireStatus(t, http.StatusBadRequest)
	}

	// 2. Concurrent verification token race: only ONE goroutine may consume a token.
	ta.Client().Post(t, "/auth/register", map[string]any{
		"email":    "race@example.com",
		"password": "RacePassword123!",
	}).RequireStatus(t, http.StatusCreated)
	ev, ok := sender.LastFor(flow.PurposeVerifyEmail, "race@example.com")
	require.True(t, ok)

	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := ta.Client().Post(t, "/auth/verify/confirm", map[string]any{"token": ev.Token})
			if r.StatusCode == http.StatusOK {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), successes.Load(), "single-use token must succeed exactly once under concurrency")

	// 3. Verify all 10 auth flow endpoints appear in generated OpenAPI 3.1 spec.
	doc := openapi.Generate(ta.Router().Routes(), openapi.DefaultConfig())
	expectedPaths := []string{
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
	}
	for _, p := range expectedPaths {
		assert.Contains(t, doc.Paths, p, "OpenAPI 3.1 spec missing auth route %s", p)
	}
}
