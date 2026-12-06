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

package session_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/identity"
	"butterfly/auth/jwk"
	"butterfly/auth/session"
	"butterfly/testkit"
)

func setupSessionTestApp(t *testing.T) (*testkit.TestApp, *identity.Store, *session.Manager, *identity.Identity) {
	t.Helper()
	ctx := t.Context()

	ta := testkit.NewTestApp(t, testkit.WithMigrations(
		jwk.Migration(),
		identity.Migration(),
		session.Migration(),
	))

	encKey, err := authcrypto.RandomBytes(authcrypto.KeySize)
	require.NoError(t, err)
	ring, err := authcrypto.NewKeyRing(encKey)
	require.NoError(t, err)
	jwkStore, err := jwk.NewStore(ta.DB(), authcrypto.NewXChaCha20Poly1305(ring))
	require.NoError(t, err)
	_, err = jwkStore.EnsureActiveKey(ctx, jwk.DefaultSetName, jwk.AlgEdDSA)
	require.NoError(t, err)

	idStore, err := identity.NewStore(ta.DB())
	require.NoError(t, err)

	sessCfg := session.DefaultConfig()
	sessCfg.Issuer = "https://butterfly.test"
	mgr, err := session.NewManager(ta.DB(), idStore, jwkStore, sessCfg)
	require.NoError(t, err)

	ta.Router().Use(mgr.Authenticator())

	type protectedResp struct {
		IdentityID string      `json:"identity_id"`
		AAL        session.AAL `json:"aal"`
	}
	protected := ta.Router().Group("/protected", session.RequireAuth())
	require.NoError(t, api.Get(protected, "/profile", func(ctx context.Context, _ api.Empty) (protectedResp, error) {
		id, _ := session.IdentityFromContext(ctx)
		sess, _ := session.SessionFromContext(ctx)
		return protectedResp{IdentityID: id.ID, AAL: sess.AAL}, nil
	}))
	require.NoError(t, api.Post(protected, "/mutate", func(ctx context.Context, _ api.Empty) (protectedResp, error) {
		id, _ := session.IdentityFromContext(ctx)
		sess, _ := session.SessionFromContext(ctx)
		return protectedResp{IdentityID: id.ID, AAL: sess.AAL}, nil
	}))

	user := &identity.Identity{
		State:  identity.StateActive,
		Traits: json.RawMessage(`{"email":"user@example.com"}`),
		VerifiableAddresses: []identity.VerifiableAddress{
			{Value: "user@example.com", Via: "email", Verified: true},
		},
	}
	require.NoError(t, idStore.Create(ctx, user))

	return ta, idStore, mgr, user
}

func TestDualClientAuthBrowserCookieCSRFAndFlutterBearerJWT(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	ta, _, mgr, user := setupSessionTestApp(t)

	// Unauthenticated request -> RFC 9457 401.
	unauth := ta.Client().Get(t, "/protected/profile")
	unauth.RequireStatus(t, http.StatusUnauthorized)
	prob := unauth.Problem(t)
	assert.Equal(t, http.StatusUnauthorized, prob.Status)

	// Issue session for Flutter (API mode).
	apiSess, err := mgr.Issue(ctx, user.ID, "password", session.IssueOptions{UserAgent: "Flutter/3"})
	require.NoError(t, err)
	require.NotEmpty(t, apiSess.Token)

	// Verify session token is stored hashed in DB, not plaintext.
	var storedHash string
	require.NoError(t, ta.DB().QueryRowContext(ctx, `SELECT token_hash FROM auth_sessions WHERE id = ?`, apiSess.ID).Scan(&storedHash))
	assert.NotEqual(t, apiSess.Token, storedHash)
	assert.Equal(t, authcrypto.SHA256Hex(apiSess.Token), storedHash)

	// 1. Flutter opaque Bearer & X-Session-Token authenticate GET and POST without CSRF.
	ta.Client().WithBearerToken(apiSess.Token).Get(t, "/protected/profile").RequireStatus(t, http.StatusOK)
	ta.Client().WithBearerToken(apiSess.Token).Post(t, "/protected/mutate", nil).RequireStatus(t, http.StatusOK)
	ta.Client().WithHeader(session.HeaderSessionToken, apiSess.Token).Post(t, "/protected/mutate", nil).RequireStatus(t, http.StatusOK)

	// 2. Flutter Session-to-JWT tokenization works as Bearer token and revokes immediately.
	jwtToken, err := mgr.Tokenize(ctx, apiSess)
	require.NoError(t, err)
	ta.Client().WithBearerToken(jwtToken).Get(t, "/protected/profile").RequireStatus(t, http.StatusOK)

	require.NoError(t, mgr.Revoke(ctx, apiSess.ID))
	ta.Client().WithBearerToken(apiSess.Token).Get(t, "/protected/profile").RequireStatus(t, http.StatusUnauthorized)
	ta.Client().WithBearerToken(jwtToken).Get(t, "/protected/profile").RequireStatus(t, http.StatusUnauthorized)

	// 3. Angular browser mode: HttpOnly cookie + CSRF enforcement on mutations.
	browserSess, err := mgr.Issue(ctx, user.ID, "password", session.IssueOptions{UserAgent: "Angular/19"})
	require.NoError(t, err)

	cookie := &http.Cookie{Name: mgr.Config().CookieName, Value: browserSess.Token}
	browserClient := ta.Client().WithCookie(cookie)

	// Safe GET works with cookie alone.
	browserClient.Get(t, "/protected/profile").RequireStatus(t, http.StatusOK)

	// Unsafe POST without CSRF header -> 403 Forbidden (CSRF defense).
	csrfFail := browserClient.Post(t, "/protected/mutate", nil)
	csrfFail.RequireStatus(t, http.StatusForbidden)
	assert.Contains(t, csrfFail.Problem(t).Type, "csrf")

	// Wrong CSRF header -> 403 Forbidden.
	browserClient.WithHeader(session.HeaderCSRFToken, "wrong-csrf").Post(t, "/protected/mutate", nil).RequireStatus(t, http.StatusForbidden)

	// Valid X-CSRF-Token (or Angular X-XSRF-Token) succeeds.
	browserClient.WithHeader(session.HeaderCSRFToken, browserSess.CSRFToken).Post(t, "/protected/mutate", nil).RequireStatus(t, http.StatusOK)
	browserClient.WithHeader(session.HeaderXSRFToken, browserSess.CSRFToken).Post(t, "/protected/mutate", nil).RequireStatus(t, http.StatusOK)

	// 4. AAL2 upgrade rotates token (defeating session fixation).
	oldToken := browserSess.Token
	upgraded, err := mgr.UpgradeAAL2(ctx, browserSess.ID, "totp")
	require.NoError(t, err)
	assert.Equal(t, session.AAL2, upgraded.AAL)
	assert.NotEqual(t, oldToken, upgraded.Token)

	// Old pre-step-up token is immediately invalid!
	ta.Client().WithBearerToken(oldToken).Get(t, "/protected/profile").RequireStatus(t, http.StatusUnauthorized)
	// Rotated token works and carries AAL2.
	var body struct {
		AAL session.AAL `json:"aal"`
	}
	body, resp := testkit.Get[struct {
		AAL session.AAL `json:"aal"`
	}](t, ta.Client().WithBearerToken(upgraded.Token), "/protected/profile")
	resp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, session.AAL2, body.AAL)

	// 5. All-devices revocation (keeping optional current session or revoking all).
	sA, err := mgr.Issue(ctx, user.ID, "password", session.IssueOptions{})
	require.NoError(t, err)
	sB, err := mgr.Issue(ctx, user.ID, "password", session.IssueOptions{})
	require.NoError(t, err)

	require.NoError(t, mgr.RevokeAllForIdentity(ctx, user.ID, sA.ID))
	ta.Client().WithBearerToken(sA.Token).Get(t, "/protected/profile").RequireStatus(t, http.StatusOK)
	ta.Client().WithBearerToken(sB.Token).Get(t, "/protected/profile").RequireStatus(t, http.StatusUnauthorized)

	require.NoError(t, mgr.RevokeAllForIdentity(ctx, user.ID, ""))
	ta.Client().WithBearerToken(sA.Token).Get(t, "/protected/profile").RequireStatus(t, http.StatusUnauthorized)
}

func TestForceAuthenticateAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	ta, idStore, mgr, user := setupSessionTestApp(t)

	// testkit.ForceAuthenticate bypasses login cleanly for fast handler tests.
	authedClient := testkit.ForceAuthenticate(ta.Client(), user, nil)
	authedClient.Get(t, "/protected/profile").RequireStatus(t, http.StatusOK)

	// Expired sessions fail validation.
	expSess, err := mgr.Issue(ctx, user.ID, "password", session.IssueOptions{TTL: time.Millisecond})
	require.NoError(t, err)
	mgr.SetNowFunc(func() time.Time { return time.Now().UTC().Add(time.Hour) })
	_, err = mgr.Validate(ctx, expSess.Token)
	assert.ErrorIs(t, err, session.ErrSessionExpired)

	// Deactivating the identity immediately invalidates active sessions.
	mgr.SetNowFunc(func() time.Time { return time.Now().UTC() })
	activeSess, err := mgr.Issue(ctx, user.ID, "password", session.IssueOptions{})
	require.NoError(t, err)
	require.NoError(t, idStore.UpdateState(ctx, user.ID, identity.StateInactive))
	_, err = mgr.Validate(ctx, activeSess.Token)
	assert.ErrorIs(t, err, session.ErrIdentityInactive)
}
