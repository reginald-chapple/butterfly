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

package oauth2_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/identity"
	"butterfly/auth/jwk"
	"butterfly/auth/oauth2"
	"butterfly/auth/session"
	"butterfly/testkit"
)

func setupOAuth2TestApp(t *testing.T) (*testkit.TestApp, *oauth2.Service, *identity.Identity, *oauth2.Client) {
	t.Helper()
	ctx := t.Context()

	ta := testkit.NewTestApp(t, testkit.WithMigrations(
		jwk.Migration(),
		identity.Migration(),
		session.Migration(),
		oauth2.Migration(),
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

	oaCfg := oauth2.DefaultConfig()
	oaCfg.Issuer = "https://butterfly.test"
	oaSvc, err := oauth2.NewService(ta.DB(), idStore, jwkStore, oaCfg)
	require.NoError(t, err)

	ta.Router().Use(sessMgr.Authenticator(session.WithBearerFallback(oaSvc.VerifyAccessToken)))
	require.NoError(t, oauth2.RegisterRoutes(ta.Router(), oaSvc))

	type meResp struct {
		IdentityID string `json:"identity_id"`
	}
	require.NoError(t, api.Get(ta.Router(), "/api/me", func(ctx context.Context, _ api.Empty) (meResp, error) {
		id, _ := session.IdentityFromContext(ctx)
		return meResp{IdentityID: id.ID}, nil
	}, api.WithRouteMiddleware(session.RequireAuth())))

	user := &identity.Identity{
		State:  identity.StateActive,
		Traits: json.RawMessage(`{"email":"oauth@example.com"}`),
	}
	require.NoError(t, idStore.Create(ctx, user))

	client, err := oaSvc.RegisterClient(ctx, oauth2.Client{
		ID:           "flutter-mobile",
		Name:         "Flutter Mobile App",
		Public:       true,
		RedirectURIs: []string{"myapp://auth/callback", "https://app.example.com/callback"},
		Scopes:       []string{"openid", "profile", "email", "offline_access"},
	})
	require.NoError(t, err)

	return ta, oaSvc, user, client
}

func TestPKCEFlowRefreshRotationAndReuseDetection(t *testing.T) {
	t.Parallel()
	ta, _, user, client := setupOAuth2TestApp(t)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy-12345"
	challenge := oauth2.ComputePKCEChallenge(verifier)

	authedUser := testkit.ForceAuthenticate(ta.Client(), user, nil)

	// 1. Plain PKCE method MUST be rejected!
	authedUser.Post(t, "/oauth2/authorize", map[string]any{
		"client_id":             client.ID,
		"redirect_uri":          "myapp://auth/callback",
		"response_type":         "code",
		"code_challenge":        challenge,
		"code_challenge_method": "plain",
	}).RequireStatus(t, http.StatusBadRequest)

	// 2. Unregistered redirect_uri MUST be rejected (open redirect defense)!
	authedUser.Post(t, "/oauth2/authorize", map[string]any{
		"client_id":             client.ID,
		"redirect_uri":          "https://evil.attacker.com/callback",
		"response_type":         "code",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	}).RequireStatus(t, http.StatusBadRequest)

	// 3. Valid PKCE S256 authorization code issuance.
	authOut, authResp := testkit.Post[oauth2.AuthorizeOutput](t, authedUser, "/oauth2/authorize", map[string]any{
		"client_id":             client.ID,
		"redirect_uri":          "myapp://auth/callback",
		"response_type":         "code",
		"scope":                 "openid profile offline_access",
		"state":                 "csrf-state-xyz",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	authResp.RequireStatus(t, http.StatusOK)
	require.NotEmpty(t, authOut.Code)
	assert.Equal(t, "csrf-state-xyz", authOut.State)

	// 4. Wrong code_verifier fails PKCE verification!
	ta.Client().Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     client.ID,
		"code":          authOut.Code,
		"redirect_uri":  "myapp://auth/callback",
		"code_verifier": "wrong-verifier-with-sufficient-length-0123456789abcdef",
	}).RequireStatus(t, http.StatusBadRequest)

	// 5. Exchange code using RFC 6749 form-urlencoded with valid code_verifier!
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", client.ID)
	form.Set("code", authOut.Code)
	form.Set("redirect_uri", "myapp://auth/callback")
	form.Set("code_verifier", verifier)

	tokRaw := ta.Client().
		WithHeader("Content-Type", "application/x-www-form-urlencoded").
		Post(t, "/oauth2/token", form.Encode())
	tokRaw.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "no-store", tokRaw.Header.Get("Cache-Control"))

	tok1 := testkit.Decode[oauth2.TokenOutput](t, tokRaw)
	require.NotEmpty(t, tok1.AccessToken)
	require.NotEmpty(t, tok1.RefreshToken)
	assert.Equal(t, "Bearer", tok1.TokenType)

	// Issued JWT access token authenticates against protected resource routes!
	ta.Client().WithBearerToken(tok1.AccessToken).Get(t, "/api/me").RequireStatus(t, http.StatusOK)

	// 6. Normal refresh token rotation issues tok2 (new refresh token & access token).
	tok2, rotResp := testkit.Post[oauth2.TokenOutput](t, ta.Client(), "/oauth2/token", map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     client.ID,
		"refresh_token": tok1.RefreshToken,
	})
	rotResp.RequireStatus(t, http.StatusOK)
	require.NotEmpty(t, tok2.AccessToken)
	require.NotEmpty(t, tok2.RefreshToken)
	assert.NotEqual(t, tok1.RefreshToken, tok2.RefreshToken)
	ta.Client().WithBearerToken(tok2.AccessToken).Get(t, "/api/me").RequireStatus(t, http.StatusOK)

	// 7. REUSE DETECTION SECURITY TEST:
	// Attacker replays the already-rotated tok1.RefreshToken!
	replayResp := ta.Client().Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     client.ID,
		"refresh_token": tok1.RefreshToken,
	})
	replayResp.RequireStatus(t, http.StatusBadRequest)
	assert.Contains(t, replayResp.Problem(t).Type, "invalid_grant")

	// The ENTIRE token family (including the legitimate tok2 refresh token AND
	// all issued access tokens in the family) MUST now be revoked!
	ta.Client().Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     client.ID,
		"refresh_token": tok2.RefreshToken,
	}).RequireStatus(t, http.StatusBadRequest)

	ta.Client().WithBearerToken(tok2.AccessToken).Get(t, "/api/me").RequireStatus(t, http.StatusUnauthorized)
	ta.Client().WithBearerToken(tok1.AccessToken).Get(t, "/api/me").RequireStatus(t, http.StatusUnauthorized)
}

func TestAuthCodeReplayRevocationAndTokenRevokeEndpoint(t *testing.T) {
	t.Parallel()
	ta, _, user, client := setupOAuth2TestApp(t)
	authedUser := testkit.ForceAuthenticate(ta.Client(), user, nil)

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789-ABCDEFGHIJKLMN"
	challenge := oauth2.ComputePKCEChallenge(verifier)

	// Auth code replay revokes the issued token family.
	authOut, resp := testkit.Post[oauth2.AuthorizeOutput](t, authedUser, "/oauth2/authorize", map[string]any{
		"client_id":             client.ID,
		"redirect_uri":          "https://app.example.com/callback",
		"response_type":         "code",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	resp.RequireStatus(t, http.StatusOK)

	tok, tokResp := testkit.Post[oauth2.TokenOutput](t, ta.Client(), "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     client.ID,
		"code":          authOut.Code,
		"redirect_uri":  "https://app.example.com/callback",
		"code_verifier": verifier,
	})
	tokResp.RequireStatus(t, http.StatusOK)
	ta.Client().WithBearerToken(tok.AccessToken).Get(t, "/api/me").RequireStatus(t, http.StatusOK)

	// Replaying the consumed auth code must fail AND revoke the previously issued tokens!
	ta.Client().Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     client.ID,
		"code":          authOut.Code,
		"redirect_uri":  "https://app.example.com/callback",
		"code_verifier": verifier,
	}).RequireStatus(t, http.StatusBadRequest)

	ta.Client().WithBearerToken(tok.AccessToken).Get(t, "/api/me").RequireStatus(t, http.StatusUnauthorized)

	// Explicit RFC 7009 revocation endpoint test.
	authOut2, resp2 := testkit.Post[oauth2.AuthorizeOutput](t, authedUser, "/oauth2/authorize", map[string]any{
		"client_id":             client.ID,
		"redirect_uri":          "https://app.example.com/callback",
		"response_type":         "code",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	resp2.RequireStatus(t, http.StatusOK)
	tok2, tokResp2 := testkit.Post[oauth2.TokenOutput](t, ta.Client(), "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     client.ID,
		"code":          authOut2.Code,
		"redirect_uri":  "https://app.example.com/callback",
		"code_verifier": verifier,
	})
	tokResp2.RequireStatus(t, http.StatusOK)

	ta.Client().Post(t, "/oauth2/revoke", map[string]any{
		"client_id": client.ID,
		"token":     tok2.RefreshToken,
	}).RequireStatus(t, http.StatusOK)

	// Both refresh and access tokens are now revoked.
	ta.Client().WithBearerToken(tok2.AccessToken).Get(t, "/api/me").RequireStatus(t, http.StatusUnauthorized)
	ta.Client().Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     client.ID,
		"refresh_token": tok2.RefreshToken,
	}).RequireStatus(t, http.StatusBadRequest)

	// Concurrent refresh race test: at most ONE concurrent refresh succeeds.
	authOut3, _ := testkit.Post[oauth2.AuthorizeOutput](t, authedUser, "/oauth2/authorize", map[string]any{
		"client_id":             client.ID,
		"redirect_uri":          "https://app.example.com/callback",
		"response_type":         "code",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	tok3, _ := testkit.Post[oauth2.TokenOutput](t, ta.Client(), "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     client.ID,
		"code":          authOut3.Code,
		"redirect_uri":  "https://app.example.com/callback",
		"code_verifier": verifier,
	})

	var okCount atomic.Int32
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			r := ta.Client().Post(t, "/oauth2/token", map[string]any{
				"grant_type":    "refresh_token",
				"client_id":     client.ID,
				"refresh_token": tok3.RefreshToken,
			})
			if r.StatusCode == http.StatusOK {
				okCount.Add(1)
			}
		})
	}
	wg.Wait()
	assert.LessOrEqual(t, okCount.Load(), int32(1), "at most one concurrent refresh may succeed")
}

func TestConfidentialClientBasicAuthAndScopeEscalationDefense(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	ta, oaSvc, user, _ := setupOAuth2TestApp(t)
	authedUser := testkit.ForceAuthenticate(ta.Client(), user, nil)

	confClient, err := oaSvc.RegisterClient(ctx, oauth2.Client{
		ID:           "backend-bff",
		Name:         "Confidential BFF",
		Public:       false,
		RedirectURIs: []string{"https://bff.example.com/cb"},
		Scopes:       []string{"openid", "profile", "admin"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, confClient.Secret)

	verifier := "confidential-client-pkce-verifier-with-plenty-of-entropy-987654"
	challenge := oauth2.ComputePKCEChallenge(verifier)

	authOut, authResp := testkit.Post[oauth2.AuthorizeOutput](t, authedUser, "/oauth2/authorize", map[string]any{
		"client_id":             confClient.ID,
		"redirect_uri":          "https://bff.example.com/cb",
		"response_type":         "code",
		"scope":                 "openid profile",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	})
	authResp.RequireStatus(t, http.StatusOK)

	// Missing or wrong client_secret rejected with 401.
	ta.Client().Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     confClient.ID,
		"code":          authOut.Code,
		"redirect_uri":  "https://bff.example.com/cb",
		"code_verifier": verifier,
	}).RequireStatus(t, http.StatusUnauthorized)

	badBasic := base64.StdEncoding.EncodeToString([]byte(confClient.ID + ":wrong-secret"))
	ta.Client().WithHeader("Authorization", "Basic "+badBasic).Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"code":          authOut.Code,
		"redirect_uri":  "https://bff.example.com/cb",
		"code_verifier": verifier,
	}).RequireStatus(t, http.StatusUnauthorized)

	// Valid HTTP Basic Auth succeeds!
	goodBasic := base64.StdEncoding.EncodeToString([]byte(confClient.ID + ":" + confClient.Secret))
	tok, tokResp := testkit.Post[oauth2.TokenOutput](t,
		ta.Client().WithHeader("Authorization", "Basic "+goodBasic),
		"/oauth2/token",
		map[string]any{
			"grant_type":    "authorization_code",
			"code":          authOut.Code,
			"redirect_uri":  "https://bff.example.com/cb",
			"code_verifier": verifier,
		},
	)
	tokResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "openid profile", tok.Scope)

	// Scope escalation on refresh ("admin" was NOT originally granted) MUST fail!
	ta.Client().WithHeader("Authorization", "Basic "+goodBasic).Post(t, "/oauth2/token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": tok.RefreshToken,
		"scope":         "openid admin",
	}).RequireStatus(t, http.StatusBadRequest)

	// Scope narrowing ("openid") succeeds!
	narrowed, narrowResp := testkit.Post[oauth2.TokenOutput](t,
		ta.Client().WithHeader("Authorization", "Basic "+goodBasic),
		"/oauth2/token",
		map[string]any{
			"grant_type":    "refresh_token",
			"refresh_token": tok.RefreshToken,
			"scope":         "openid",
		},
	)
	narrowResp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "openid", narrowed.Scope)
}
