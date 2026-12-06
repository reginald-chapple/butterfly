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

package jwk_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/jwk"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/testkit"
)

func setupJWKStore(t *testing.T) (*jwk.Store, *db.DB) {
	t.Helper()
	ctx := t.Context()

	database, err := db.OpenMemory(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(jwk.Migration()))
	_, err = migrate.NewRunner(database, reg).Up(ctx)
	require.NoError(t, err)

	key, err := authcrypto.RandomBytes(authcrypto.KeySize)
	require.NoError(t, err)
	ring, err := authcrypto.NewKeyRing(key)
	require.NoError(t, err)
	cipher := authcrypto.NewXChaCha20Poly1305(ring)

	store, err := jwk.NewStore(database, cipher)
	require.NoError(t, err)
	return store, database
}

func TestAlgorithmsSignVerifyAndEncryptedPersistence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	for _, alg := range []jwk.Algorithm{jwk.AlgEdDSA, jwk.AlgES256, jwk.AlgRS256} {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			store, database := setupJWKStore(t)

			k, err := store.EnsureActiveKey(ctx, "auth", alg)
			require.NoError(t, err)
			assert.Equal(t, alg, k.Algorithm)
			assert.Equal(t, jwk.StatusActive, k.Status)

			// Calling EnsureActiveKey again returns the same active key idempotently.
			kAgain, err := store.EnsureActiveKey(ctx, "auth", alg)
			require.NoError(t, err)
			assert.Equal(t, k.ID, kAgain.ID)

			// Verify raw private key is encrypted in DB (not plaintext PKCS#8).
			var encPriv string
			require.NoError(t, database.QueryRowContext(ctx,
				`SELECT encrypted_private_key FROM auth_jwks WHERE set_name = ? AND kid = ?`,
				"auth", k.ID,
			).Scan(&encPriv))
			rawDER, err := jwk.MarshalPrivateKeyPKCS8(k.Private)
			require.NoError(t, err)
			assert.NotContains(t, encPriv, base64.StdEncoding.EncodeToString(rawDER))

			now := time.Now().UTC()
			token, err := store.SignJWT(ctx, "auth", jwk.MapClaims{
				"iss": "https://butterfly.test",
				"sub": "user-123",
				"aud": []string{"flutter-app"},
				"iat": now.Unix(),
				"nbf": now.Unix(),
				"exp": now.Add(15 * time.Minute).Unix(),
			})
			require.NoError(t, err)

			claims, err := store.VerifyJWT(ctx, "auth", token, jwk.VerifyOptions{
				Issuer:   "https://butterfly.test",
				Audience: "flutter-app",
			})
			require.NoError(t, err)
			assert.Equal(t, "user-123", claims.String("sub"))
		})
	}
}

func TestKeyRotationAndWellKnownEndpoint(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	ta := testkit.NewTestApp(t, testkit.WithMigrations(jwk.Migration()))

	encKey, err := authcrypto.RandomBytes(authcrypto.KeySize)
	require.NoError(t, err)
	ring, err := authcrypto.NewKeyRing(encKey)
	require.NoError(t, err)
	store, err := jwk.NewStore(ta.DB(), authcrypto.NewXChaCha20Poly1305(ring))
	require.NoError(t, err)
	require.NoError(t, jwk.RegisterRoutes(ta.Router(), store, jwk.DefaultSetName))

	k1, err := store.EnsureActiveKey(ctx, jwk.DefaultSetName, jwk.AlgEdDSA)
	require.NoError(t, err)

	now := time.Now().UTC()
	tok1, err := store.SignJWT(ctx, jwk.DefaultSetName, jwk.MapClaims{
		"sub": "alice",
		"exp": now.Add(10 * time.Minute).Unix(),
	})
	require.NoError(t, err)

	// Rotate to a new key (ES256 to prove cross-algorithm rotation too).
	k2, err := store.RotateKey(ctx, jwk.DefaultSetName, jwk.AlgES256)
	require.NoError(t, err)
	assert.NotEqual(t, k1.ID, k2.ID)

	tok2, err := store.SignJWT(ctx, jwk.DefaultSetName, jwk.MapClaims{
		"sub": "bob",
		"exp": now.Add(10 * time.Minute).Unix(),
	})
	require.NoError(t, err)

	// Both old and new tokens verify via JWKS!
	claims1, err := store.VerifyJWT(ctx, jwk.DefaultSetName, tok1, jwk.VerifyOptions{})
	require.NoError(t, err)
	assert.Equal(t, "alice", claims1.String("sub"))

	claims2, err := store.VerifyJWT(ctx, jwk.DefaultSetName, tok2, jwk.VerifyOptions{})
	require.NoError(t, err)
	assert.Equal(t, "bob", claims2.String("sub"))

	// Public /.well-known/jwks.json exposes both public keys and zero private fields.
	jwksResp, rawResp := testkit.Get[jwk.PublicJWKS](t, ta.Client(), jwk.WellKnownJWKSPath)
	rawResp.RequireStatus(t, http.StatusOK)
	assert.Contains(t, rawResp.Header.Get("Cache-Control"), "max-age=300")
	require.Len(t, jwksResp.Keys, 2)
	assert.Equal(t, k2.ID, jwksResp.Keys[0].Kid)
	assert.Equal(t, k1.ID, jwksResp.Keys[1].Kid)
	assert.NotContains(t, rawResp.String(), `"d":`, "private key parameter must never be exposed in JWKS")

	// Pruning retired keys invalidates old tokens.
	pruned, err := store.PruneRetired(ctx, jwk.DefaultSetName, time.Now().UTC().Add(time.Minute))
	require.NoError(t, err)
	assert.Equal(t, int64(1), pruned)

	_, err = store.VerifyJWT(ctx, jwk.DefaultSetName, tok1, jwk.VerifyOptions{})
	assert.ErrorIs(t, err, jwk.ErrKeyNotFound)
	_, err = store.VerifyJWT(ctx, jwk.DefaultSetName, tok2, jwk.VerifyOptions{})
	require.NoError(t, err)
}

func TestJWTSecurityDefenses(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	store, _ := setupJWKStore(t)
	k, err := store.EnsureActiveKey(ctx, jwk.DefaultSetName, jwk.AlgEdDSA)
	require.NoError(t, err)

	now := time.Now().UTC()
	validToken, err := store.SignJWT(ctx, jwk.DefaultSetName, jwk.MapClaims{
		"iss": "https://issuer.test",
		"sub": "u1",
		"aud": "api",
		"exp": now.Add(5 * time.Minute).Unix(),
		"nbf": now.Unix(),
	})
	require.NoError(t, err)

	jwks, err := store.PublicJWKS(ctx, jwk.DefaultSetName)
	require.NoError(t, err)

	// 1. alg=none attack MUST be rejected.
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","exp":9999999999}`))
	_, err = jwk.VerifyJWTWithJWKS(noneHdr+"."+payload+".sig", jwks, jwk.VerifyOptions{})
	assert.ErrorIs(t, err, jwk.ErrAlgorithmNotAllowed)

	// 2. Algorithm confusion (HS256) MUST be rejected.
	hsHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"` + k.ID + `"}`))
	_, err = jwk.VerifyJWTWithJWKS(hsHdr+"."+payload+".fakesig", jwks, jwk.VerifyOptions{})
	assert.ErrorIs(t, err, jwk.ErrAlgorithmNotAllowed)

	// 3. Embedded JWK / JKU / X5U header injection MUST be rejected.
	for _, field := range []string{"jwk", "jku", "x5u", "x5c"} {
		hdrMap := map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": k.ID, field: "https://evil.test/jwks.json"}
		hdrJSON, _ := json.Marshal(hdrMap)
		hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
		_, err = jwk.VerifyJWTWithJWKS(hdrB64+"."+payload+".fakesig", jwks, jwk.VerifyOptions{})
		assert.ErrorIs(t, err, jwk.ErrHeaderInjection, "field %s should trigger ErrHeaderInjection", field)
	}

	// 4. Tampered payload MUST fail signature check.
	parts := strings.Split(validToken, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://issuer.test","sub":"admin","aud":"api","exp":9999999999}`))
	_, err = jwk.VerifyJWTWithJWKS(parts[0]+"."+tamperedPayload+"."+parts[2], jwks, jwk.VerifyOptions{})
	assert.ErrorIs(t, err, jwk.ErrInvalidSignature)

	// 5. Expired token MUST fail.
	expiredToken, err := store.SignJWT(ctx, jwk.DefaultSetName, jwk.MapClaims{
		"sub": "u1",
		"exp": now.Add(-5 * time.Minute).Unix(),
	})
	require.NoError(t, err)
	_, err = jwk.VerifyJWTWithJWKS(expiredToken, jwks, jwk.VerifyOptions{})
	assert.ErrorIs(t, err, jwk.ErrTokenExpired)

	// 6. Not-yet-valid token MUST fail.
	futureToken, err := store.SignJWT(ctx, jwk.DefaultSetName, jwk.MapClaims{
		"sub": "u1",
		"nbf": now.Add(5 * time.Minute).Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	})
	require.NoError(t, err)
	_, err = jwk.VerifyJWTWithJWKS(futureToken, jwks, jwk.VerifyOptions{})
	assert.ErrorIs(t, err, jwk.ErrTokenNotYetValid)

	// 7. Issuer / audience mismatch MUST fail.
	_, err = jwk.VerifyJWTWithJWKS(validToken, jwks, jwk.VerifyOptions{Issuer: "https://wrong.test"})
	assert.ErrorIs(t, err, jwk.ErrInvalidClaims)
	_, err = jwk.VerifyJWTWithJWKS(validToken, jwks, jwk.VerifyOptions{Audience: "other-aud"})
	assert.ErrorIs(t, err, jwk.ErrInvalidClaims)

	// 8. Concurrent verification under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := store.VerifyJWT(ctx, jwk.DefaultSetName, validToken, jwk.VerifyOptions{
				Issuer:   "https://issuer.test",
				Audience: "api",
			})
			assert.NoError(t, err)
		})
	}
	wg.Wait()
}
