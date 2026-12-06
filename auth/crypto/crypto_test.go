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

package crypto_test

import (
	"encoding/base64"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/auth/crypto"
)

func TestCiphersRoundTripTamperAndRotation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	k1, err := crypto.RandomBytes(crypto.KeySize)
	require.NoError(t, err)
	k2, err := crypto.RandomBytes(crypto.KeySize)
	require.NoError(t, err)

	factories := []struct {
		name string
		make func(crypto.KeyProvider) crypto.RotatableCipher
	}{
		{"XChaCha20Poly1305", func(kp crypto.KeyProvider) crypto.RotatableCipher { return crypto.NewXChaCha20Poly1305(kp) }},
		{"AES256GCM", func(kp crypto.KeyProvider) crypto.RotatableCipher { return crypto.NewAESGCM(kp) }},
	}

	for _, tc := range factories {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ring, err := crypto.NewKeyRing(k1)
			require.NoError(t, err)
			c := tc.make(ring)

			plaintext := []byte("top-secret-totp-seed-JBSWY3DPEHPK3PXP")
			aad := []byte("identity:user-42:totp")

			ct1, err := c.Encrypt(ctx, plaintext, aad)
			require.NoError(t, err)
			ct2, err := c.Encrypt(ctx, plaintext, aad)
			require.NoError(t, err)
			// Fresh random nonces produce distinct ciphertexts.
			assert.NotEqual(t, ct1, ct2)

			got, err := c.Decrypt(ctx, ct1, aad)
			require.NoError(t, err)
			assert.Equal(t, plaintext, got)

			// Wrong AAD must fail authentication.
			_, err = c.Decrypt(ctx, ct1, []byte("identity:other-user:totp"))
			assert.ErrorIs(t, err, crypto.ErrDecryptFailed)

			// Tampering any ciphertext byte must fail authentication.
			raw, err := base64.RawURLEncoding.DecodeString(ct1)
			require.NoError(t, err)
			raw[len(raw)-1] ^= 0xFF
			tampered := base64.RawURLEncoding.EncodeToString(raw)
			_, err = c.Decrypt(ctx, tampered, aad)
			assert.ErrorIs(t, err, crypto.ErrDecryptFailed)

			// Malformed inputs fail cleanly.
			_, err = c.Decrypt(ctx, "not-valid-b64!!!", aad)
			assert.ErrorIs(t, err, crypto.ErrMalformedCiphertext)
			_, err = c.Decrypt(ctx, base64.RawURLEncoding.EncodeToString([]byte("short")), aad)
			assert.ErrorIs(t, err, crypto.ErrMalformedCiphertext)

			// Rotate key ring: prepend k2 as new primary while keeping k1.
			require.NoError(t, ring.PrependKey(k2))

			// Ciphertext encrypted with k1 still decrypts cleanly.
			gotAfterRotate, err := c.Decrypt(ctx, ct1, aad)
			require.NoError(t, err)
			assert.Equal(t, plaintext, gotAfterRotate)

			// Rotate re-encrypts ct1 under k2.
			reencrypted, rotated, err := c.Rotate(ctx, ct1, aad)
			require.NoError(t, err)
			assert.True(t, rotated)
			assert.NotEqual(t, ct1, reencrypted)

			// Rotating an already-primary ciphertext is a no-op.
			same, rotatedAgain, err := c.Rotate(ctx, reencrypted, aad)
			require.NoError(t, err)
			assert.False(t, rotatedAgain)
			assert.Equal(t, reencrypted, same)

			// Dropping k1 leaves reencrypted readable while ct1 is no longer decryptable.
			k2OnlyRing, err := crypto.NewKeyRing(k2)
			require.NoError(t, err)
			c2Only := tc.make(k2OnlyRing)

			gotK2Only, err := c2Only.Decrypt(ctx, reencrypted, aad)
			require.NoError(t, err)
			assert.Equal(t, plaintext, gotK2Only)
			_, err = c2Only.Decrypt(ctx, ct1, aad)
			assert.ErrorIs(t, err, crypto.ErrDecryptFailed)

			// Concurrent Encrypt/Decrypt under -race.
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					out, err := c.Encrypt(ctx, plaintext, aad)
					if assert.NoError(t, err) {
						dec, err := c.Decrypt(ctx, out, aad)
						assert.NoError(t, err)
						assert.Equal(t, plaintext, dec)
					}
				})
			}
			wg.Wait()
		})
	}
}

func TestKeyRingValidationAndHelpers(t *testing.T) {
	t.Parallel()

	_, err := crypto.NewKeyRing()
	assert.ErrorIs(t, err, crypto.ErrNoKeys)

	_, err = crypto.NewKeyRing([]byte("too-short"))
	assert.ErrorIs(t, err, crypto.ErrInvalidKeyLength)

	kA, err := crypto.DeriveKey([]byte("master-secret-key"), []byte("salt"), []byte("jwk"))
	require.NoError(t, err)
	assert.Len(t, kA, crypto.KeySize)

	kB, err := crypto.DeriveKey([]byte("master-secret-key"), []byte("salt"), []byte("totp"))
	require.NoError(t, err)
	assert.NotEqual(t, kA, kB, "distinct HKDF info must derive distinct keys")

	tok1, err := crypto.RandomToken(32)
	require.NoError(t, err)
	tok2, err := crypto.RandomToken(32)
	require.NoError(t, err)
	assert.NotEqual(t, tok1, tok2)
	assert.Len(t, crypto.SHA256Hex(tok1), 64)
}
