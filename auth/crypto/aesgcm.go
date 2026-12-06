// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra and Ory Kratos
// (https://github.com/ory/hydra/aead, https://github.com/ory/kratos/cipher),
// Copyright © Ory Corp.
// Modifications: Adapted to Butterfly's KeyProvider and RotatableCipher interfaces,
// with FIPS 197 AES-256-GCM, 96-bit CSPRNG nonces, and multi-key rotation.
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

package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math"
)

// AESGCM implements FIPS 197 AES-256-GCM authenticated encryption with 96-bit
// CSPRNG nonces and multi-key rotation support.
type AESGCM struct {
	keys KeyProvider
}

var _ RotatableCipher = (*AESGCM)(nil)

// NewAESGCM constructs an AES-256-GCM AEAD cipher backed by keys.
func NewAESGCM(keys KeyProvider) *AESGCM {
	return &AESGCM{keys: keys}
}

// Encrypt seals plaintext under the primary 32-byte key with a fresh 12-byte
// CSPRNG nonce. Output format before base64url encoding is nonce || ciphertext || tag.
func (c *AESGCM) Encrypt(ctx context.Context, plaintext, aad []byte) (string, error) {
	key, err := primaryKey(ctx, c.keys)
	if err != nil {
		return "", err
	}

	gcm, err := newAESGCM(key)
	if err != nil {
		return "", err
	}

	if len(plaintext) > math.MaxInt-gcm.NonceSize()-gcm.Overhead() {
		return "", ErrPlaintextTooLarge
	}

	nonce := make([]byte, gcm.NonceSize(), gcm.NonceSize()+len(plaintext)+gcm.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generating aes-gcm nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Decrypt authenticates and decrypts ciphertext, trying all keys in order.
func (c *AESGCM) Decrypt(ctx context.Context, ciphertext string, aad []byte) ([]byte, error) {
	plaintext, _, err := c.decryptWithIndex(ctx, ciphertext, aad)
	return plaintext, err
}

// Rotate re-encrypts ciphertext under the primary key if it was encrypted using
// an older key in the key ring.
func (c *AESGCM) Rotate(ctx context.Context, ciphertext string, aad []byte) (string, bool, error) {
	plaintext, idx, err := c.decryptWithIndex(ctx, ciphertext, aad)
	if err != nil {
		return "", false, err
	}
	if idx == 0 {
		return ciphertext, false, nil
	}
	reencrypted, err := c.Encrypt(ctx, plaintext, aad)
	if err != nil {
		return "", false, err
	}
	return reencrypted, true, nil
}

func (c *AESGCM) decryptWithIndex(ctx context.Context, ciphertext string, aad []byte) ([]byte, int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ciphertext)
	if err != nil {
		return nil, -1, fmt.Errorf("%w: invalid base64", ErrMalformedCiphertext)
	}

	keys, err := allKeys(ctx, c.keys)
	if err != nil {
		return nil, -1, err
	}

	for i, key := range keys {
		if len(key) != KeySize {
			continue
		}
		gcm, err := newAESGCM(key)
		if err != nil {
			continue
		}
		if len(raw) < gcm.NonceSize()+gcm.Overhead() {
			return nil, -1, fmt.Errorf("%w: ciphertext too short", ErrMalformedCiphertext)
		}
		plaintext, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], aad)
		if err == nil {
			return plaintext, i, nil
		}
	}
	return nil, -1, ErrDecryptFailed
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initializing aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initializing aes-gcm: %w", err)
	}
	return gcm, nil
}
