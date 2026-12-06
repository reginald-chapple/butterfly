// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra
// (https://github.com/ory/hydra/aead), Copyright © Ory Corp.
// Modifications: Adapted to Butterfly's KeyProvider and RotatableCipher interfaces,
// with defensive length checks, raw URL-safe encoding, and zero external error deps.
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
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

// XChaCha20Poly1305 implements authenticated encryption with 192-bit random
// nonces and multi-key rotation support.
type XChaCha20Poly1305 struct {
	keys KeyProvider
}

var _ RotatableCipher = (*XChaCha20Poly1305)(nil)

// NewXChaCha20Poly1305 constructs an XChaCha20-Poly1305 AEAD cipher backed by keys.
func NewXChaCha20Poly1305(keys KeyProvider) *XChaCha20Poly1305 {
	return &XChaCha20Poly1305{keys: keys}
}

// Encrypt seals plaintext under the primary key using a fresh 24-byte CSPRNG nonce.
func (x *XChaCha20Poly1305) Encrypt(ctx context.Context, plaintext, aad []byte) (string, error) {
	key, err := primaryKey(ctx, x.keys)
	if err != nil {
		return "", err
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", fmt.Errorf("initializing xchacha20poly1305: %w", err)
	}

	if len(plaintext) > math.MaxInt-aead.NonceSize()-aead.Overhead() {
		return "", ErrPlaintextTooLarge
	}

	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generating xchacha20 nonce: %w", err)
	}

	sealed := aead.Seal(nonce, nonce, plaintext, aad)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Decrypt authenticates and decrypts ciphertext, trying all keys in order.
func (x *XChaCha20Poly1305) Decrypt(ctx context.Context, ciphertext string, aad []byte) ([]byte, error) {
	plaintext, _, err := x.decryptWithIndex(ctx, ciphertext, aad)
	return plaintext, err
}

// Rotate re-encrypts ciphertext under the primary key if it was encrypted using
// an older key in the key ring.
func (x *XChaCha20Poly1305) Rotate(ctx context.Context, ciphertext string, aad []byte) (string, bool, error) {
	plaintext, idx, err := x.decryptWithIndex(ctx, ciphertext, aad)
	if err != nil {
		return "", false, err
	}
	if idx == 0 {
		return ciphertext, false, nil
	}
	reencrypted, err := x.Encrypt(ctx, plaintext, aad)
	if err != nil {
		return "", false, err
	}
	return reencrypted, true, nil
}

func (x *XChaCha20Poly1305) decryptWithIndex(ctx context.Context, ciphertext string, aad []byte) ([]byte, int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ciphertext)
	if err != nil {
		return nil, -1, fmt.Errorf("%w: invalid base64", ErrMalformedCiphertext)
	}
	if len(raw) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, -1, fmt.Errorf("%w: ciphertext too short", ErrMalformedCiphertext)
	}

	nonce := raw[:chacha20poly1305.NonceSizeX]
	body := raw[chacha20poly1305.NonceSizeX:]

	keys, err := allKeys(ctx, x.keys)
	if err != nil {
		return nil, -1, err
	}

	for i, key := range keys {
		if len(key) != KeySize {
			continue
		}
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			continue
		}
		plaintext, err := aead.Open(nil, nonce, body, aad)
		if err == nil {
			return plaintext, i, nil
		}
	}
	return nil, -1, ErrDecryptFailed
}
