// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra and Ory Kratos
// (https://github.com/ory/hydra, https://github.com/ory/kratos), Copyright © Ory Corp.
// Modifications: Unified AEAD Cipher and rotatable KeyProvider interfaces,
// HKDF-SHA256 key derivation, and high-entropy opaque token helpers for Butterfly.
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

// Package crypto provides authenticated encryption at rest (XChaCha20-Poly1305
// and AES-256-GCM) with zero-downtime key rotation, HKDF key derivation, and
// cryptographically random token utilities.
package crypto

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// KeySize is the required symmetric key length in bytes (256 bits) for both
// XChaCha20-Poly1305 and AES-256-GCM.
const KeySize = 32

// Sentinel errors returned by AEAD ciphers and key providers.
var (
	ErrNoKeys              = errors.New("at least one 32-byte encryption key is required")
	ErrInvalidKeyLength    = errors.New("encryption key must be exactly 32 bytes")
	ErrMalformedCiphertext = errors.New("malformed ciphertext")
	ErrDecryptFailed       = errors.New("decryption failed: authentication tag or key mismatch")
	ErrPlaintextTooLarge   = errors.New("plaintext exceeds maximum encryptable size")
)

// Cipher performs authenticated encryption with associated data (AEAD).
type Cipher interface {
	// Encrypt seals plaintext with a fresh random nonce and optional associated
	// data aad, returning a URL-safe base64-encoded ciphertext string.
	Encrypt(ctx context.Context, plaintext, aad []byte) (string, error)
	// Decrypt authenticates and decrypts ciphertext using the active or any
	// rotated decryption key.
	Decrypt(ctx context.Context, ciphertext string, aad []byte) ([]byte, error)
}

// RotatableCipher extends Cipher with re-encryption detection for key rotation.
type RotatableCipher interface {
	Cipher
	// Rotate decrypts ciphertext and, if it was encrypted with a retired key,
	// re-encrypts it under the current primary key and returns rotated=true.
	Rotate(ctx context.Context, ciphertext string, aad []byte) (updated string, rotated bool, err error)
}

// KeyProvider supplies symmetric 32-byte encryption keys ordered newest-first.
// Index 0 is used for all new encryptions; indices 0..N-1 are tried during decryption.
type KeyProvider interface {
	EncryptionKeys(ctx context.Context) ([][]byte, error)
}

// StaticKeyRing holds an immutable-by-copy ordered ring of 32-byte keys with
// thread-safe rotation support.
type StaticKeyRing struct {
	mu   sync.RWMutex
	keys [][]byte
}

var _ KeyProvider = (*StaticKeyRing)(nil)

// NewKeyRing validates keys (each must be 32 bytes) and constructs a StaticKeyRing.
func NewKeyRing(keys ...[]byte) (*StaticKeyRing, error) {
	if len(keys) == 0 {
		return nil, ErrNoKeys
	}
	copied := make([][]byte, len(keys))
	for i, k := range keys {
		if len(k) != KeySize {
			return nil, fmt.Errorf("%w: key[%d] has %d bytes", ErrInvalidKeyLength, i, len(k))
		}
		copied[i] = slices.Clone(k)
	}
	return &StaticKeyRing{keys: copied}, nil
}

// EncryptionKeys returns a defensive snapshot of all keys (newest first).
func (r *StaticKeyRing) EncryptionKeys(_ context.Context) ([][]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.keys) == 0 {
		return nil, ErrNoKeys
	}
	out := make([][]byte, len(r.keys))
	for i, k := range r.keys {
		out[i] = slices.Clone(k)
	}
	return out, nil
}

// PrependKey promotes newPrimary to index 0 so future Encrypt calls use it while
// keeping previous keys available for Decrypt.
func (r *StaticKeyRing) PrependKey(newPrimary []byte) error {
	if len(newPrimary) != KeySize {
		return fmt.Errorf("%w: got %d bytes", ErrInvalidKeyLength, len(newPrimary))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	updated := make([][]byte, 0, len(r.keys)+1)
	updated = append(updated, slices.Clone(newPrimary))
	updated = append(updated, r.keys...)
	r.keys = updated
	return nil
}

// DeriveKey derives a 32-byte domain-separated encryption key from secret using
// HKDF-SHA256 (RFC 5869).
func DeriveKey(secret []byte, salt, info []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, ErrNoKeys
	}
	return hkdf.Key(sha256.New, secret, salt, string(info), KeySize)
}

// RandomBytes fills a slice of n bytes using crypto/rand.
func RandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, fmt.Errorf("random byte length must be > 0, got %d", n)
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("reading cryptographic randomness: %w", err)
	}
	return buf, nil
}

// RandomToken returns a URL-safe unpadded base64 token containing nBytes of
// cryptographic entropy (default recommendation: 32 bytes = 256 bits).
func RandomToken(nBytes int) (string, error) {
	b, err := RandomBytes(nBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of s.
// Used for storing opaque session, flow, and refresh tokens hashed at rest.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func primaryKey(ctx context.Context, provider KeyProvider) ([]byte, error) {
	if provider == nil {
		return nil, ErrNoKeys
	}
	keys, err := provider.EncryptionKeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, ErrNoKeys
	}
	if len(keys[0]) != KeySize {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidKeyLength, len(keys[0]))
	}
	return keys[0], nil
}

func allKeys(ctx context.Context, provider KeyProvider) ([][]byte, error) {
	if provider == nil {
		return nil, ErrNoKeys
	}
	keys, err := provider.EncryptionKeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, ErrNoKeys
	}
	return keys, nil
}
