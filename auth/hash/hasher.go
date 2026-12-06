// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos), Copyright © Ory Corp.
// Modifications: Simplified for Butterfly with unified Hasher interface,
// constant-time verification, rehash detection, and MultiHasher migration support.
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

// Package hash provides secure password hashing (Argon2id default and Bcrypt)
// with constant-time comparison and automatic rehash-needed detection.
package hash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

// Sentinel errors returned by password hashers and comparators.
var (
	ErrInvalidHash               = errors.New("encoded password hash has invalid format")
	ErrIncompatibleVersion       = errors.New("incompatible password hash version")
	ErrMismatchedHashAndPassword = errors.New("password does not match hash")
	ErrUnsupportedHash           = errors.New("unsupported password hash algorithm")
	ErrPasswordTooLong           = errors.New("password exceeds maximum allowed length")
	ErrInvalidConfig             = errors.New("invalid hasher configuration")
)

// Hasher generates, verifies, and checks upgrade eligibility for password hashes.
type Hasher interface {
	// Generate derives an encoded password hash from password.
	Generate(ctx context.Context, password []byte) ([]byte, error)
	// Compare checks password against hash in constant time, returning
	// ErrMismatchedHashAndPassword if they do not match.
	Compare(ctx context.Context, password, hash []byte) error
	// NeedsRehash reports whether hash should be regenerated using the hasher's
	// current algorithm and cost parameters.
	NeedsRehash(hash []byte) bool
	// Understands reports whether this hasher recognizes the encoded hash format.
	Understands(hash []byte) bool
}

// Compare verifies password against hash by dispatching on the encoded hash
// prefix ($argon2id$ or bcrypt $2a$/$2b$/$2y$). Comparison always runs in
// constant time.
func Compare(ctx context.Context, password, encodedHash []byte) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	switch {
	case IsArgon2idHash(encodedHash):
		return compareArgon2id(password, encodedHash)
	case IsBcryptHash(encodedHash):
		return compareBcrypt(password, encodedHash)
	default:
		return ErrUnsupportedHash
	}
}

// IsArgon2idHash reports whether encodedHash uses the PHC Argon2id prefix.
func IsArgon2idHash(encodedHash []byte) bool {
	return bytes.HasPrefix(encodedHash, []byte("$argon2id$"))
}

// IsBcryptHash reports whether encodedHash uses a standard bcrypt prefix.
func IsBcryptHash(encodedHash []byte) bool {
	return bytes.HasPrefix(encodedHash, []byte("$2a$")) ||
		bytes.HasPrefix(encodedHash, []byte("$2b$")) ||
		bytes.HasPrefix(encodedHash, []byte("$2y$"))
}

// MultiHasher generates new hashes with a primary Hasher (Argon2id by default)
// while verifying legacy hashes with fallback hashers so passwords can be
// upgraded transparently on login via NeedsRehash.
type MultiHasher struct {
	primary   Hasher
	fallbacks []Hasher
}

// NewMultiHasher creates a MultiHasher using primary for Generate and checking
// primary followed by fallbacks for Compare.
func NewMultiHasher(primary Hasher, fallbacks ...Hasher) (*MultiHasher, error) {
	if primary == nil {
		return nil, fmt.Errorf("%w: primary hasher must not be nil", ErrInvalidConfig)
	}
	clean := make([]Hasher, 0, len(fallbacks))
	for _, fb := range fallbacks {
		if fb != nil {
			clean = append(clean, fb)
		}
	}
	return &MultiHasher{
		primary:   primary,
		fallbacks: clean,
	}, nil
}

// DefaultHasher returns a MultiHasher using Argon2id with OWASP-recommended
// parameters as primary and Bcrypt as a verification fallback.
func DefaultHasher() *MultiHasher {
	primary, err := NewArgon2(DefaultArgon2Config())
	if err != nil {
		panic(fmt.Sprintf("butterfly/auth/hash: invalid default argon2 config: %v", err))
	}
	fallback, err := NewBcrypt(DefaultBcryptConfig())
	if err != nil {
		panic(fmt.Sprintf("butterfly/auth/hash: invalid default bcrypt config: %v", err))
	}
	return &MultiHasher{
		primary:   primary,
		fallbacks: []Hasher{fallback},
	}
}

// Generate delegates hash generation to the primary hasher.
func (m *MultiHasher) Generate(ctx context.Context, password []byte) ([]byte, error) {
	return m.primary.Generate(ctx, password)
}

// Compare verifies password against encodedHash using the first hasher that
// understands encodedHash.
func (m *MultiHasher) Compare(ctx context.Context, password, encodedHash []byte) error {
	if m.primary.Understands(encodedHash) {
		return m.primary.Compare(ctx, password, encodedHash)
	}
	for _, fb := range m.fallbacks {
		if fb.Understands(encodedHash) {
			return fb.Compare(ctx, password, encodedHash)
		}
	}
	return ErrUnsupportedHash
}

// NeedsRehash reports true whenever encodedHash is not understood by the
// primary hasher or does not match the primary hasher's configured parameters.
func (m *MultiHasher) NeedsRehash(encodedHash []byte) bool {
	if !m.primary.Understands(encodedHash) {
		return true
	}
	return m.primary.NeedsRehash(encodedHash)
}

// Understands reports whether the primary or any fallback hasher recognizes encodedHash.
func (m *MultiHasher) Understands(encodedHash []byte) bool {
	if m.primary.Understands(encodedHash) {
		return true
	}
	for _, fb := range m.fallbacks {
		if fb.Understands(encodedHash) {
			return true
		}
	}
	return false
}
