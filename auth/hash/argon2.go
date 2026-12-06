// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos), Copyright © Ory Corp.
// Modifications: Adapted to Butterfly's typed Argon2Config, PHC parser,
// constant-time verification, and NeedsRehash detection without external OTel deps.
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

package hash

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2Config controls Argon2id work factors.
type Argon2Config struct {
	// Memory is the memory cost in KiB (e.g. 64*1024 = 64 MiB).
	Memory uint32
	// Iterations is the time cost (number of passes over memory).
	Iterations uint32
	// Parallelism is the number of threads/lanes.
	Parallelism uint8
	// SaltLength is the random salt length in bytes (minimum 8, recommended 16).
	SaltLength uint32
	// KeyLength is the derived key length in bytes (minimum 16, recommended 32).
	KeyLength uint32
}

// DefaultArgon2Config returns OWASP-recommended production Argon2id parameters
// (64 MiB memory, 3 iterations, 2 threads, 16-byte salt, 32-byte key).
func DefaultArgon2Config() Argon2Config {
	return Argon2Config{
		Memory:      64 * 1024, // 64 MiB
		Iterations:  3,
		Parallelism: 2,
		SaltLength:  16,
		KeyLength:   32,
	}
}

// TestArgon2Config returns low-cost Argon2id parameters suitable ONLY for
// unit and integration tests so test suites finish in milliseconds.
func TestArgon2Config() Argon2Config {
	return Argon2Config{
		Memory:      4 * 1024, // 4 MiB
		Iterations:  1,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
}

// Validate checks that cfg parameters are safe and usable by argon2.IDKey.
func (c Argon2Config) Validate() error {
	if c.Memory < 1024 {
		return fmt.Errorf("%w: argon2 memory must be at least 1024 KiB", ErrInvalidConfig)
	}
	if c.Iterations < 1 {
		return fmt.Errorf("%w: argon2 iterations must be >= 1", ErrInvalidConfig)
	}
	if c.Parallelism < 1 {
		return fmt.Errorf("%w: argon2 parallelism must be >= 1", ErrInvalidConfig)
	}
	if c.SaltLength < 8 {
		return fmt.Errorf("%w: argon2 salt length must be >= 8 bytes", ErrInvalidConfig)
	}
	if c.KeyLength < 16 {
		return fmt.Errorf("%w: argon2 key length must be >= 16 bytes", ErrInvalidConfig)
	}
	return nil
}

// Argon2 hashes and verifies passwords using Argon2id encoded in PHC string format.
type Argon2 struct {
	cfg Argon2Config
}

var _ Hasher = (*Argon2)(nil)

// NewArgon2 validates cfg and returns an Argon2id Hasher.
func NewArgon2(cfg Argon2Config) (*Argon2, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Argon2{cfg: cfg}, nil
}

// Config returns the active Argon2id work factors.
func (h *Argon2) Config() Argon2Config {
	return h.cfg
}

// Generate derives an Argon2id PHC hash string from password.
func (h *Argon2) Generate(ctx context.Context, password []byte) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	salt := make([]byte, h.cfg.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating argon2 salt: %w", err)
	}

	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	derived := argon2.IDKey(password, salt, h.cfg.Iterations, h.cfg.Memory, h.cfg.Parallelism, h.cfg.KeyLength)

	var b bytes.Buffer
	_, _ = fmt.Fprintf(
		&b,
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		h.cfg.Memory,
		h.cfg.Iterations,
		h.cfg.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(derived),
	)
	return b.Bytes(), nil
}

// Compare verifies password against encodedHash using constant-time comparison.
func (h *Argon2) Compare(ctx context.Context, password, encodedHash []byte) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return compareArgon2id(password, encodedHash)
}

// NeedsRehash returns true if encodedHash is not a valid Argon2id hash or if
// any stored parameter (version, memory, iterations, parallelism, salt length,
// or key length) differs from h.cfg.
func (h *Argon2) NeedsRehash(encodedHash []byte) bool {
	parsed, err := parseArgon2idHash(encodedHash)
	if err != nil {
		return true
	}
	return parsed.version != argon2.Version ||
		parsed.memory != h.cfg.Memory ||
		parsed.iterations != h.cfg.Iterations ||
		parsed.parallelism != h.cfg.Parallelism ||
		uint32(len(parsed.salt)) != h.cfg.SaltLength ||
		uint32(len(parsed.key)) != h.cfg.KeyLength
}

// Understands reports whether encodedHash is an Argon2id PHC string.
func (h *Argon2) Understands(encodedHash []byte) bool {
	return IsArgon2idHash(encodedHash)
}

type parsedArgon2id struct {
	version     int
	memory      uint32
	iterations  uint32
	parallelism uint8
	salt        []byte
	key         []byte
}

func compareArgon2id(password, encodedHash []byte) error {
	parsed, err := parseArgon2idHash(encodedHash)
	if err != nil {
		return err
	}
	derived := argon2.IDKey(
		password,
		parsed.salt,
		parsed.iterations,
		parsed.memory,
		parsed.parallelism,
		uint32(len(parsed.key)),
	)
	if subtle.ConstantTimeCompare(derived, parsed.key) != 1 {
		return ErrMismatchedHashAndPassword
	}
	return nil
}

func parseArgon2idHash(encodedHash []byte) (*parsedArgon2id, error) {
	parts := strings.Split(string(encodedHash), "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, ErrInvalidHash
	}

	var version int
	if n, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || n != 1 {
		return nil, ErrInvalidHash
	}
	if version != argon2.Version {
		return nil, ErrIncompatibleVersion
	}

	var memory, iterations uint32
	var parallelism uint8
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil || n != 3 {
		return nil, ErrInvalidHash
	}
	if memory == 0 || iterations == 0 || parallelism == 0 {
		return nil, ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return nil, ErrInvalidHash
	}

	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) == 0 {
		return nil, ErrInvalidHash
	}

	return &parsedArgon2id{
		version:     version,
		memory:      memory,
		iterations:  iterations,
		parallelism: parallelism,
		salt:        salt,
		key:         key,
	}, nil
}
