// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos), Copyright © Ory Corp.
// Modifications: Adapted to Butterfly's Hasher interface with 72-byte length
// enforcement, constant-time comparison, and NeedsRehash cost inspection.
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
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

// MaxBcryptPasswordBytes is the maximum byte length accepted by bcrypt without
// silent truncation (OpenBSD bcrypt specification).
const MaxBcryptPasswordBytes = 72

// BcryptConfig controls the bcrypt cost factor.
type BcryptConfig struct {
	Cost int
}

// DefaultBcryptConfig returns a secure default bcrypt cost (12).
func DefaultBcryptConfig() BcryptConfig {
	return BcryptConfig{Cost: 12}
}

// TestBcryptConfig returns the minimum bcrypt cost for fast test execution.
func TestBcryptConfig() BcryptConfig {
	return BcryptConfig{Cost: bcrypt.MinCost}
}

// Validate ensures Cost is within [bcrypt.MinCost, bcrypt.MaxCost].
func (c BcryptConfig) Validate() error {
	if c.Cost < bcrypt.MinCost || c.Cost > bcrypt.MaxCost {
		return fmt.Errorf("%w: bcrypt cost %d must be between %d and %d", ErrInvalidConfig, c.Cost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	return nil
}

// Bcrypt hashes and verifies passwords using bcrypt.
type Bcrypt struct {
	cfg BcryptConfig
}

var _ Hasher = (*Bcrypt)(nil)

// NewBcrypt validates cfg and returns a Bcrypt Hasher.
func NewBcrypt(cfg BcryptConfig) (*Bcrypt, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Bcrypt{cfg: cfg}, nil
}

// Generate derives a bcrypt hash from password, rejecting inputs longer than
// 72 bytes to prevent silent truncation.
func (h *Bcrypt) Generate(ctx context.Context, password []byte) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(password) > MaxBcryptPasswordBytes {
		return nil, fmt.Errorf("%w: bcrypt accepts at most %d bytes", ErrPasswordTooLong, MaxBcryptPasswordBytes)
	}

	encoded, err := bcrypt.GenerateFromPassword(password, h.cfg.Cost)
	if err != nil {
		return nil, fmt.Errorf("generating bcrypt hash: %w", err)
	}
	return encoded, nil
}

// Compare checks password against encodedHash in constant time.
func (h *Bcrypt) Compare(ctx context.Context, password, encodedHash []byte) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return compareBcrypt(password, encodedHash)
}

// NeedsRehash returns true if encodedHash is not a valid bcrypt hash or its
// cost differs from h.cfg.Cost.
func (h *Bcrypt) NeedsRehash(encodedHash []byte) bool {
	if !IsBcryptHash(encodedHash) {
		return true
	}
	cost, err := bcrypt.Cost(encodedHash)
	if err != nil {
		return true
	}
	return cost != h.cfg.Cost
}

// Understands reports whether encodedHash is a bcrypt hash.
func (h *Bcrypt) Understands(encodedHash []byte) bool {
	return IsBcryptHash(encodedHash)
}

func compareBcrypt(password, encodedHash []byte) error {
	if len(password) > MaxBcryptPasswordBytes {
		return ErrMismatchedHashAndPassword
	}
	err := bcrypt.CompareHashAndPassword(encodedHash, password)
	if err == nil {
		return nil
	}
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return ErrMismatchedHashAndPassword
	}
	return fmt.Errorf("%w: %v", ErrInvalidHash, err)
}
