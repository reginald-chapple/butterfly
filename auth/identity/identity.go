// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/identity), Copyright © Ory Corp.
// Modifications: Simplified Identity, VerifiableAddress, and Credential models
// for Butterfly's SQLite/PostgreSQL storage with strict JSON redaction of secrets.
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

// Package identity provides Butterfly's decoupled user identity model,
// verifiable addresses, credentials storage, and SQLite/PostgreSQL persistence.
package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sentinel errors returned by identity validation and persistence.
var (
	ErrNotFound            = errors.New("identity not found")
	ErrDuplicateIdentifier = errors.New("credential identifier already exists")
	ErrInvalidIdentity     = errors.New("invalid identity")
	ErrInvalidIdentifier   = errors.New("invalid credential identifier")
	ErrIdentityInactive    = errors.New("identity is inactive")
)

// State indicates whether an identity is allowed to authenticate.
type State string

const (
	// StateActive marks an enabled account.
	StateActive State = "active"
	// StateInactive marks a disabled or suspended account.
	StateInactive State = "inactive"
)

// Valid reports whether s is a recognized identity state.
func (s State) Valid() bool {
	return s == StateActive || s == StateInactive
}

// CredentialType identifies an authentication credential mechanism.
type CredentialType string

const (
	// CredentialTypePassword stores an Argon2id or Bcrypt password hash.
	CredentialTypePassword CredentialType = "password"
	// CredentialTypeTOTP stores an AEAD-encrypted TOTP seed and confirmation state.
	CredentialTypeTOTP CredentialType = "totp"
)

// VerifiableAddressStatus tracks verification progress for an address.
type VerifiableAddressStatus string

const (
	AddressStatusPending   VerifiableAddressStatus = "pending"
	AddressStatusCompleted VerifiableAddressStatus = "completed"
)

// VerifiableAddress represents an email (or other channel) address owned by an Identity.
type VerifiableAddress struct {
	ID         string                  `json:"id"`
	IdentityID string                  `json:"-"`
	Value      string                  `json:"value"`
	Via        string                  `json:"via"`
	Verified   bool                    `json:"verified"`
	Status     VerifiableAddressStatus `json:"status"`
	VerifiedAt *time.Time              `json:"verified_at,omitempty"`
	CreatedAt  time.Time               `json:"created_at"`
	UpdatedAt  time.Time               `json:"updated_at"`
}

// Credential stores one credential type (password, TOTP, etc.) for an Identity.
// Credentials are never serialized to JSON API responses.
type Credential struct {
	ID          string          `json:"-"`
	IdentityID  string          `json:"-"`
	Type        CredentialType  `json:"-"`
	Identifiers []string        `json:"-"`
	Config      json.RawMessage `json:"-"`
	Version     int             `json:"-"`
	CreatedAt   time.Time       `json:"-"`
	UpdatedAt   time.Time       `json:"-"`
}

// PasswordCredentialConfig is the JSON payload stored inside a password Credential.
type PasswordCredentialConfig struct {
	HashedPassword string `json:"hashed_password"`
}

// TOTPCredentialConfig is the JSON payload stored inside a TOTP Credential.
// SecretCiphertext is always encrypted at rest via auth/crypto.Cipher.
type TOTPCredentialConfig struct {
	SecretCiphertext string `json:"secret_ciphertext"`
	Confirmed        bool   `json:"confirmed"`
	LastUsedStep     int64  `json:"last_used_step,omitempty"`
}

// Identity is Butterfly's decoupled user account record.
type Identity struct {
	ID                  string                        `json:"id"`
	State               State                         `json:"state"`
	Traits              json.RawMessage               `json:"traits"`
	IsSuperuser         bool                          `json:"is_superuser"`
	IsStaff             bool                          `json:"is_staff"`
	VerifiableAddresses []VerifiableAddress           `json:"verifiable_addresses"`
	Credentials         map[CredentialType]Credential `json:"-"`
	CreatedAt           time.Time                     `json:"created_at"`
	UpdatedAt           time.Time                     `json:"updated_at"`
}

// IsActive reports whether the identity is enabled.
func (i *Identity) IsActive() bool {
	return i != nil && i.State == StateActive
}

// PrimaryEmail returns the identity's first email verifiable address (if any),
// falling back to a top-level "email" field in Traits.
func (i *Identity) PrimaryEmail() string {
	if i == nil {
		return ""
	}
	for _, addr := range i.VerifiableAddresses {
		if strings.EqualFold(addr.Via, "email") && addr.Value != "" {
			return addr.Value
		}
	}
	if len(i.Traits) > 0 {
		var m map[string]any
		if err := json.Unmarshal(i.Traits, &m); err == nil {
			if email, ok := m["email"].(string); ok {
				return strings.TrimSpace(email)
			}
		}
	}
	return ""
}

// HasVerifiedEmail reports whether the identity has at least one verified email address.
func (i *Identity) HasVerifiedEmail() bool {
	if i == nil {
		return false
	}
	for _, addr := range i.VerifiableAddresses {
		if strings.EqualFold(addr.Via, "email") && addr.Verified {
			return true
		}
	}
	return false
}

// HasConfirmedTOTP reports whether the identity has an active, confirmed TOTP credential.
func (i *Identity) HasConfirmedTOTP() bool {
	if i == nil || len(i.Credentials) == 0 {
		return false
	}
	cred, ok := i.Credentials[CredentialTypeTOTP]
	if !ok || len(cred.Config) == 0 {
		return false
	}
	var cfg TOTPCredentialConfig
	if err := json.Unmarshal(cred.Config, &cfg); err != nil {
		return false
	}
	return cfg.Confirmed && cfg.SecretCiphertext != ""
}

// NormalizeIdentifier trims whitespace, lowercases the identifier, and rejects
// control characters (including CR/LF/NUL to prevent header injection).
func NormalizeIdentifier(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: identifier must not be empty", ErrInvalidIdentifier)
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("%w: identifier contains illegal control characters", ErrInvalidIdentifier)
	}
	return strings.ToLower(trimmed), nil
}
