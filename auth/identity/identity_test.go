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

package identity_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/auth/identity"
	"butterfly/db"
	"butterfly/db/migrate"
)

func setupIdentityStore(t *testing.T) *identity.Store {
	t.Helper()
	ctx := t.Context()

	database, err := db.OpenMemory(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(identity.Migration()))
	_, err = migrate.NewRunner(database, reg).Up(ctx)
	require.NoError(t, err)

	store, err := identity.NewStore(database)
	require.NoError(t, err)
	return store
}

func TestIdentityCRUDCredentialsAndRedaction(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := setupIdentityStore(t)

	pwCfg, err := json.Marshal(identity.PasswordCredentialConfig{HashedPassword: "$argon2id$secret-hash"})
	require.NoError(t, err)

	user := &identity.Identity{
		State:  identity.StateActive,
		Traits: json.RawMessage(`{"email":"Alice@Example.com","name":"Alice"}`),
		VerifiableAddresses: []identity.VerifiableAddress{
			{Value: "Alice@Example.com", Via: "email", Verified: false},
		},
		Credentials: map[identity.CredentialType]identity.Credential{
			identity.CredentialTypePassword: {
				Type:        identity.CredentialTypePassword,
				Identifiers: []string{"Alice@Example.com"},
				Config:      pwCfg,
			},
		},
	}

	require.NoError(t, store.Create(ctx, user))
	require.NotEmpty(t, user.ID)

	// Case-insensitive lookup by identifier.
	loaded, err := store.GetByIdentifier(ctx, identity.CredentialTypePassword, "  alice@example.com  ")
	require.NoError(t, err)
	assert.Equal(t, user.ID, loaded.ID)
	assert.Equal(t, "alice@example.com", loaded.PrimaryEmail())
	assert.False(t, loaded.HasVerifiedEmail())
	require.Contains(t, loaded.Credentials, identity.CredentialTypePassword)

	// JSON marshaling MUST redact credentials (never leak password hash or TOTP secrets).
	marshaled, err := json.Marshal(loaded)
	require.NoError(t, err)
	assert.NotContains(t, string(marshaled), "secret-hash")
	assert.NotContains(t, string(marshaled), "credentials")

	// Duplicate email identifier is rejected cleanly.
	dup := &identity.Identity{
		Traits: json.RawMessage(`{"email":"alice@example.com"}`),
		Credentials: map[identity.CredentialType]identity.Credential{
			identity.CredentialTypePassword: {
				Identifiers: []string{"ALICE@EXAMPLE.COM"},
				Config:      pwCfg,
			},
		},
	}
	assert.ErrorIs(t, store.Create(ctx, dup), identity.ErrDuplicateIdentifier)

	// Verify address and confirm state transitions.
	require.NoError(t, store.MarkAddressVerified(ctx, user.ID, "email", "ALICE@example.com"))
	loaded, err = store.Get(ctx, user.ID)
	require.NoError(t, err)
	assert.True(t, loaded.HasVerifiedEmail())

	// Email header injection characters rejected.
	_, err = identity.NormalizeIdentifier("alice@example.com\r\nBcc: evil@attacker.test")
	assert.ErrorIs(t, err, identity.ErrInvalidIdentifier)

	// Deactivate identity.
	require.NoError(t, store.UpdateState(ctx, user.ID, identity.StateInactive))
	loaded, err = store.Get(ctx, user.ID)
	require.NoError(t, err)
	assert.False(t, loaded.IsActive())
}
