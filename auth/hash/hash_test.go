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

package hash_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/auth/hash"
)

func TestArgon2RoundTripAndRehash(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	h, err := hash.NewArgon2(hash.TestArgon2Config())
	require.NoError(t, err)

	pw := []byte("correct-horse-battery-staple!")
	encoded, err := h.Generate(ctx, pw)
	require.NoError(t, err)
	assert.True(t, hash.IsArgon2idHash(encoded))
	assert.True(t, h.Understands(encoded))
	assert.False(t, h.NeedsRehash(encoded))

	// Unique salts produce distinct hashes for identical passwords.
	encoded2, err := h.Generate(ctx, pw)
	require.NoError(t, err)
	assert.NotEqual(t, string(encoded), string(encoded2))

	require.NoError(t, h.Compare(ctx, pw, encoded))
	require.NoError(t, hash.Compare(ctx, pw, encoded))
	assert.ErrorIs(t, h.Compare(ctx, []byte("wrong-password"), encoded), hash.ErrMismatchedHashAndPassword)

	// Upgrading parameters triggers NeedsRehash.
	strongerCfg := hash.TestArgon2Config()
	strongerCfg.Iterations = 2
	stronger, err := hash.NewArgon2(strongerCfg)
	require.NoError(t, err)
	assert.True(t, stronger.NeedsRehash(encoded))
	require.NoError(t, stronger.Compare(ctx, pw, encoded))

	// Tampered / malformed hashes are rejected.
	assert.ErrorIs(t, h.Compare(ctx, pw, []byte("$argon2id$v=99$m=4096,t=1,p=1$aaaa$bbbb")), hash.ErrIncompatibleVersion)
	assert.ErrorIs(t, h.Compare(ctx, pw, []byte("$argon2id$bad")), hash.ErrInvalidHash)
	assert.True(t, h.NeedsRehash([]byte("not-a-hash")))
}

func TestBcryptRoundTripLengthAndRehash(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	h, err := hash.NewBcrypt(hash.TestBcryptConfig())
	require.NoError(t, err)

	pw := []byte("s3cur3-bcrypt-pass")
	encoded, err := h.Generate(ctx, pw)
	require.NoError(t, err)
	assert.True(t, hash.IsBcryptHash(encoded))
	assert.True(t, h.Understands(encoded))
	assert.False(t, h.NeedsRehash(encoded))

	require.NoError(t, h.Compare(ctx, pw, encoded))
	require.NoError(t, hash.Compare(ctx, pw, encoded))
	assert.ErrorIs(t, h.Compare(ctx, []byte("wrong"), encoded), hash.ErrMismatchedHashAndPassword)

	// Passwords > 72 bytes are rejected rather than silently truncated.
	tooLong := []byte(strings.Repeat("a", hash.MaxBcryptPasswordBytes+1))
	_, err = h.Generate(ctx, tooLong)
	assert.ErrorIs(t, err, hash.ErrPasswordTooLong)

	// Higher cost triggers NeedsRehash.
	higher, err := hash.NewBcrypt(hash.BcryptConfig{Cost: 6})
	require.NoError(t, err)
	assert.True(t, higher.NeedsRehash(encoded))
}

func TestMultiHasherMigrationAndConcurrency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	argon, err := hash.NewArgon2(hash.TestArgon2Config())
	require.NoError(t, err)
	bc, err := hash.NewBcrypt(hash.TestBcryptConfig())
	require.NoError(t, err)

	mh, err := hash.NewMultiHasher(argon, bc)
	require.NoError(t, err)

	pw := []byte("migrating-user-pass")
	legacyHash, err := bc.Generate(ctx, pw)
	require.NoError(t, err)

	// MultiHasher verifies legacy bcrypt hash and flags NeedsRehash=true.
	assert.True(t, mh.Understands(legacyHash))
	require.NoError(t, mh.Compare(ctx, pw, legacyHash))
	assert.True(t, mh.NeedsRehash(legacyHash))

	// Newly generated hash uses Argon2id and does not need rehash.
	upgraded, err := mh.Generate(ctx, pw)
	require.NoError(t, err)
	assert.True(t, hash.IsArgon2idHash(upgraded))
	assert.False(t, mh.NeedsRehash(upgraded))
	require.NoError(t, mh.Compare(ctx, pw, upgraded))

	// Context cancellation stops before heavy hashing.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = mh.Generate(canceledCtx, pw)
	assert.ErrorIs(t, err, context.Canceled)

	// Concurrent verification under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			assert.NoError(t, mh.Compare(ctx, pw, upgraded))
			assert.ErrorIs(t, mh.Compare(ctx, []byte("nope"), upgraded), hash.ErrMismatchedHashAndPassword)
		})
	}
	wg.Wait()
}
