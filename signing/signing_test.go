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

package signing_test

import (
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/config"
	"butterfly/signing"
)

func TestSigner_SignAndUnsign(t *testing.T) {
	t.Parallel()

	s, err := signing.NewSignerFromString("super-secret-signing-key-32-bytes!", signing.WithSalt("invites"))
	require.NoError(t, err)

	// Values containing the separator itself are handled safely via LastIndex.
	values := []string{
		"hello",
		"user:42:invite:team:99",
		"",
		"unicode-🦋-payload",
	}
	for _, val := range values {
		signed := s.Sign(val)
		got, err := s.Unsign(signed)
		require.NoError(t, err)
		assert.Equal(t, val, got)
	}
}

func TestSigner_RejectsTamperingWrongSaltAndWrongKey(t *testing.T) {
	t.Parallel()

	keyA := []byte("primary-secret-key-0123456789abcdef")
	keyB := []byte("different-secret-key-0123456789abcd")

	signerA, err := signing.NewSigner(keyA, signing.WithSalt("magic-link"))
	require.NoError(t, err)
	signerWrongSalt, err := signing.NewSigner(keyA, signing.WithSalt("webhook"))
	require.NoError(t, err)
	signerWrongKey, err := signing.NewSigner(keyB, signing.WithSalt("magic-link"))
	require.NoError(t, err)

	signed := signerA.Sign("user-123")

	// Tampered payload
	_, err = signerA.Unsign("user-124" + signed[len("user-123"):])
	require.ErrorIs(t, err, signing.ErrBadSignature)

	// Tampered signature (flip last char)
	last := signed[len(signed)-1]
	flipped := byte('A')
	if last == 'A' {
		flipped = 'B'
	}
	tamperedSig := signed[:len(signed)-1] + string(flipped)
	_, err = signerA.Unsign(tamperedSig)
	require.ErrorIs(t, err, signing.ErrBadSignature)

	// Missing separator
	_, err = signerA.Unsign("noseparator")
	require.ErrorIs(t, err, signing.ErrBadSignature)

	// Empty signature
	_, err = signerA.Unsign("value:")
	require.ErrorIs(t, err, signing.ErrBadSignature)

	// Wrong salt
	_, err = signerWrongSalt.Unsign(signed)
	require.ErrorIs(t, err, signing.ErrBadSignature)

	// Wrong key
	_, err = signerWrongKey.Unsign(signed)
	require.ErrorIs(t, err, signing.ErrBadSignature)
}

func TestSigner_SaltKeyBoundaryDomainSeparation(t *testing.T) {
	t.Parallel()

	// Ensure ("ab", "cd") and ("a", "bcd") never produce identical signatures.
	s1, err := signing.NewSignerFromString("cd", signing.WithSalt("ab"))
	require.NoError(t, err)
	s2, err := signing.NewSignerFromString("bcd", signing.WithSalt("a"))
	require.NoError(t, err)

	assert.NotEqual(t, s1.Signature("payload"), s2.Signature("payload"))
}

func TestSigner_KeyRotationFallbacks(t *testing.T) {
	t.Parallel()

	oldKey := []byte("old-secret-key-before-rotation-0001")
	olderKey := []byte("ancient-secret-key-before-rot-0000")
	newKey := []byte("new-secret-key-after-rotation-0002")

	oldSigner, err := signing.NewSigner(oldKey, signing.WithSalt("invites"))
	require.NoError(t, err)
	olderSigner, err := signing.NewSigner(olderKey, signing.WithSalt("invites"))
	require.NoError(t, err)

	rotatedSigner, err := signing.NewSigner(
		newKey,
		signing.WithSalt("invites"),
		signing.WithFallbackKeys(oldKey, olderKey),
	)
	require.NoError(t, err)

	// Tokens signed with old keys verify cleanly against the rotated signer.
	tokOld := oldSigner.Sign("invite-1")
	tokOlder := olderSigner.Sign("invite-2")
	tokNew := rotatedSigner.Sign("invite-3")

	v1, err := rotatedSigner.Unsign(tokOld)
	require.NoError(t, err)
	assert.Equal(t, "invite-1", v1)

	v2, err := rotatedSigner.Unsign(tokOlder)
	require.NoError(t, err)
	assert.Equal(t, "invite-2", v2)

	v3, err := rotatedSigner.Unsign(tokNew)
	require.NoError(t, err)
	assert.Equal(t, "invite-3", v3)

	// Newly signed tokens use the new primary key, so oldSigner cannot verify them.
	_, err = oldSigner.Unsign(tokNew)
	require.ErrorIs(t, err, signing.ErrBadSignature)

	// Mutating caller slice after construction does not affect signer keys.
	oldKey[0] ^= 0xff
	v1Again, err := rotatedSigner.Unsign(tokOld)
	require.NoError(t, err)
	assert.Equal(t, "invite-1", v1Again)
}

func TestSigner_ValidationErrors(t *testing.T) {
	t.Parallel()

	_, err := signing.NewSigner(nil)
	require.ErrorIs(t, err, signing.ErrEmptyKey)

	_, err = signing.NewSignerFromString("")
	require.ErrorIs(t, err, signing.ErrEmptyKey)

	for _, unsafeSep := range []string{"", "a", "Z", "0", "-", "_", "=", "abc-123_"} {
		_, err := signing.NewSignerFromString("secret-key", signing.WithSeparator(unsafeSep))
		require.ErrorIs(t, err, signing.ErrUnsafeSeparator, "separator %q should be rejected", unsafeSep)
	}

	// Safe custom separator works cleanly.
	s, err := signing.NewSignerFromString("secret-key", signing.WithSeparator("!"))
	require.NoError(t, err)
	signed := s.Sign("hello")
	assert.Contains(t, signed, "!")
	got, err := s.Unsign(signed)
	require.NoError(t, err)
	assert.Equal(t, "hello", got)
}

func TestTimestampSigner_ExpirationAndRotation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	key := []byte("timestamp-signer-secret-key-32bytes")
	ts, err := signing.NewTimestampSigner(key, signing.WithSalt("magic-link"), signing.WithClock(clock))
	require.NoError(t, err)

	signed := ts.Sign("user-42")

	// Immediate verification succeeds.
	got, signedAt, err := ts.UnsignWithTimestamp(signed, 5*time.Minute)
	require.NoError(t, err)
	assert.Equal(t, "user-42", got)
	assert.Equal(t, now, signedAt)

	// Exact boundary (5m0s) succeeds.
	now = now.Add(5 * time.Minute)
	got, err = ts.Unsign(signed, 5*time.Minute)
	require.NoError(t, err)
	assert.Equal(t, "user-42", got)

	// 1 second past maxAge fails with ErrSignatureExpired (which also matches ErrBadSignature).
	now = now.Add(1 * time.Second)
	_, err = ts.Unsign(signed, 5*time.Minute)
	require.ErrorIs(t, err, signing.ErrSignatureExpired)
	require.ErrorIs(t, err, signing.ErrBadSignature)

	// Negative maxAge is always rejected.
	_, err = ts.Unsign(signed, -1*time.Second)
	require.ErrorIs(t, err, signing.ErrSignatureExpired)

	// UnsignAnyAge still succeeds when signature is valid.
	got, _, err = ts.UnsignAnyAge(signed)
	require.NoError(t, err)
	assert.Equal(t, "user-42", got)

	// Wrong salt rejects before expiry check (not ErrSignatureExpired).
	wrongSalt, err := signing.NewTimestampSigner(key, signing.WithSalt("other"), signing.WithClock(clock))
	require.NoError(t, err)
	_, err = wrongSalt.Unsign(signed, 10*time.Hour)
	require.ErrorIs(t, err, signing.ErrBadSignature)
	assert.NotErrorIs(t, err, signing.ErrSignatureExpired)
}

func TestDumpsAndLoads_ObjectsCompressionAndZipBombProtection(t *testing.T) {
	t.Parallel()

	type invitePayload struct {
		Email  string   `json:"email"`
		TeamID string   `json:"team_id"`
		Scopes []string `json:"scopes"`
		Notes  string   `json:"notes"`
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	key := []byte("object-signing-secret-key-32-bytes!")

	payload := invitePayload{
		Email:  "alice@example.com",
		TeamID: "team-99",
		Scopes: []string{"read", "write"},
		Notes:  strings.Repeat("butterfly-compressible-data-", 40),
	}

	// Uncompressed round-trip.
	tokPlain, err := signing.Dumps(key, payload, signing.WithSalt("invites"), signing.WithClock(clock))
	require.NoError(t, err)
	assert.False(t, strings.HasPrefix(tokPlain, "."))

	gotPlain, err := signing.Loads[invitePayload](key, tokPlain, time.Hour, signing.WithSalt("invites"), signing.WithClock(clock))
	require.NoError(t, err)
	assert.Equal(t, payload, gotPlain)

	// Compressed round-trip produces shorter token prefixed with ".".
	tokComp, err := signing.Dumps(key, payload, signing.WithSalt("invites"), signing.WithClock(clock), signing.WithCompress(true))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tokComp, "."))
	assert.Less(t, len(tokComp), len(tokPlain))

	gotComp, err := signing.Loads[invitePayload](key, tokComp, time.Hour, signing.WithSalt("invites"), signing.WithClock(clock))
	require.NoError(t, err)
	assert.Equal(t, payload, gotComp)

	// Zip-bomb protection rejects compressed payloads exceeding MaxDecompressedBytes.
	_, err = signing.Loads[invitePayload](
		key,
		tokComp,
		time.Hour,
		signing.WithSalt("invites"),
		signing.WithClock(clock),
		signing.WithMaxDecompressedBytes(64),
	)
	require.ErrorIs(t, err, signing.ErrPayloadTooLarge)

	// Expired object token is rejected.
	now = now.Add(2 * time.Hour)
	_, err = signing.Loads[invitePayload](key, tokComp, time.Hour, signing.WithSalt("invites"), signing.WithClock(clock))
	require.ErrorIs(t, err, signing.ErrSignatureExpired)
}

func TestBase62RoundTrip(t *testing.T) {
	t.Parallel()

	cases := []int64{0, 1, -1, 61, 62, 1780000000, math.MaxInt64, math.MinInt64}
	for _, n := range cases {
		enc := signing.EncodeBase62(n)
		dec, err := signing.DecodeBase62(enc)
		require.NoError(t, err, "value %d encoded as %q", n, enc)
		assert.Equal(t, n, dec)
	}

	for _, bad := range []string{"", "-", "invalid!", "zzzzzzzzzzzzzzzzzz"} {
		_, err := signing.DecodeBase62(bad)
		require.Error(t, err, "expected decode failure for %q", bad)
	}
}

func TestSigner_ConcurrentSafety(t *testing.T) {
	t.Parallel()

	ts, err := signing.NewTimestampSignerFromString("concurrent-key-0123456789abcdef", signing.WithSalt("conc"))
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			val := "item-" + signing.EncodeBase62(int64(id))
			for range 50 {
				signed := ts.Sign(val)
				got, err := ts.Unsign(signed, time.Minute)
				assert.NoError(t, err)
				assert.Equal(t, val, got)
			}
		}(i)
	}
	wg.Wait()
}

func TestFromConfig_UsesSecretKeyAndFallbacks(t *testing.T) {
	t.Parallel()

	oldCfg := config.Default()
	oldCfg.Security.SecretKey = "old-config-secret-key-0123456789ab"
	oldTS, err := signing.FromConfig(oldCfg, signing.WithSalt("webhooks"))
	require.NoError(t, err)
	tok := oldTS.Sign("evt-123")

	newCfg := config.Default()
	newCfg.Security.SecretKey = "new-config-secret-key-0123456789ab"
	newCfg.Security.SecretKeyFallbacks = []string{oldCfg.Security.SecretKey}
	newTS, err := signing.FromConfig(newCfg, signing.WithSalt("webhooks"))
	require.NoError(t, err)

	got, err := newTS.Unsign(tok, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, "evt-123", got)

	emptyCfg := config.Default()
	_, err = signing.FromConfig(emptyCfg)
	require.ErrorIs(t, err, signing.ErrEmptyKey)
}
