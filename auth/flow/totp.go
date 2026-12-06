// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/otp), Copyright © Ory Corp.
// Modifications: Pure-stdlib RFC 6238/4226 TOTP implementation with constant-time
// code comparison, configurable skew window, replay step tracking, and otpauth URI generation.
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

// Package flow provides Butterfly's headless JSON self-service authentication
// endpoints (registration, login, logout, whoami, email verification, password
// recovery, and TOTP MFA step-up to AAL2).
package flow

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// TOTPPeriodSeconds is the standard RFC 6238 time step (30 seconds).
	TOTPPeriodSeconds = 30
	// TOTPDigits is the standard 6-digit TOTP code length.
	TOTPDigits = 6
	// TOTPSecretBytes is 160 bits of entropy per RFC 4226 §4 recommendation.
	TOTPSecretBytes = 20
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret creates a cryptographically random 160-bit Base32 TOTP secret.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating TOTP secret: %w", err)
	}
	return base32NoPad.EncodeToString(buf), nil
}

// BuildTOTPURI constructs an otpauth://totp/... provisioning URI compatible with
// Google Authenticator, 1Password, Authy, and Apple Passwords.
func BuildTOTPURI(issuer, accountName, secret string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = "Butterfly"
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(strings.TrimSpace(accountName))
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateTOTPCode computes the 6-digit RFC 6238 TOTP code for secret at timestamp t.
func GenerateTOTPCode(secret string, t time.Time) (string, error) {
	step := t.UTC().Unix() / TOTPPeriodSeconds
	return totpCodeForStep(secret, step)
}

// VerifyTOTPCode checks code against secret at time t allowing ±skewSteps (default 1)
// and enforcing strict replay protection (matched step must be > lastUsedStep).
// Returns (matchedStep, true) on success.
func VerifyTOTPCode(secret, code string, t time.Time, skewSteps int64, lastUsedStep int64) (int64, bool) {
	cleanCode := strings.TrimSpace(code)
	if len(cleanCode) != TOTPDigits {
		return 0, false
	}
	if skewSteps < 0 {
		skewSteps = 0
	}

	currentStep := t.UTC().Unix() / TOTPPeriodSeconds
	var matched int64
	ok := false

	// Check all steps in the window without early return to avoid timing leaks.
	for delta := -skewSteps; delta <= skewSteps; delta++ {
		step := currentStep + delta
		if step <= 0 {
			continue
		}
		expected, err := totpCodeForStep(secret, step)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(cleanCode), []byte(expected)) == 1 {
			if step > lastUsedStep {
				matched = step
				ok = true
			}
		}
	}
	return matched, ok
}

func totpCodeForStep(secret string, step int64) (string, error) {
	norm := strings.ToUpper(strings.TrimSpace(strings.TrimRight(secret, "=")))
	key, err := base32NoPad.DecodeString(norm)
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("invalid base32 TOTP secret")
	}

	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := truncated % 1_000_000
	return fmt.Sprintf("%06d", otp), nil
}
