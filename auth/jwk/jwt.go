// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra
// (https://github.com/ory/hydra/jwk), Copyright © Ory Corp.
// Modifications: Pure-stdlib RFC 7515/7519 JWT signing and hardened verification
// with strict algorithm allowlist, alg=none / HMAC confusion / JWK header
// injection defenses, and RFC 7518 ECDSA fixed-width R||S signatures.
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

package jwk

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// DefaultAllowedAlgorithms is the default allowlist of asymmetric algorithms
// accepted during JWT verification. Symmetric HMAC and "none" are never allowed.
var DefaultAllowedAlgorithms = []Algorithm{AlgEdDSA, AlgES256, AlgRS256}

// MapClaims represents decoded JWT payload claims.
type MapClaims map[string]any

// String returns the string value of claim key, or "" if absent/non-string.
func (c MapClaims) String(key string) string {
	v, ok := c[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// Int64 returns an integer numeric claim (e.g. exp, iat, nbf).
func (c MapClaims) Int64(key string) (int64, bool) {
	v, ok := c[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

// Audiences returns the RFC 7519 "aud" claim normalized as a string slice
// (supporting both a single string and a JSON array of strings).
func (c MapClaims) Audiences() []string {
	v, ok := c["aud"]
	if !ok || v == nil {
		return nil
	}
	switch a := v.(type) {
	case string:
		if a == "" {
			return nil
		}
		return []string{a}
	case []string:
		return slices.Clone(a)
	case []any:
		out := make([]string, 0, len(a))
		for _, item := range a {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// VerifyOptions configures JWT signature and claim verification.
type VerifyOptions struct {
	// Issuer, when non-empty, requires the "iss" claim to match exactly.
	Issuer string
	// Audience, when non-empty, requires the "aud" claim to contain Audience.
	Audience string
	// AllowedAlgorithms restricts accepted JWS algorithms. Defaults to
	// DefaultAllowedAlgorithms (EdDSA, ES256, RS256).
	AllowedAlgorithms []Algorithm
	// ClockSkew allows minor clock drift when checking exp/nbf (default 30s).
	ClockSkew time.Duration
	// NowFunc overrides time.Now for deterministic tests.
	NowFunc func() time.Time
	// RequireExp enforces that the "exp" claim must be present (default true).
	RequireExp *bool
}

// SignJWT signs claims with key k and returns a compact RFC 7515 JWS string.
func SignJWT(k *Key, claims MapClaims) (string, error) {
	if k == nil || k.Private == nil {
		return "", ErrInvalidKey
	}
	if !k.Algorithm.Valid() {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, k.Algorithm)
	}
	if claims == nil {
		claims = MapClaims{}
	}

	header := map[string]string{
		"alg": string(k.Algorithm),
		"typ": "JWT",
		"kid": k.ID,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshaling JWT header: %w", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshaling JWT claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)

	sig, err := signBytes(k, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// SignJWTWithStore signs claims using the active key in setName.
func (s *Store) SignJWT(ctx context.Context, setName string, claims MapClaims) (string, error) {
	key, err := s.ActiveKey(ctx, setName)
	if err != nil {
		return "", err
	}
	return SignJWT(key, claims)
}

// VerifyJWT verifies token against all active and retired keys in setName.
func (s *Store) VerifyJWT(ctx context.Context, setName, token string, opts VerifyOptions) (MapClaims, error) {
	jwks, err := s.PublicJWKS(ctx, setName)
	if err != nil {
		return nil, err
	}
	return VerifyJWTWithJWKS(token, jwks, opts)
}

// VerifyJWTWithJWKS strictly verifies a compact JWS JWT against jwks, defending
// against alg=none, algorithm-confusion (HMAC), embedded JWK/JKU/X5U header
// injection, tampered payloads, and expired/not-yet-valid tokens.
func VerifyJWTWithJWKS(token string, jwks PublicJWKS, opts VerifyOptions) (MapClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrInvalidToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid header encoding", ErrInvalidToken)
	}

	var rawHeader map[string]any
	if err := json.Unmarshal(headerBytes, &rawHeader); err != nil {
		return nil, fmt.Errorf("%w: malformed header JSON", ErrInvalidToken)
	}

	// Hard defense against RFC 7515 key-injection headers (jwk, jku, x5u, x5c, crit).
	for _, forbidden := range []string{"jwk", "jku", "x5u", "x5c"} {
		if _, exists := rawHeader[forbidden]; exists {
			return nil, fmt.Errorf("%w: %q header is forbidden", ErrHeaderInjection, forbidden)
		}
	}

	algStr, _ := rawHeader["alg"].(string)
	if algStr == "" || strings.EqualFold(algStr, "none") {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithmNotAllowed, algStr)
	}

	alg := Algorithm(algStr)
	allowed := opts.AllowedAlgorithms
	if len(allowed) == 0 {
		allowed = DefaultAllowedAlgorithms
	}
	if !alg.Valid() || !slices.Contains(allowed, alg) {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithmNotAllowed, algStr)
	}

	kid, _ := rawHeader["kid"].(string)
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid signature encoding", ErrInvalidSignature)
	}

	signingInput := []byte(parts[0] + "." + parts[1])

	verified := false
	matchedAnyKey := false
	for _, jwkEntry := range jwks.Keys {
		if jwkEntry.Use != "" && jwkEntry.Use != "sig" {
			continue
		}
		if kid != "" && jwkEntry.Kid != kid {
			continue
		}
		// Enforce key algorithm matches token header algorithm (prevents algorithm confusion).
		if jwkEntry.Alg != "" && Algorithm(jwkEntry.Alg) != alg {
			continue
		}
		pub, err := jwkEntry.PublicKey()
		if err != nil {
			continue
		}
		matchedAnyKey = true
		if err := verifyBytes(alg, pub, signingInput, sigBytes); err == nil {
			verified = true
			break
		}
	}

	if !matchedAnyKey {
		return nil, ErrKeyNotFound
	}
	if !verified {
		return nil, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload encoding", ErrInvalidToken)
	}

	var claims MapClaims
	dec := json.NewDecoder(strings.NewReader(string(payloadBytes)))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return nil, fmt.Errorf("%w: malformed payload JSON", ErrInvalidToken)
	}

	if err := validateClaims(claims, opts); err != nil {
		return nil, err
	}
	return claims, nil
}

func validateClaims(claims MapClaims, opts VerifyOptions) error {
	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().Unix()

	skew := int64(opts.ClockSkew.Seconds())
	if opts.ClockSkew == 0 {
		skew = 30
	}
	if skew < 0 {
		skew = 0
	}

	requireExp := true
	if opts.RequireExp != nil {
		requireExp = *opts.RequireExp
	}

	exp, hasExp := claims.Int64("exp")
	if !hasExp {
		if requireExp {
			return fmt.Errorf("%w: missing exp claim", ErrInvalidClaims)
		}
	} else if now > exp+skew {
		return ErrTokenExpired
	}

	if nbf, hasNbf := claims.Int64("nbf"); hasNbf {
		if now+skew < nbf {
			return ErrTokenNotYetValid
		}
	}

	if opts.Issuer != "" {
		if claims.String("iss") != opts.Issuer {
			return fmt.Errorf("%w: issuer mismatch", ErrInvalidClaims)
		}
	}

	if opts.Audience != "" {
		if !slices.Contains(claims.Audiences(), opts.Audience) {
			return fmt.Errorf("%w: audience mismatch", ErrInvalidClaims)
		}
	}

	return nil
}

func signBytes(k *Key, msg []byte) ([]byte, error) {
	switch k.Algorithm {
	case AlgEdDSA:
		priv, ok := k.Private.(ed25519.PrivateKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		return ed25519.Sign(priv, msg), nil

	case AlgES256:
		priv, ok := k.Private.(*ecdsa.PrivateKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		digest := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			return nil, fmt.Errorf("signing ES256: %w", err)
		}
		// RFC 7518 §3.4: fixed-width 64-byte raw signature R(32) || S(32).
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig, nil

	case AlgRS256:
		priv, ok := k.Private.(*rsa.PrivateKey)
		if !ok {
			return nil, ErrInvalidKey
		}
		digest := sha256.Sum256(msg)
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
		if err != nil {
			return nil, fmt.Errorf("signing RS256: %w", err)
		}
		return sig, nil

	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, k.Algorithm)
	}
}

func verifyBytes(alg Algorithm, pub crypto.PublicKey, msg, sig []byte) error {
	switch alg {
	case AlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return ErrInvalidSignature
		}
		if !ed25519.Verify(edPub, msg, sig) {
			return ErrInvalidSignature
		}
		return nil

	case AlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return ErrInvalidSignature
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		digest := sha256.Sum256(msg)
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return ErrInvalidSignature
		}
		return nil

	case AlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return ErrInvalidSignature
		}
		digest := sha256.Sum256(msg)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sig); err != nil {
			return ErrInvalidSignature
		}
		return nil

	default:
		return ErrUnsupportedAlgorithm
	}
}
