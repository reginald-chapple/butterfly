// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra
// (https://github.com/ory/hydra/jwk), Copyright © Ory Corp.
// Modifications: Pure-stdlib RFC 7517 JWK generation and serialization for
// EdDSA (Ed25519), ES256 (P-256), and RS256 (RSA) with rotation lifecycle status.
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

// Package jwk provides asymmetric JWK keyset generation (EdDSA, ES256, RS256),
// AEAD-encrypted database persistence, key rotation, strict RFC 7519 JWT
// signing/verification, and the public /.well-known/jwks.json endpoint.
package jwk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DefaultSetName is the default JWK set identifier used for session & OAuth2 signing.
const DefaultSetName = "default"

// Algorithm identifies a supported asymmetric JWS signing algorithm.
type Algorithm string

const (
	// AlgEdDSA signs with Ed25519 (RFC 8037). Default for Butterfly.
	AlgEdDSA Algorithm = "EdDSA"
	// AlgES256 signs with ECDSA over P-256 and SHA-256 (RFC 7518).
	AlgES256 Algorithm = "ES256"
	// AlgRS256 signs with RSASSA-PKCS1-v1_5 and SHA-256 (RFC 7518).
	AlgRS256 Algorithm = "RS256"
)

// DefaultRSABits is the default RSA modulus length for RS256 key generation.
const DefaultRSABits = 2048

// MinRSABits is the minimum permitted RSA modulus size.
const MinRSABits = 2048

// Status tracks a key's lifecycle within a JWK set.
type Status string

const (
	// StatusActive marks the current signing key for a set.
	StatusActive Status = "active"
	// StatusRetired marks a rotated key kept in JWKS solely for verifying
	// tokens issued before rotation.
	StatusRetired Status = "retired"
)

// Sentinel errors returned by JWK and JWT operations.
var (
	ErrUnsupportedAlgorithm = errors.New("unsupported JWK/JWT algorithm")
	ErrKeyNotFound          = errors.New("signing key not found")
	ErrInvalidKey           = errors.New("invalid cryptographic key")
	ErrInvalidToken         = errors.New("invalid JWT")
	ErrTokenExpired         = errors.New("JWT has expired")
	ErrTokenNotYetValid     = errors.New("JWT is not yet valid")
	ErrAlgorithmNotAllowed  = errors.New("JWT algorithm is not allowed")
	ErrHeaderInjection      = errors.New("disallowed JWK header parameter in JWT")
	ErrInvalidSignature     = errors.New("invalid JWT signature")
	ErrInvalidClaims        = errors.New("JWT claim validation failed")
)

// Key holds an asymmetric signing keypair and its JWK lifecycle metadata.
type Key struct {
	Set       string
	ID        string
	Algorithm Algorithm
	Use       string
	Status    Status
	Private   crypto.Signer
	Public    crypto.PublicKey
	CreatedAt time.Time
	RotatedAt *time.Time
}

// PublicJWK is the RFC 7517 public-only JSON Web Key representation safe to
// publish at /.well-known/jwks.json. Private material is never present.
type PublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	// Ed25519 / ECDSA public key coordinates (base64url unpadded).
	X string `json:"x,omitempty"`
	Y string `json:"y,omitempty"`
	// RSA public key parameters (base64url unpadded).
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`
}

// PublicJWKS is the RFC 7517 JSON Web Key Set document.
type PublicJWKS struct {
	Keys []PublicJWK `json:"keys"`
}

// Valid reports whether a is one of Butterfly's supported asymmetric algorithms.
func (a Algorithm) Valid() bool {
	switch a {
	case AlgEdDSA, AlgES256, AlgRS256:
		return true
	default:
		return false
	}
}

// GenerateKey creates a new asymmetric signing keypair for alg (EdDSA, ES256, or RS256).
// If kid is empty, a random UUIDv4 key identifier is generated.
func GenerateKey(alg Algorithm, kid string) (*Key, error) {
	return generateKeyWithBits(alg, kid, DefaultRSABits)
}

// GenerateRSAKey creates a new RS256 signing keypair with at least MinRSABits bits.
func GenerateRSAKey(bits int, kid string) (*Key, error) {
	if bits < MinRSABits {
		return nil, fmt.Errorf("%w: RSA key size must be at least %d bits", ErrInvalidKey, MinRSABits)
	}
	return generateKeyWithBits(AlgRS256, kid, bits)
}

func generateKeyWithBits(alg Algorithm, kid string, rsaBits int) (*Key, error) {
	kid = strings.TrimSpace(kid)
	if kid == "" {
		kid = uuid.NewString()
	}

	var (
		priv crypto.Signer
		pub  crypto.PublicKey
	)

	switch alg {
	case AlgEdDSA:
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating Ed25519 key: %w", err)
		}
		priv = edPriv
		pub = edPub
	case AlgES256:
		ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating P-256 ECDSA key: %w", err)
		}
		priv = ecPriv
		pub = &ecPriv.PublicKey
	case AlgRS256:
		if rsaBits < MinRSABits {
			rsaBits = DefaultRSABits
		}
		rsaPriv, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			return nil, fmt.Errorf("generating RSA-%d key: %w", rsaBits, err)
		}
		priv = rsaPriv
		pub = &rsaPriv.PublicKey
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}

	return &Key{
		Set:       DefaultSetName,
		ID:        kid,
		Algorithm: alg,
		Use:       "sig",
		Status:    StatusActive,
		Private:   priv,
		Public:    pub,
		CreatedAt: time.Now().UTC(),
	}, nil
}

// ToPublicJWK converts k into an RFC 7517 public-only JWK.
func (k *Key) ToPublicJWK() (PublicJWK, error) {
	if k == nil || k.Public == nil {
		return PublicJWK{}, ErrInvalidKey
	}
	use := k.Use
	if use == "" {
		use = "sig"
	}

	switch pub := k.Public.(type) {
	case ed25519.PublicKey:
		if k.Algorithm != AlgEdDSA {
			return PublicJWK{}, fmt.Errorf("%w: Ed25519 key requires EdDSA", ErrInvalidKey)
		}
		return PublicJWK{
			Kty: "OKP",
			Crv: "Ed25519",
			Alg: string(AlgEdDSA),
			Use: use,
			Kid: k.ID,
			X:   base64.RawURLEncoding.EncodeToString(pub),
		}, nil

	case *ecdsa.PublicKey:
		if k.Algorithm != AlgES256 || pub.Curve != elliptic.P256() {
			return PublicJWK{}, fmt.Errorf("%w: ECDSA key requires P-256 and ES256", ErrInvalidKey)
		}
		// P-256 coordinates are fixed 32-byte big-endian integers per RFC 7518 §6.2.1.
		xBuf := make([]byte, 32)
		yBuf := make([]byte, 32)
		pub.X.FillBytes(xBuf)
		pub.Y.FillBytes(yBuf)
		return PublicJWK{
			Kty: "EC",
			Crv: "P-256",
			Alg: string(AlgES256),
			Use: use,
			Kid: k.ID,
			X:   base64.RawURLEncoding.EncodeToString(xBuf),
			Y:   base64.RawURLEncoding.EncodeToString(yBuf),
		}, nil

	case *rsa.PublicKey:
		if k.Algorithm != AlgRS256 {
			return PublicJWK{}, fmt.Errorf("%w: RSA key requires RS256", ErrInvalidKey)
		}
		eBig := big.NewInt(int64(pub.E))
		return PublicJWK{
			Kty: "RSA",
			Alg: string(AlgRS256),
			Use: use,
			Kid: k.ID,
			N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(eBig.Bytes()),
		}, nil

	default:
		return PublicJWK{}, fmt.Errorf("%w: unsupported public key type %T", ErrInvalidKey, k.Public)
	}
}

// PublicKey reconstructs the Go crypto.PublicKey from an RFC 7517 PublicJWK.
func (j PublicJWK) PublicKey() (crypto.PublicKey, error) {
	switch j.Kty {
	case "OKP":
		if j.Crv != "Ed25519" {
			return nil, fmt.Errorf("%w: unsupported OKP curve %q", ErrInvalidKey, j.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 x coordinate", ErrInvalidKey)
		}
		return ed25519.PublicKey(xBytes), nil

	case "EC":
		if j.Crv != "P-256" {
			return nil, fmt.Errorf("%w: unsupported EC curve %q", ErrInvalidKey, j.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(j.X)
		if err != nil || len(xBytes) != 32 {
			return nil, fmt.Errorf("%w: invalid P-256 x coordinate", ErrInvalidKey)
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(j.Y)
		if err != nil || len(yBytes) != 32 {
			return nil, fmt.Errorf("%w: invalid P-256 y coordinate", ErrInvalidKey)
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, fmt.Errorf("%w: EC point not on P-256 curve", ErrInvalidKey)
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil

	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(j.N)
		if err != nil || len(nBytes) == 0 {
			return nil, fmt.Errorf("%w: invalid RSA modulus", ErrInvalidKey)
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(j.E)
		if err != nil || len(eBytes) == 0 {
			return nil, fmt.Errorf("%w: invalid RSA exponent", ErrInvalidKey)
		}
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() || eBig.Int64() < 3 {
			return nil, fmt.Errorf("%w: invalid RSA public exponent", ErrInvalidKey)
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(eBig.Int64()),
		}
		if pub.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("%w: RSA key smaller than %d bits", ErrInvalidKey, MinRSABits)
		}
		return pub, nil

	default:
		return nil, fmt.Errorf("%w: unsupported kty %q", ErrInvalidKey, j.Kty)
	}
}

// MarshalPrivateKeyPKCS8 encodes k.Private as PKCS#8 DER bytes for encrypted storage.
func MarshalPrivateKeyPKCS8(priv crypto.Signer) ([]byte, error) {
	if priv == nil {
		return nil, ErrInvalidKey
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshaling PKCS#8 private key: %w", err)
	}
	return der, nil
}

// ParsePrivateKeyPKCS8 decodes PKCS#8 DER bytes and verifies it matches alg.
func ParsePrivateKeyPKCS8(alg Algorithm, der []byte) (crypto.Signer, crypto.PublicKey, error) {
	raw, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: parsing PKCS#8: %v", ErrInvalidKey, err)
	}
	switch alg {
	case AlgEdDSA:
		k, ok := raw.(ed25519.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("%w: expected Ed25519 private key", ErrInvalidKey)
		}
		return k, k.Public(), nil
	case AlgES256:
		k, ok := raw.(*ecdsa.PrivateKey)
		if !ok || k.Curve != elliptic.P256() {
			return nil, nil, fmt.Errorf("%w: expected P-256 ECDSA private key", ErrInvalidKey)
		}
		return k, &k.PublicKey, nil
	case AlgRS256:
		k, ok := raw.(*rsa.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("%w: expected RSA private key", ErrInvalidKey)
		}
		return k, &k.PublicKey, nil
	default:
		return nil, nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}
}
