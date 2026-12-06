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

// Package signing provides tamper-proof, expiring cryptographic signing
// primitives (Signer and TimestampSigner) using salted HMAC-SHA256, constant-time
// comparison, key-rotation fallbacks, and optional zip-bomb-safe compressed JSON
// object serialization, inspired by Django's django.core.signing.
package signing

import (
	"bytes"
	"compress/zlib"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultSeparator separates payload, timestamp, and HMAC signature.
	DefaultSeparator = ":"
	// DefaultSalt is the default domain-separation salt.
	DefaultSalt = "butterfly.signing"
	// DefaultMaxDecompressedBytes limits zlib decompression to mitigate zip bombs (1 MiB).
	DefaultMaxDecompressedBytes int64 = 1 << 20

	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// Sentinel errors returned by Signer and TimestampSigner.
var (
	// ErrBadSignature indicates the signature is missing, malformed, tampered,
	// signed with a different salt/key, or otherwise invalid.
	ErrBadSignature = errors.New("signing: bad signature")
	// ErrSignatureExpired indicates a valid signature whose timestamp is older
	// than the permitted max age. Errors wrapping ErrSignatureExpired also match
	// ErrBadSignature via errors.Is.
	ErrSignatureExpired = errors.New("signing: signature expired")
	// ErrEmptyKey indicates a signing key is empty.
	ErrEmptyKey = errors.New("signing: key must not be empty")
	// ErrUnsafeSeparator indicates the chosen separator is empty or consists only
	// of URL-safe Base64/Base62 characters that could collide with encoded data.
	ErrUnsafeSeparator = errors.New("signing: unsafe separator")
	// ErrPayloadTooLarge indicates a compressed signed payload exceeds the
	// configured decompression cap.
	ErrPayloadTooLarge = errors.New("signing: decompressed payload exceeds limit")
)

// ExpiredError represents an expired signed value. Its Is method matches both
// ErrSignatureExpired and ErrBadSignature (mirroring Django's SignatureExpired
// subclassing BadSignature).
type ExpiredError struct {
	Age    time.Duration
	MaxAge time.Duration
}

// Error implements the error interface.
func (e *ExpiredError) Error() string {
	return fmt.Sprintf("%s: age %s exceeds max_age %s", ErrSignatureExpired.Error(), e.Age, e.MaxAge)
}

// Is allows errors.Is(err, ErrSignatureExpired) and errors.Is(err, ErrBadSignature)
// to both return true.
func (e *ExpiredError) Is(target error) bool {
	return target == ErrSignatureExpired || target == ErrBadSignature
}

type signerConfig struct {
	salt                 string
	sep                  string
	fallbackKeys         [][]byte
	maxDecompressedBytes int64
	clock                func() time.Time
	compress             bool
}

// Option configures Signer, TimestampSigner, Dumps, and Loads.
type Option func(*signerConfig)

// WithSalt sets the domain-separation salt. Distinct subsystems (e.g. "invites",
// "magic-links", "storage.presign") should always pass distinct salts so tokens
// minted for one purpose can never be replayed against another.
func WithSalt(salt string) Option {
	return func(c *signerConfig) {
		c.salt = salt
	}
}

// WithSeparator overrides the separator between value, timestamp, and signature
// (default ":"). Separators consisting solely of [A-Za-z0-9-_=] are rejected.
func WithSeparator(sep string) Option {
	return func(c *signerConfig) {
		c.sep = sep
	}
}

// WithFallbackKeys configures older secret keys accepted during Unsign for
// zero-downtime key rotation. Sign always signs with the primary key.
func WithFallbackKeys(keys ...[]byte) Option {
	return func(c *signerConfig) {
		for _, k := range keys {
			if len(k) > 0 {
				c.fallbackKeys = append(c.fallbackKeys, slices.Clone(k))
			}
		}
	}
}

// WithFallbackKeyStrings is a string convenience wrapper around WithFallbackKeys.
func WithFallbackKeyStrings(keys ...string) Option {
	return func(c *signerConfig) {
		for _, k := range keys {
			if len(k) > 0 {
				c.fallbackKeys = append(c.fallbackKeys, []byte(k))
			}
		}
	}
}

// WithMaxDecompressedBytes caps decompressed output size when unsigning
// compressed payloads (default 1 MiB).
func WithMaxDecompressedBytes(n int64) Option {
	return func(c *signerConfig) {
		if n > 0 {
			c.maxDecompressedBytes = n
		}
	}
}

// WithClock overrides the clock used by TimestampSigner (useful for deterministic tests).
func WithClock(fn func() time.Time) Option {
	return func(c *signerConfig) {
		if fn != nil {
			c.clock = fn
		}
	}
}

// WithCompress enables optional zlib compression in Dumps / SignObject.
// Compression is applied only when the compressed output is strictly smaller
// than the raw JSON payload.
func WithCompress(compress bool) Option {
	return func(c *signerConfig) {
		c.compress = compress
	}
}

// Signer signs and verifies arbitrary strings and byte payloads using salted
// HMAC-SHA256 with constant-time comparison and key-rotation fallbacks.
// Signer is immutable and safe for concurrent use.
type Signer struct {
	derivedPrimary   []byte
	derivedFallbacks [][]byte
	salt             string
	sep              string
	maxDecompress    int64
}

// NewSigner constructs a Signer with the given primary secret key.
func NewSigner(key []byte, opts ...Option) (*Signer, error) {
	if len(key) == 0 {
		return nil, ErrEmptyKey
	}

	cfg := signerConfig{
		salt:                 DefaultSalt,
		sep:                  DefaultSeparator,
		maxDecompressedBytes: DefaultMaxDecompressedBytes,
		clock:                func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if cfg.salt == "" {
		cfg.salt = DefaultSalt
	}
	if !isSafeSeparator(cfg.sep) {
		return nil, fmt.Errorf("%w: %q cannot be empty or consist only of [A-Za-z0-9-_=]", ErrUnsafeSeparator, cfg.sep)
	}

	primary := deriveSigningKey(cfg.salt, key)
	fallbacks := make([][]byte, 0, len(cfg.fallbackKeys))
	for _, fk := range cfg.fallbackKeys {
		if len(fk) == 0 {
			continue
		}
		fallbacks = append(fallbacks, deriveSigningKey(cfg.salt, fk))
	}

	return &Signer{
		derivedPrimary:   primary,
		derivedFallbacks: fallbacks,
		salt:             cfg.salt,
		sep:              cfg.sep,
		maxDecompress:    cfg.maxDecompressedBytes,
	}, nil
}

// NewSignerFromString constructs a Signer from a string secret key.
func NewSignerFromString(key string, opts ...Option) (*Signer, error) {
	return NewSigner([]byte(key), opts...)
}

// Salt returns the signer's domain-separation salt.
func (s *Signer) Salt() string { return s.salt }

// Separator returns the signer's token separator.
func (s *Signer) Separator() string { return s.sep }

// Signature returns the unpadded URL-safe Base64 HMAC-SHA256 signature for value
// using the primary key.
func (s *Signer) Signature(value string) string {
	return computeSignature(s.derivedPrimary, value)
}

// Sign returns value joined with its HMAC-SHA256 signature using the configured separator.
func (s *Signer) Sign(value string) string {
	return value + s.sep + s.Signature(value)
}

// Unsign verifies the HMAC-SHA256 signature on signedValue against the primary key
// and any configured fallback keys using constant-time comparison, returning the
// original unsigned value or ErrBadSignature.
func (s *Signer) Unsign(signedValue string) (string, error) {
	idx := strings.LastIndex(signedValue, s.sep)
	if idx < 0 {
		return "", fmt.Errorf("%w: missing separator %q", ErrBadSignature, s.sep)
	}

	value := signedValue[:idx]
	sig := signedValue[idx+len(s.sep):]
	if sig == "" {
		return "", fmt.Errorf("%w: empty signature", ErrBadSignature)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(sigBytes) != sha256.Size {
		return "", fmt.Errorf("%w: malformed signature", ErrBadSignature)
	}

	if verifyRawMAC(s.derivedPrimary, value, sigBytes) {
		return value, nil
	}
	for _, fk := range s.derivedFallbacks {
		if verifyRawMAC(fk, value, sigBytes) {
			return value, nil
		}
	}
	return "", ErrBadSignature
}

// SignBytes encodes data as URL-safe Base64 (optionally zlib-compressed with a
// leading "." marker when compression shrinks the payload) and signs it.
func (s *Signer) SignBytes(data []byte, compress bool) (string, error) {
	encoded, err := encodePayload(data, compress)
	if err != nil {
		return "", err
	}
	return s.Sign(encoded), nil
}

// UnsignBytes verifies the signature and decodes (and decompresses if marked)
// a payload created by SignBytes.
func (s *Signer) UnsignBytes(signed string) ([]byte, error) {
	raw, err := s.Unsign(signed)
	if err != nil {
		return nil, err
	}
	return decodePayload(raw, s.maxDecompress)
}

// SignObject marshals obj to JSON and signs it with s.
func SignObject[T any](s *Signer, obj T, compress bool) (string, error) {
	if s == nil {
		return "", ErrEmptyKey
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("signing: marshaling object: %w", err)
	}
	return s.SignBytes(data, compress)
}

// UnsignObject verifies signed with s and unmarshals the JSON payload into T.
func UnsignObject[T any](s *Signer, signed string) (T, error) {
	var zero T
	if s == nil {
		return zero, ErrEmptyKey
	}
	data, err := s.UnsignBytes(signed)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return zero, fmt.Errorf("%w: decoding object: %v", ErrBadSignature, err)
	}
	return out, nil
}

// TimestampSigner signs values along with a Base62-encoded Unix timestamp so
// tokens can enforce maximum-age expiration during verification.
// TimestampSigner is immutable (aside from an injected test clock) and safe for
// concurrent use.
type TimestampSigner struct {
	signer *Signer
	clock  func() time.Time
}

// NewTimestampSigner constructs a TimestampSigner backed by salted HMAC-SHA256.
func NewTimestampSigner(key []byte, opts ...Option) (*TimestampSigner, error) {
	s, err := NewSigner(key, opts...)
	if err != nil {
		return nil, err
	}

	cfg := signerConfig{
		clock: func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &TimestampSigner{
		signer: s,
		clock:  cfg.clock,
	}, nil
}

// NewTimestampSignerFromString constructs a TimestampSigner from a string secret key.
func NewTimestampSignerFromString(key string, opts ...Option) (*TimestampSigner, error) {
	return NewTimestampSigner([]byte(key), opts...)
}

// Signer returns the underlying non-timestamped *Signer.
func (ts *TimestampSigner) Signer() *Signer { return ts.signer }

// Sign embeds the current UTC Unix timestamp (in Base62) and signs value+sep+timestamp.
func (ts *TimestampSigner) Sign(value string) string {
	stamp := EncodeBase62(ts.clock().UTC().Unix())
	return ts.signer.Sign(value + ts.signer.sep + stamp)
}

// Unsign verifies the signature and enforces that the embedded timestamp is no
// older than maxAge. Passing a negative maxAge always returns ErrSignatureExpired.
// Use UnsignAnyAge when you want to verify integrity without an expiration limit.
func (ts *TimestampSigner) Unsign(signedValue string, maxAge time.Duration) (string, error) {
	val, _, err := ts.UnsignWithTimestamp(signedValue, maxAge)
	return val, err
}

// UnsignWithTimestamp verifies the signature, checks maxAge, and returns both
// the original value and the signed timestamp.
func (ts *TimestampSigner) UnsignWithTimestamp(signedValue string, maxAge time.Duration) (string, time.Time, error) {
	val, signedAt, err := ts.UnsignAnyAge(signedValue)
	if err != nil {
		return "", time.Time{}, err
	}

	now := ts.clock().UTC()
	age := now.Sub(signedAt)
	if maxAge < 0 || age > maxAge {
		return "", time.Time{}, &ExpiredError{Age: age, MaxAge: maxAge}
	}
	return val, signedAt, nil
}

// UnsignAnyAge verifies the cryptographic signature and parses the embedded
// timestamp without enforcing a maximum age.
func (ts *TimestampSigner) UnsignAnyAge(signedValue string) (string, time.Time, error) {
	unsigned, err := ts.signer.Unsign(signedValue)
	if err != nil {
		return "", time.Time{}, err
	}

	idx := strings.LastIndex(unsigned, ts.signer.sep)
	if idx < 0 {
		return "", time.Time{}, fmt.Errorf("%w: missing timestamp", ErrBadSignature)
	}

	value := unsigned[:idx]
	stampRaw := unsigned[idx+len(ts.signer.sep):]
	unixSec, err := DecodeBase62(stampRaw)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: invalid timestamp: %v", ErrBadSignature, err)
	}
	return value, time.Unix(unixSec, 0).UTC(), nil
}

// SignBytes encodes data (with optional zlib compression) and signs it with a timestamp.
func (ts *TimestampSigner) SignBytes(data []byte, compress bool) (string, error) {
	encoded, err := encodePayload(data, compress)
	if err != nil {
		return "", err
	}
	return ts.Sign(encoded), nil
}

// UnsignBytes verifies the timestamped signature and decodes the payload.
func (ts *TimestampSigner) UnsignBytes(signed string, maxAge time.Duration) ([]byte, error) {
	raw, err := ts.Unsign(signed, maxAge)
	if err != nil {
		return nil, err
	}
	return decodePayload(raw, ts.signer.maxDecompress)
}

// SignTimestampedObject marshals obj to JSON and signs it with ts.
func SignTimestampedObject[T any](ts *TimestampSigner, obj T, compress bool) (string, error) {
	if ts == nil {
		return "", ErrEmptyKey
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("signing: marshaling object: %w", err)
	}
	return ts.SignBytes(data, compress)
}

// UnsignTimestampedObject verifies signed with ts (enforcing maxAge) and
// unmarshals the JSON payload into T.
func UnsignTimestampedObject[T any](ts *TimestampSigner, signed string, maxAge time.Duration) (T, error) {
	var zero T
	if ts == nil {
		return zero, ErrEmptyKey
	}
	data, err := ts.UnsignBytes(signed, maxAge)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return zero, fmt.Errorf("%w: decoding object: %v", ErrBadSignature, err)
	}
	return out, nil
}

// Dumps serializes obj to JSON, optionally compresses it (via WithCompress(true)),
// and signs it with a TimestampSigner using key and opts.
func Dumps[T any](key []byte, obj T, opts ...Option) (string, error) {
	ts, err := NewTimestampSigner(key, opts...)
	if err != nil {
		return "", err
	}
	var cfg signerConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return SignTimestampedObject(ts, obj, cfg.compress)
}

// Loads verifies a token produced by Dumps against key, opts, and maxAge, and
// unmarshals the JSON payload into T.
func Loads[T any](key []byte, signed string, maxAge time.Duration, opts ...Option) (T, error) {
	var zero T
	ts, err := NewTimestampSigner(key, opts...)
	if err != nil {
		return zero, err
	}
	return UnsignTimestampedObject[T](ts, signed, maxAge)
}

// EncodeBase62 encodes a signed 64-bit integer into compact URL-safe Base62.
func EncodeBase62(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	var u uint64
	if neg {
		u = uint64(-(n + 1)) + 1
	} else {
		u = uint64(n)
	}

	var buf [16]byte
	pos := len(buf)
	for u > 0 {
		pos--
		buf[pos] = base62Alphabet[u%62]
		u /= 62
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

// DecodeBase62 decodes a Base62 string produced by EncodeBase62.
func DecodeBase62(s string) (int64, error) {
	if s == "" {
		return 0, errors.New("empty base62 string")
	}
	neg := false
	if s[0] == '-' {
		neg = true
		s = s[1:]
		if s == "" {
			return 0, errors.New("invalid base62 sign")
		}
	}

	var acc uint64
	for i := 0; i < len(s); i++ {
		digit := base62Digit(s[i])
		if digit < 0 {
			return 0, fmt.Errorf("invalid base62 character %q", s[i])
		}
		if acc > (math.MaxUint64-uint64(digit))/62 {
			return 0, errors.New("base62 overflow")
		}
		acc = acc*62 + uint64(digit)
	}

	if neg {
		if acc > math.MaxInt64+1 {
			return 0, errors.New("base62 int64 underflow")
		}
		if acc == math.MaxInt64+1 {
			return math.MinInt64, nil
		}
		return -int64(acc), nil
	}
	if acc > math.MaxInt64 {
		return 0, errors.New("base62 int64 overflow")
	}
	return int64(acc), nil
}

func base62Digit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 36
	default:
		return -1
	}
}

// deriveSigningKey computes a domain-separated 32-byte HMAC key using length-prefixed
// SHA-256 over (salt, "butterfly-signer-v1", key) so distinct (salt, key) tuples can
// never collide across concatenation boundaries.
func deriveSigningKey(salt string, key []byte) []byte {
	const domain = "butterfly-signer-v1"
	h := sha256.New()
	var lenBuf [8]byte

	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(domain)))
	h.Write(lenBuf[:])
	h.Write([]byte(domain))

	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(salt)))
	h.Write(lenBuf[:])
	h.Write([]byte(salt))

	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(key)))
	h.Write(lenBuf[:])
	h.Write(key)

	return h.Sum(nil)
}

func computeRawMAC(derivedKey []byte, value string) []byte {
	mac := hmac.New(sha256.New, derivedKey)
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

func computeSignature(derivedKey []byte, value string) string {
	return base64.RawURLEncoding.EncodeToString(computeRawMAC(derivedKey, value))
}

func verifyRawMAC(derivedKey []byte, value string, sigBytes []byte) bool {
	expected := computeRawMAC(derivedKey, value)
	return hmac.Equal(expected, sigBytes)
}

// isSafeSeparator rejects empty separators or separators composed exclusively of
// URL-safe Base64/Base62 characters ([A-Za-z0-9-_=]), mirroring Django's _SEP_UNSAFE.
func isSafeSeparator(sep string) bool {
	if sep == "" {
		return false
	}
	for i := 0; i < len(sep); i++ {
		c := sep[i]
		unsafe := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '='
		if !unsafe {
			return true
		}
	}
	return false
}

func encodePayload(data []byte, compress bool) (string, error) {
	isCompressed := false
	payload := data
	if compress {
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		if _, err := zw.Write(data); err != nil {
			_ = zw.Close()
			return "", fmt.Errorf("signing: compressing payload: %w", err)
		}
		if err := zw.Close(); err != nil {
			return "", fmt.Errorf("signing: finalizing compressed payload: %w", err)
		}
		if buf.Len() < len(data)-1 {
			payload = buf.Bytes()
			isCompressed = true
		}
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	if isCompressed {
		return "." + encoded, nil
	}
	return encoded, nil
}

func decodePayload(raw string, maxDecompress int64) ([]byte, error) {
	decompress := false
	if strings.HasPrefix(raw, ".") {
		decompress = true
		raw = raw[1:]
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 payload", ErrBadSignature)
	}
	if !decompress {
		return decoded, nil
	}

	zr, err := zlib.NewReader(bytes.NewReader(decoded))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid compressed payload", ErrBadSignature)
	}
	defer func() { _ = zr.Close() }()

	limit := maxDecompress
	if limit <= 0 {
		limit = DefaultMaxDecompressedBytes
	}
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: decompressing payload", ErrBadSignature)
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrPayloadTooLarge, limit)
	}
	return out, nil
}
