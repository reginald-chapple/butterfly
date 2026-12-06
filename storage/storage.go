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

// Package storage provides Butterfly's pluggable object/file storage
// abstractions (LocalStorage with os.Root containment and S3Storage for AWS S3,
// Cloudflare R2, and MinIO), including presigned upload/download URLs for
// Flutter and Angular media workflows.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"strings"
	"time"
)

const (
	// DefaultPresignExpiry is the default lifetime for presigned upload/download URLs.
	DefaultPresignExpiry = 15 * time.Minute
	// MaxPresignExpiry is the AWS SigV4 maximum presigned URL lifetime (7 days).
	MaxPresignExpiry = 7 * 24 * time.Hour
	// MaxKeyLength bounds logical object key length (matching S3's 1024-byte limit).
	MaxKeyLength = 1024
)

// Sentinel errors returned by storage backends.
var (
	ErrNotFound            = errors.New("storage: object not found")
	ErrInvalidKey          = errors.New("storage: invalid object key")
	ErrPathTraversal       = errors.New("storage: path traversal rejected")
	ErrPresignNotSupported = errors.New("storage: presigned URLs not configured")
	ErrInvalidExpiry       = errors.New("storage: presign expiry must be between 1s and 7d")
	ErrInvalidSignature    = errors.New("storage: invalid or expired presigned URL")
	ErrPayloadTooLarge     = errors.New("storage: object exceeds maximum allowed size")
	ErrUnsafeEndpoint      = errors.New("storage: unsafe or blocked endpoint URL")
	ErrInvalidConfig       = errors.New("storage: invalid backend configuration")
)

// ObjectInfo describes metadata for a stored object.
type ObjectInfo struct {
	Key          string            `json:"key"`
	Size         int64             `json:"size"`
	ContentType  string            `json:"content_type,omitempty"`
	ETag         string            `json:"etag,omitempty"`
	LastModified time.Time         `json:"last_modified"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// PutOptions configures a Storage.Put operation.
type PutOptions struct {
	ContentType string
	Metadata    map[string]string
	MaxBytes    int64
}

// PutOption mutates PutOptions.
type PutOption func(*PutOptions)

// WithContentType sets the explicit MIME Content-Type for the stored object.
func WithContentType(ct string) PutOption {
	return func(o *PutOptions) { o.ContentType = strings.TrimSpace(ct) }
}

// WithMetadata attaches user-defined key/value metadata to the stored object.
func WithMetadata(meta map[string]string) PutOption {
	return func(o *PutOptions) {
		if len(meta) == 0 {
			return
		}
		if o.Metadata == nil {
			o.Metadata = make(map[string]string, len(meta))
		}
		for k, v := range meta {
			o.Metadata[k] = v
		}
	}
}

// WithMaxBytes enforces a hard upload size cap during Put.
func WithMaxBytes(n int64) PutOption {
	return func(o *PutOptions) {
		if n > 0 {
			o.MaxBytes = n
		}
	}
}

// PresignOptions configures presigned GET/PUT URL generation.
type PresignOptions struct {
	Expiry             time.Duration
	ContentType        string
	ContentDisposition string
	MaxBytes           int64
}

// PresignOption mutates PresignOptions.
type PresignOption func(*PresignOptions)

// WithExpiry sets the presigned URL validity duration (1s..7d, default 15m).
func WithExpiry(d time.Duration) PresignOption {
	return func(o *PresignOptions) { o.Expiry = d }
}

// WithPresignContentType constrains the Content-Type required on a presigned PUT upload.
func WithPresignContentType(ct string) PresignOption {
	return func(o *PresignOptions) { o.ContentType = strings.TrimSpace(ct) }
}

// WithContentDisposition sets the Content-Disposition header for a presigned GET download.
func WithContentDisposition(disp string) PresignOption {
	return func(o *PresignOptions) { o.ContentDisposition = strings.TrimSpace(disp) }
}

// WithPresignMaxBytes constrains the maximum upload size enforced on LocalStorage presigned PUTs.
func WithPresignMaxBytes(n int64) PresignOption {
	return func(o *PresignOptions) {
		if n > 0 {
			o.MaxBytes = n
		}
	}
}

// PresignedURL describes a time-limited upload or download URL ready for
// Flutter/Angular direct client media transfers.
type PresignedURL struct {
	URL       string            `json:"url"`
	Method    string            `json:"method"`
	Headers   map[string]string `json:"headers,omitempty"`
	ExpiresAt time.Time         `json:"expires_at"`
}

// Storage is Butterfly's backend-agnostic object storage interface.
type Storage interface {
	Put(ctx context.Context, key string, r io.Reader, opts ...PutOption) (*ObjectInfo, error)
	Open(ctx context.Context, key string) (io.ReadCloser, *ObjectInfo, error)
	Stat(ctx context.Context, key string) (*ObjectInfo, error)
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
	List(ctx context.Context, prefix string) ([]ObjectInfo, error)
}

// Presigner generates time-limited presigned GET and PUT URLs for direct
// client-to-storage downloads and uploads.
type Presigner interface {
	PresignGet(ctx context.Context, key string, opts ...PresignOption) (*PresignedURL, error)
	PresignPut(ctx context.Context, key string, opts ...PresignOption) (*PresignedURL, error)
}

// CleanKey validates and normalizes a logical object key, strictly rejecting
// path traversal, absolute paths, backslashes, NUL/control bytes, Windows drive
// prefixes, and hidden temporary markers.
func CleanKey(raw string) (string, error) {
	if raw == "" || len(raw) > MaxKeyLength {
		return "", fmt.Errorf("%w: key length must be between 1 and %d", ErrInvalidKey, MaxKeyLength)
	}
	if err := checkRawKeySafety(raw); err != nil {
		return "", err
	}

	// Reject URL-encoded traversal attempts such as %2e%2e or %2f or %5c or %00.
	if decoded, err := url.PathUnescape(raw); err == nil && decoded != raw {
		if err := checkRawKeySafety(decoded); err != nil {
			return "", err
		}
	}

	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return "", fmt.Errorf("%w: %w", ErrInvalidKey, ErrPathTraversal)
	}

	segments := strings.Split(raw, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: %w", ErrInvalidKey, ErrPathTraversal)
		}
		if strings.Contains(seg, ":") {
			return "", fmt.Errorf("%w: colon not permitted in segment %q", ErrInvalidKey, seg)
		}
	}

	cleaned := path.Clean(raw)
	if cleaned != raw || !fs.ValidPath(cleaned) {
		return "", fmt.Errorf("%w: %w", ErrInvalidKey, ErrPathTraversal)
	}
	return cleaned, nil
}

// CleanPrefix validates a listing prefix (empty string means list all objects).
func CleanPrefix(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	trimmed := strings.TrimRight(raw, "/")
	if trimmed == "" {
		return "", fmt.Errorf("%w: %w", ErrInvalidKey, ErrPathTraversal)
	}
	return CleanKey(trimmed)
}

func checkRawKeySafety(s string) error {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: control character rejected", ErrInvalidKey)
		}
		if c == '\\' {
			return fmt.Errorf("%w: %w", ErrInvalidKey, ErrPathTraversal)
		}
	}
	if strings.Contains(s, "..") {
		for _, seg := range strings.Split(s, "/") {
			if seg == ".." {
				return fmt.Errorf("%w: %w", ErrInvalidKey, ErrPathTraversal)
			}
		}
	}
	return nil
}

func resolvePresignOptions(opts []PresignOption, defExpiry, maxExpiry time.Duration) (PresignOptions, error) {
	if defExpiry <= 0 {
		defExpiry = DefaultPresignExpiry
	}
	if maxExpiry <= 0 || maxExpiry > MaxPresignExpiry {
		maxExpiry = MaxPresignExpiry
	}

	o := PresignOptions{Expiry: defExpiry}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.Expiry < time.Second || o.Expiry > maxExpiry {
		return PresignOptions{}, ErrInvalidExpiry
	}
	if strings.ContainsAny(o.ContentType, "\r\n\x00") || strings.ContainsAny(o.ContentDisposition, "\r\n\x00") {
		return PresignOptions{}, fmt.Errorf("%w: header injection rejected", ErrInvalidKey)
	}
	return o, nil
}

func resolvePutOptions(opts []PutOption) PutOptions {
	var o PutOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}
