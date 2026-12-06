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

package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"butterfly/signing"
)

const (
	localPresignSalt  = "butterfly.storage.local.presign"
	localTempPrefix   = ".bf-tmp-"
	presignQueryParam = "token"
)

// LocalConfig configures LocalStorage.
type LocalConfig struct {
	// RootDir is the filesystem directory where objects are stored (created if missing).
	RootDir string
	// BaseURL is the public base URL where LocalStorage.Handler() is mounted
	// (e.g. "https://api.example.com/storage" or "/storage") for presigned URLs.
	BaseURL string
	// Signer signs presigned URLs. If nil and SigningKey is provided, a
	// TimestampSigner is constructed automatically with localPresignSalt.
	Signer *signing.TimestampSigner
	// SigningKey is used to create a TimestampSigner when Signer is nil.
	SigningKey []byte
	// DefaultPresignExpiry defaults to 15m.
	DefaultPresignExpiry time.Duration
	// MaxPresignExpiry defaults to 7d.
	MaxPresignExpiry time.Duration
	// Clock overrides the clock used for presign expiry checks (for tests).
	Clock func() time.Time
}

// LocalStorage is a single-node filesystem Storage backend hardened with Go's
// os.Root kernel-level directory confinement and HMAC-signed presigned URLs.
type LocalStorage struct {
	rootDir       string
	root          *os.Root
	baseURL       string
	signer        *signing.TimestampSigner
	defaultExpiry time.Duration
	maxExpiry     time.Duration
	clock         func() time.Time
}

var (
	_ Storage   = (*LocalStorage)(nil)
	_ Presigner = (*LocalStorage)(nil)
)

// NewLocalStorage creates (if needed) and opens a confined LocalStorage rooted at cfg.RootDir.
func NewLocalStorage(cfg LocalConfig) (*LocalStorage, error) {
	rootDir := strings.TrimSpace(cfg.RootDir)
	if rootDir == "" {
		return nil, fmt.Errorf("%w: local storage root_dir is required", ErrInvalidConfig)
	}

	if err := os.MkdirAll(rootDir, 0o750); err != nil {
		return nil, fmt.Errorf("creating local storage directory %q: %w", rootDir, err)
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolving local storage directory %q: %w", rootDir, err)
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, fmt.Errorf("opening os.Root at %q: %w", absRoot, err)
	}

	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	signer := cfg.Signer
	if signer == nil && len(cfg.SigningKey) > 0 {
		var err error
		signer, err = signing.NewTimestampSigner(
			cfg.SigningKey,
			signing.WithSalt(localPresignSalt),
			signing.WithClock(clock),
		)
		if err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("initializing local storage presigner: %w", err)
		}
	}

	return &LocalStorage{
		rootDir:       absRoot,
		root:          root,
		baseURL:       strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		signer:        signer,
		defaultExpiry: cfg.DefaultPresignExpiry,
		maxExpiry:     cfg.MaxPresignExpiry,
		clock:         clock,
	}, nil
}

// RootDir returns the absolute path of the storage root directory.
func (s *LocalStorage) RootDir() string { return s.rootDir }

// Close closes the underlying os.Root directory handle.
func (s *LocalStorage) Close() error {
	if s == nil || s.root == nil {
		return nil
	}
	return s.root.Close()
}

// Put writes r atomically to key inside the confined root directory, creating
// parent subdirectories as needed and returning computed size and SHA-256 ETag.
func (s *LocalStorage) Put(ctx context.Context, key string, r io.Reader, opts ...PutOption) (*ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	clean, err := CleanKey(key)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: reader must not be nil", ErrInvalidConfig)
	}
	o := resolvePutOptions(opts)

	dir := path.Dir(clean)
	if dir != "." && dir != "" {
		if err := s.root.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("creating parent directories for %q: %w", clean, err)
		}
	}

	tmpName := localTempPrefix + uuid.NewString()
	if dir != "." && dir != "" {
		tmpName = dir + "/" + tmpName
	}

	tmpFile, err := s.root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		return nil, fmt.Errorf("creating temp file for %q: %w", clean, err)
	}
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = s.root.Remove(tmpName)
	}

	hasher := sha256.New()
	var sniffBuf [512]byte
	sniffLen := 0
	src := r
	if o.MaxBytes > 0 {
		src = io.LimitReader(r, o.MaxBytes+1)
	}

	mw := io.MultiWriter(tmpFile, hasher)
	var written int64
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			cleanupTmp()
			return nil, err
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if sniffLen < len(sniffBuf) {
				n := copy(sniffBuf[sniffLen:], buf[:nr])
				sniffLen += n
			}
			nw, werr := mw.Write(buf[:nr])
			written += int64(nw)
			if o.MaxBytes > 0 && written > o.MaxBytes {
				cleanupTmp()
				return nil, fmt.Errorf("%w: limit %d bytes", ErrPayloadTooLarge, o.MaxBytes)
			}
			if werr != nil {
				cleanupTmp()
				return nil, fmt.Errorf("writing %q: %w", clean, werr)
			}
			if nw != nr {
				cleanupTmp()
				return nil, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			cleanupTmp()
			return nil, fmt.Errorf("reading upload for %q: %w", clean, rerr)
		}
	}

	if err := tmpFile.Sync(); err != nil {
		cleanupTmp()
		return nil, fmt.Errorf("syncing %q: %w", clean, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = s.root.Remove(tmpName)
		return nil, fmt.Errorf("closing temp file for %q: %w", clean, err)
	}
	if err := s.root.Rename(tmpName, clean); err != nil {
		_ = s.root.Remove(tmpName)
		return nil, fmt.Errorf("committing %q: %w", clean, err)
	}

	fi, err := s.root.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("stating %q: %w", clean, err)
	}

	ct := o.ContentType
	if ct == "" {
		ct = detectContentType(clean, sniffBuf[:sniffLen])
	}

	return &ObjectInfo{
		Key:          clean,
		Size:         written,
		ContentType:  ct,
		ETag:         `"` + hex.EncodeToString(hasher.Sum(nil)) + `"`,
		LastModified: fi.ModTime().UTC(),
		Metadata:     o.Metadata,
	}, nil
}

// Open opens key for reading inside the confined os.Root and returns its metadata.
func (s *LocalStorage) Open(ctx context.Context, key string) (io.ReadCloser, *ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	clean, err := CleanKey(key)
	if err != nil {
		return nil, nil, err
	}

	f, err := s.root.Open(clean)
	if err != nil {
		return nil, nil, mapLocalErr(err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, mapLocalErr(err)
	}
	if fi.IsDir() {
		_ = f.Close()
		return nil, nil, ErrNotFound
	}

	etag, ct, err := computeFileETagAndType(f, clean)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, nil, err
	}

	info := &ObjectInfo{
		Key:          clean,
		Size:         fi.Size(),
		ContentType:  ct,
		ETag:         etag,
		LastModified: fi.ModTime().UTC(),
	}
	return f, info, nil
}

// Stat returns metadata for key without returning a reader.
func (s *LocalStorage) Stat(ctx context.Context, key string) (*ObjectInfo, error) {
	rc, info, err := s.Open(ctx, key)
	if err != nil {
		return nil, err
	}
	_ = rc.Close()
	return info, nil
}

// Delete removes key from the confined root directory. Deleting a nonexistent
// key succeeds idempotently (matching S3 DeleteObject semantics).
func (s *LocalStorage) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	clean, err := CleanKey(key)
	if err != nil {
		return err
	}
	if err := s.root.Remove(clean); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return mapLocalErr(err)
	}
	return nil
}

// Exists reports whether key exists as a regular file inside LocalStorage.
func (s *LocalStorage) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	clean, err := CleanKey(key)
	if err != nil {
		return false, err
	}
	fi, err := s.root.Stat(clean)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, mapLocalErr(err)
	}
	return !fi.IsDir(), nil
}

// List walks the confined root filesystem and returns all objects matching prefix.
func (s *LocalStorage) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cleanPrefix, err := CleanPrefix(prefix)
	if err != nil {
		return nil, err
	}

	var out []ObjectInfo
	rootFS := s.root.FS()
	err = fs.WalkDir(rootFS, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasPrefix(path.Base(p), localTempPrefix) {
			return nil
		}
		if cleanPrefix != "" && p != cleanPrefix && !strings.HasPrefix(p, cleanPrefix+"/") {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, ObjectInfo{
			Key:          p,
			Size:         fi.Size(),
			ContentType:  detectContentType(p, nil),
			LastModified: fi.ModTime().UTC(),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing local storage: %w", err)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

type localPresignClaims struct {
	Method             string `json:"m"`
	Key                string `json:"k"`
	ContentType        string `json:"ct,omitempty"`
	ContentDisposition string `json:"cd,omitempty"`
	MaxBytes           int64  `json:"max,omitempty"`
	ExpiresUnix        int64  `json:"exp"`
}

// PresignGet generates a tamper-proof, expiring download URL served by LocalStorage.Handler().
func (s *LocalStorage) PresignGet(ctx context.Context, key string, opts ...PresignOption) (*PresignedURL, error) {
	return s.presign(ctx, http.MethodGet, key, opts...)
}

// PresignPut generates a tamper-proof, expiring upload URL served by LocalStorage.Handler().
func (s *LocalStorage) PresignPut(ctx context.Context, key string, opts ...PresignOption) (*PresignedURL, error) {
	return s.presign(ctx, http.MethodPut, key, opts...)
}

func (s *LocalStorage) presign(ctx context.Context, method, key string, opts ...PresignOption) (*PresignedURL, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.signer == nil {
		return nil, ErrPresignNotSupported
	}
	clean, err := CleanKey(key)
	if err != nil {
		return nil, err
	}
	o, err := resolvePresignOptions(opts, s.defaultExpiry, s.maxExpiry)
	if err != nil {
		return nil, err
	}

	expiresAt := s.clock().UTC().Add(o.Expiry)
	claims := localPresignClaims{
		Method:             method,
		Key:                clean,
		ContentType:        o.ContentType,
		ContentDisposition: o.ContentDisposition,
		MaxBytes:           o.MaxBytes,
		ExpiresUnix:        expiresAt.Unix(),
	}

	tok, err := signing.SignTimestampedObject(s.signer, claims, false)
	if err != nil {
		return nil, fmt.Errorf("signing local presigned URL: %w", err)
	}

	q := url.Values{}
	q.Set(presignQueryParam, tok)
	base := s.baseURL
	if base == "" {
		base = "/storage"
	}
	fullURL := base + "/" + encodePathSegments(clean) + "?" + q.Encode()

	var headers map[string]string
	if method == http.MethodPut && o.ContentType != "" {
		headers = map[string]string{"Content-Type": o.ContentType}
	}
	return &PresignedURL{
		URL:       fullURL,
		Method:    method,
		Headers:   headers,
		ExpiresAt: expiresAt,
	}, nil
}

// Handler returns an http.Handler that validates HMAC-signed presigned URLs
// generated by PresignGet and PresignPut and serves direct GET/HEAD downloads
// and PUT uploads against LocalStorage.
func (s *LocalStorage) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.signer == nil {
			http.Error(w, "presigned URLs disabled", http.StatusNotFound)
			return
		}
		tok := strings.TrimSpace(r.URL.Query().Get(presignQueryParam))
		if tok == "" {
			http.Error(w, "missing signature token", http.StatusForbidden)
			return
		}

		maxAge := s.maxExpiry
		if maxAge <= 0 {
			maxAge = MaxPresignExpiry
		}
		claims, err := signing.UnsignTimestampedObject[localPresignClaims](s.signer, tok, maxAge)
		if err != nil {
			http.Error(w, "invalid or expired signature", http.StatusForbidden)
			return
		}
		if s.clock().UTC().Unix() > claims.ExpiresUnix {
			http.Error(w, "presigned URL expired", http.StatusForbidden)
			return
		}

		// Verify URL path matches the signed object key if a key segment was present.
		reqPath := strings.TrimPrefix(r.URL.Path, "/")
		if s.baseURL != "" {
			if u, err := url.Parse(s.baseURL); err == nil {
				prefix := strings.Trim(u.Path, "/")
				if prefix != "" && strings.HasPrefix(reqPath, prefix+"/") {
					reqPath = strings.TrimPrefix(reqPath, prefix+"/")
				}
			}
		} else if strings.HasPrefix(reqPath, "storage/") {
			reqPath = strings.TrimPrefix(reqPath, "storage/")
		}
		if reqPath != "" && reqPath != claims.Key {
			http.Error(w, "key mismatch", http.StatusForbidden)
			return
		}

		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if claims.Method != http.MethodGet {
				http.Error(w, "method not allowed for token", http.StatusForbidden)
				return
			}
			rc, info, err := s.Open(r.Context(), claims.Key)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					http.Error(w, "object not found", http.StatusNotFound)
					return
				}
				http.Error(w, "storage error", http.StatusInternalServerError)
				return
			}
			defer func() { _ = rc.Close() }()

			w.Header().Set("X-Content-Type-Options", "nosniff")
			if info.ContentType != "" {
				w.Header().Set("Content-Type", info.ContentType)
			}
			if info.ETag != "" {
				w.Header().Set("ETag", info.ETag)
				if matchIfNoneMatch(r.Header.Get("If-None-Match"), info.ETag) {
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
			if claims.ContentDisposition != "" {
				w.Header().Set("Content-Disposition", claims.ContentDisposition)
			} else if cd := mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(claims.Key)}); cd != "" {
				w.Header().Set("Content-Disposition", cd)
			}
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = io.Copy(w, rc)
			}

		case http.MethodPut:
			if claims.Method != http.MethodPut {
				http.Error(w, "method not allowed for token", http.StatusForbidden)
				return
			}
			if claims.ContentType != "" {
				reqCT := strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])
				wantCT := strings.TrimSpace(strings.Split(claims.ContentType, ";")[0])
				if !strings.EqualFold(reqCT, wantCT) {
					http.Error(w, "content-type mismatch", http.StatusBadRequest)
					return
				}
			}

			body := io.Reader(r.Body)
			var putOpts []PutOption
			if claims.ContentType != "" {
				putOpts = append(putOpts, WithContentType(claims.ContentType))
			} else if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
				putOpts = append(putOpts, WithContentType(ct))
			}
			if claims.MaxBytes > 0 {
				putOpts = append(putOpts, WithMaxBytes(claims.MaxBytes))
			}

			info, err := s.Put(r.Context(), claims.Key, body, putOpts...)
			if err != nil {
				if errors.Is(err, ErrPayloadTooLarge) {
					http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
					return
				}
				http.Error(w, "upload failed", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if info.ETag != "" {
				w.Header().Set("ETag", info.ETag)
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(info)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func computeFileETagAndType(f *os.File, key string) (string, string, error) {
	h := sha256.New()
	var sniff [512]byte
	sniffN := 0
	buf := make([]byte, 32*1024)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			if sniffN < len(sniff) {
				sniffN += copy(sniff[sniffN:], buf[:n])
			}
			h.Write(buf[:n])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", "", err
		}
	}
	etag := `"` + hex.EncodeToString(h.Sum(nil)) + `"`
	ct := detectContentType(key, sniff[:sniffN])
	return etag, ct, nil
}

func detectContentType(key string, sample []byte) string {
	if ext := path.Ext(key); ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	if len(sample) > 0 {
		return http.DetectContentType(sample)
	}
	return "application/octet-stream"
}

func mapLocalErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	// os.Root reports escapes via path errors containing "escapes from parent".
	if strings.Contains(strings.ToLower(err.Error()), "escapes") {
		return fmt.Errorf("%w: %w", ErrInvalidKey, ErrPathTraversal)
	}
	return err
}

func encodePathSegments(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func matchIfNoneMatch(header, etag string) bool {
	if header == "" || etag == "" {
		return false
	}
	normTarget := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, candidate := range strings.Split(header, ",") {
		c := strings.TrimSpace(candidate)
		if c == "*" {
			return true
		}
		if strings.TrimPrefix(c, "W/") == normTarget {
			return true
		}
	}
	return false
}
