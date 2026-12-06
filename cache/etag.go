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

package cache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"

	"butterfly/api"
)

// DefaultETagMaxBufferBytes bounds response body buffering for automatic ETag
// generation (2 MiB). Larger responses automatically stream through unbuffered.
const DefaultETagMaxBufferBytes = 2 << 20

// ETagConfig configures Butterfly's RFC 9110 ETag / If-None-Match middleware.
type ETagConfig struct {
	// Weak emits weak entity tags (`W/"..."`, default true) recommended for
	// dynamic JSON API responses that may also be compressed by outer middleware.
	Weak bool
	// MaxBufferBytes limits in-memory response buffering (default 2 MiB).
	// Responses exceeding this limit flush and stream directly without computing an ETag.
	MaxBufferBytes int
	// DefaultCacheControl sets a Cache-Control header when the handler does not
	// explicitly set one (optional).
	DefaultCacheControl string
}

// DefaultETagConfig returns RFC 9110 defaults for JSON API conditional requests.
func DefaultETagConfig() ETagConfig {
	return ETagConfig{
		Weak:           true,
		MaxBufferBytes: DefaultETagMaxBufferBytes,
	}
}

// ETagOption customizes ETag middleware construction.
type ETagOption func(*ETagConfig)

// WithStrongETag emits strong entity tags (`"..."`) instead of weak (`W/"..."`).
func WithStrongETag() ETagOption {
	return func(c *ETagConfig) { c.Weak = false }
}

// WithETagMaxBufferBytes overrides the maximum buffered response size.
func WithETagMaxBufferBytes(n int) ETagOption {
	return func(c *ETagConfig) {
		if n > 0 {
			c.MaxBufferBytes = n
		}
	}
}

// WithDefaultCacheControl sets a fallback Cache-Control header on 200/304 responses.
func WithDefaultCacheControl(val string) ETagOption {
	return func(c *ETagConfig) { c.DefaultCacheControl = strings.TrimSpace(val) }
}

// ETag returns an HTTP middleware that automatically computes RFC 9110 entity
// tags on GET/HEAD 200 OK responses and evaluates client If-None-Match headers
// to return 304 Not Modified without transmitting the response body.
func ETag(opts ...ETagOption) api.Middleware {
	cfg := DefaultETagConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return ETagWithConfig(cfg)
}

// ETagWithConfig returns an ETag / If-None-Match middleware configured by cfg.
func ETagWithConfig(cfg ETagConfig) api.Middleware {
	maxBuf := cfg.MaxBufferBytes
	if maxBuf <= 0 {
		maxBuf = DefaultETagMaxBufferBytes
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				next.ServeHTTP(w, r)
				return
			}

			rec := &etagResponseWriter{
				ResponseWriter: w,
				header:         make(http.Header),
				maxBuf:         maxBuf,
				status:         http.StatusOK,
			}

			next.ServeHTTP(rec, r)

			// If response exceeded MaxBufferBytes, it already streamed directly to w.
			if rec.bypassed {
				return
			}

			// Copy buffered headers to underlying writer.
			copyHeaders(w.Header(), rec.header)

			if rec.status != http.StatusOK {
				w.WriteHeader(rec.status)
				if r.Method != http.MethodHead && rec.buf.Len() > 0 {
					_, _ = w.Write(rec.buf.Bytes())
				}
				return
			}

			if cfg.DefaultCacheControl != "" && w.Header().Get("Cache-Control") == "" {
				w.Header().Set("Cache-Control", cfg.DefaultCacheControl)
			}

			etag := strings.TrimSpace(w.Header().Get("ETag"))
			if etag == "" && rec.buf.Len() > 0 {
				etag = ComputeETag(rec.buf.Bytes(), cfg.Weak)
				w.Header().Set("ETag", etag)
			}

			if etag != "" && MatchIfNoneMatch(r.Header.Get("If-None-Match"), etag) {
				w.Header().Del("Content-Length")
				w.Header().Del("Content-Type")
				w.Header().Del("Content-Encoding")
				w.WriteHeader(http.StatusNotModified)
				return
			}

			if r.Method == http.MethodHead {
				if rec.buf.Len() > 0 && w.Header().Get("Content-Length") == "" {
					w.Header().Set("Content-Length", strconv.Itoa(rec.buf.Len()))
				}
				w.WriteHeader(http.StatusOK)
				return
			}

			w.WriteHeader(http.StatusOK)
			if rec.buf.Len() > 0 {
				_, _ = w.Write(rec.buf.Bytes())
			}
		})
	}
}

// ComputeETag computes a deterministic SHA-256-based RFC 9110 ETag for body.
func ComputeETag(body []byte, weak bool) string {
	sum := sha256.Sum256(body)
	// First 16 bytes (128 bits = 32 hex chars) provides strong collision resistance with compact header size.
	tag := `"` + hex.EncodeToString(sum[:16]) + `"`
	if weak {
		return "W/" + tag
	}
	return tag
}

// MatchIfNoneMatch evaluates an RFC 9110 §13.1.2 If-None-Match header against
// etag using the weak comparison function (§8.8.3.2).
func MatchIfNoneMatch(header, etag string) bool {
	if strings.TrimSpace(header) == "" || strings.TrimSpace(etag) == "" {
		return false
	}
	targetOpaque := stripWeakPrefix(strings.TrimSpace(etag))
	if targetOpaque == "" {
		return false
	}

	for _, part := range splitETagList(header) {
		cand := strings.TrimSpace(part)
		if cand == "*" {
			return true
		}
		if stripWeakPrefix(cand) == targetOpaque {
			return true
		}
	}
	return false
}

func stripWeakPrefix(tag string) string {
	return strings.TrimPrefix(tag, "W/")
}

// splitETagList splits comma-separated ETags without breaking inside quoted strings.
func splitETagList(s string) []string {
	var parts []string
	start := 0
	inQuotes := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

type etagResponseWriter struct {
	http.ResponseWriter
	header      http.Header
	buf         bytes.Buffer
	maxBuf      int
	status      int
	wroteHeader bool
	bypassed    bool
}

func (w *etagResponseWriter) Header() http.Header {
	if w.bypassed {
		return w.ResponseWriter.Header()
	}
	return w.header
}

func (w *etagResponseWriter) WriteHeader(code int) {
	if w.bypassed {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *etagResponseWriter) Write(p []byte) (int, error) {
	if w.bypassed {
		return w.ResponseWriter.Write(p)
	}
	if !w.wroteHeader {
		w.wroteHeader = true
		w.status = http.StatusOK
	}
	if w.buf.Len()+len(p) > w.maxBuf {
		w.bypass()
		return w.ResponseWriter.Write(p)
	}
	return w.buf.Write(p)
}

func (w *etagResponseWriter) Flush() {
	if !w.bypassed {
		w.bypass()
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *etagResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *etagResponseWriter) bypass() {
	if w.bypassed {
		return
	}
	w.bypassed = true
	copyHeaders(w.ResponseWriter.Header(), w.header)
	w.ResponseWriter.WriteHeader(w.status)
	if w.buf.Len() > 0 {
		_, _ = w.ResponseWriter.Write(w.buf.Bytes())
		w.buf.Reset()
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		dst[k] = append([]string(nil), vals...)
	}
}
