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

package storage_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/storage"
	"butterfly/testkit"
)

func TestLocalStorage_CRUDAndPathTraversalDefense(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	rootDir := t.TempDir()
	store, err := storage.NewLocalStorage(storage.LocalConfig{
		RootDir:    rootDir,
		SigningKey: []byte("local-storage-test-signing-key-32b!"),
	})
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	// 1. Put, Exists, Stat, Open, List, Delete round-trip.
	info, err := store.Put(ctx, "avatars/user-1/pic.png", strings.NewReader("fake-png-bytes"),
		storage.WithContentType("image/png"),
	)
	require.NoError(t, err)
	assert.Equal(t, "avatars/user-1/pic.png", info.Key)
	assert.Equal(t, int64(14), info.Size)
	assert.Equal(t, "image/png", info.ContentType)
	assert.NotEmpty(t, info.ETag)

	exists, err := store.Exists(ctx, "avatars/user-1/pic.png")
	require.NoError(t, err)
	assert.True(t, exists)

	rc, openInfo, err := store.Open(ctx, "avatars/user-1/pic.png")
	require.NoError(t, err)
	data, err := io.ReadAll(rc)
	require.NoError(t, rc.Close())
	require.NoError(t, err)
	assert.Equal(t, "fake-png-bytes", string(data))
	assert.Equal(t, info.ETag, openInfo.ETag)

	_, err = store.Put(ctx, "avatars/user-2/pic.png", strings.NewReader("second"))
	require.NoError(t, err)
	_, err = store.Put(ctx, "docs/readme.txt", strings.NewReader("doc"))
	require.NoError(t, err)

	listed, err := store.List(ctx, "avatars")
	require.NoError(t, err)
	require.Len(t, listed, 2)
	assert.Equal(t, "avatars/user-1/pic.png", listed[0].Key)
	assert.Equal(t, "avatars/user-2/pic.png", listed[1].Key)

	require.NoError(t, store.Delete(ctx, "avatars/user-1/pic.png"))
	exists, err = store.Exists(ctx, "avatars/user-1/pic.png")
	require.NoError(t, err)
	assert.False(t, exists)

	_, _, err = store.Open(ctx, "avatars/user-1/pic.png")
	require.ErrorIs(t, err, storage.ErrNotFound)

	// 2. MaxBytes cap rejects oversized uploads without leaving partial files behind.
	_, err = store.Put(ctx, "big/file.bin", bytes.NewReader(bytes.Repeat([]byte("a"), 1024)), storage.WithMaxBytes(100))
	require.ErrorIs(t, err, storage.ErrPayloadTooLarge)
	exists, err = store.Exists(ctx, "big/file.bin")
	require.NoError(t, err)
	assert.False(t, exists)

	// 3. Path traversal attack payloads are strictly blocked.
	badKeys := []string{
		"",
		"../etc/passwd",
		"../../etc/passwd",
		"avatars/../../etc/passwd",
		"/etc/passwd",
		`..\windows\win.ini`,
		"a\\b.txt",
		"file.txt\x00.png",
		"..%2f..%2fetc%2fpasswd",
		"%2e%2e/%2e%2e/secret",
		"C:/Windows/win.ini",
		"avatars//double-slash.png",
		".",
		"..",
	}
	for _, bad := range badKeys {
		_, err := store.Put(ctx, bad, strings.NewReader("x"))
		require.ErrorIs(t, err, storage.ErrInvalidKey, "Put should reject traversal key %q", bad)
		_, _, err = store.Open(ctx, bad)
		require.ErrorIs(t, err, storage.ErrInvalidKey, "Open should reject traversal key %q", bad)
	}

	// 4. Symlink escaping rootDir is blocked by os.Root!
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(outsideFile, []byte("top-secret"), 0o600))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(rootDir, "escape.txt")))

	_, _, err = store.Open(ctx, "escape.txt")
	require.Error(t, err, "os.Root must block symlink escaping storage root")
}

func TestLocalStorage_PresignedUploadAndDownloadHandler(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	var srv *httptest.Server
	store, err := storage.NewLocalStorage(storage.LocalConfig{
		RootDir:    t.TempDir(),
		BaseURL:    "/storage",
		SigningKey: []byte("presign-test-key-0123456789abcdef"),
		Clock:      clock,
	})
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	srv = httptest.NewServer(store.Handler())
	defer srv.Close()

	// 1. Presign PUT upload with Content-Type and MaxBytes constraints.
	putPresigned, err := store.PresignPut(ctx, "uploads/photo.jpg",
		storage.WithExpiry(5*time.Minute),
		storage.WithPresignContentType("image/jpeg"),
		storage.WithPresignMaxBytes(64),
	)
	require.NoError(t, err)
	assert.Equal(t, http.MethodPut, putPresigned.Method)
	assert.Equal(t, "image/jpeg", putPresigned.Headers["Content-Type"])

	// Wrong Content-Type rejected.
	reqBadCT, _ := http.NewRequestWithContext(ctx, http.MethodPut, srv.URL+putPresigned.URL, strings.NewReader("jpegdata"))
	reqBadCT.Header.Set("Content-Type", "text/plain")
	respBadCT, err := http.DefaultClient.Do(reqBadCT)
	require.NoError(t, err)
	_ = respBadCT.Body.Close()
	assert.Equal(t, http.StatusBadRequest, respBadCT.StatusCode)

	// Oversized body rejected with 413.
	reqTooBig, _ := http.NewRequestWithContext(ctx, http.MethodPut, srv.URL+putPresigned.URL, bytes.NewReader(bytes.Repeat([]byte("x"), 100)))
	reqTooBig.Header.Set("Content-Type", "image/jpeg")
	respTooBig, err := http.DefaultClient.Do(reqTooBig)
	require.NoError(t, err)
	_ = respTooBig.Body.Close()
	assert.Equal(t, http.StatusRequestEntityTooLarge, respTooBig.StatusCode)

	// Valid PUT upload succeeds.
	reqPut, _ := http.NewRequestWithContext(ctx, http.MethodPut, srv.URL+putPresigned.URL, strings.NewReader("valid-jpeg-bytes"))
	reqPut.Header.Set("Content-Type", "image/jpeg")
	respPut, err := http.DefaultClient.Do(reqPut)
	require.NoError(t, err)
	var uploadedInfo storage.ObjectInfo
	require.NoError(t, json.NewDecoder(respPut.Body).Decode(&uploadedInfo))
	_ = respPut.Body.Close()
	assert.Equal(t, http.StatusOK, respPut.StatusCode)
	assert.Equal(t, "uploads/photo.jpg", uploadedInfo.Key)

	// PUT token cannot be reused as GET.
	respWrongMethod, err := http.Get(srv.URL + putPresigned.URL)
	require.NoError(t, err)
	_ = respWrongMethod.Body.Close()
	assert.Equal(t, http.StatusForbidden, respWrongMethod.StatusCode)

	// 2. Presign GET download works + supports ETag 304 Not Modified.
	getPresigned, err := store.PresignGet(ctx, "uploads/photo.jpg", storage.WithExpiry(5*time.Minute))
	require.NoError(t, err)

	respGet, err := http.Get(srv.URL + getPresigned.URL)
	require.NoError(t, err)
	body, err := io.ReadAll(respGet.Body)
	_ = respGet.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, respGet.StatusCode)
	assert.Equal(t, "valid-jpeg-bytes", string(body))
	assert.Equal(t, "nosniff", respGet.Header.Get("X-Content-Type-Options"))
	etag := respGet.Header.Get("ETag")
	require.NotEmpty(t, etag)

	// Conditional GET with If-None-Match returns 304 Not Modified!
	reqCond, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+getPresigned.URL, nil)
	reqCond.Header.Set("If-None-Match", etag)
	respCond, err := http.DefaultClient.Do(reqCond)
	require.NoError(t, err)
	condBody, _ := io.ReadAll(respCond.Body)
	_ = respCond.Body.Close()
	assert.Equal(t, http.StatusNotModified, respCond.StatusCode)
	assert.Empty(t, condBody)

	// Expired presigned URL rejected with 403.
	now = now.Add(6 * time.Minute)
	respExpired, err := http.Get(srv.URL + getPresigned.URL)
	require.NoError(t, err)
	_ = respExpired.Body.Close()
	assert.Equal(t, http.StatusForbidden, respExpired.StatusCode)
}

func TestS3Storage_CRUDPresignedURLsAndSSRFProtection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// 1. SSRF protection blocks metadata and private endpoints by default.
	for _, blocked := range []string{
		"http://169.254.169.254/latest/meta-data",
		"http://localhost:9000",
		"http://127.0.0.1:9000",
		"http://10.0.0.5:9000",
		"ftp://example.com",
		"https://user:pass@s3.example.com",
	} {
		_, err := storage.NewS3Storage(storage.S3Config{
			Bucket:          "my-bucket",
			Endpoint:        blocked,
			AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		})
		require.ErrorIs(t, err, storage.ErrUnsafeEndpoint, "endpoint %q must be blocked", blocked)
	}

	// 2. Full mock S3 server verifying SigV4 headers, SSE, CRUD, and presigned URLs.
	type storedObj struct {
		data        []byte
		contentType string
		etag        string
	}
	var (
		mu      sync.Mutex
		objects = make(map[string]storedObj)
		lastSSE string
	)

	mockS3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every request must carry either SigV4 Authorization header or X-Amz-Signature query param.
		authHdr := r.Header.Get("Authorization")
		sigQuery := r.URL.Query().Get("X-Amz-Signature")
		if authHdr == "" && sigQuery == "" {
			http.Error(w, "missing signature", http.StatusForbidden)
			return
		}
		if authHdr != "" && !strings.HasPrefix(authHdr, "AWS4-HMAC-SHA256 Credential=AKIA_TEST/") {
			http.Error(w, "invalid sigv4 header", http.StatusForbidden)
			return
		}

		trimmed := strings.TrimPrefix(r.URL.Path, "/my-bucket")
		key := strings.TrimPrefix(trimmed, "/")

		mu.Lock()
		defer mu.Unlock()

		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			if sse := r.Header.Get("x-amz-server-side-encryption"); sse != "" {
				lastSSE = sse
			}
			etag := fmt.Sprintf(`"etag-%d"`, len(body))
			objects[key] = storedObj{data: body, contentType: r.Header.Get("Content-Type"), etag: etag}
			w.Header().Set("ETag", etag)
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				prefix := r.URL.Query().Get("prefix")
				var b strings.Builder
				b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
				for k, obj := range objects {
					if prefix == "" || strings.HasPrefix(k, prefix) {
						fmt.Fprintf(&b, `<Contents><Key>%s</Key><Size>%d</Size><ETag>%s</ETag><LastModified>2026-06-01T12:00:00Z</LastModified></Contents>`, k, len(obj.data), obj.etag)
					}
				}
				b.WriteString(`</ListBucketResult>`)
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(b.String()))
				return
			}
			obj, ok := objects[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", obj.contentType)
			w.Header().Set("ETag", obj.etag)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(obj.data)

		case http.MethodHead:
			obj, ok := objects[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", obj.contentType)
			w.Header().Set("ETag", obj.etag)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(obj.data)))
			w.WriteHeader(http.StatusOK)

		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer mockS3.Close()

	s3Store, err := storage.NewS3Storage(storage.S3Config{
		Bucket:                "my-bucket",
		Region:                "us-west-2",
		Endpoint:              mockS3.URL,
		AccessKeyID:           "AKIA_TEST",
		SecretAccessKey:       "SECRET_TEST_KEY",
		UsePathStyle:          true,
		ServerSideEncryption:  "AES256",
		AllowPrivateEndpoints: true,
	})
	require.NoError(t, err)

	info, err := s3Store.Put(ctx, "media/clip.mp4", strings.NewReader("video-data"), storage.WithContentType("video/mp4"))
	require.NoError(t, err)
	assert.Equal(t, int64(10), info.Size)

	mu.Lock()
	assert.Equal(t, "AES256", lastSSE)
	mu.Unlock()

	exists, err := s3Store.Exists(ctx, "media/clip.mp4")
	require.NoError(t, err)
	assert.True(t, exists)

	rc, openInfo, err := s3Store.Open(ctx, "media/clip.mp4")
	require.NoError(t, err)
	raw, _ := io.ReadAll(rc)
	_ = rc.Close()
	assert.Equal(t, "video-data", string(raw))
	assert.Equal(t, "video/mp4", openInfo.ContentType)

	listed, err := s3Store.List(ctx, "media")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "media/clip.mp4", listed[0].Key)

	// Presigned GET URL has complete SigV4 query parameters and works against mockS3.
	preGet, err := s3Store.PresignGet(ctx, "media/clip.mp4", storage.WithExpiry(10*time.Minute))
	require.NoError(t, err)
	u, err := url.Parse(preGet.URL)
	require.NoError(t, err)
	assert.Equal(t, "AWS4-HMAC-SHA256", u.Query().Get("X-Amz-Algorithm"))
	assert.Equal(t, "600", u.Query().Get("X-Amz-Expires"))
	assert.Equal(t, "host", u.Query().Get("X-Amz-SignedHeaders"))
	assert.Len(t, u.Query().Get("X-Amz-Signature"), 64)

	resp, err := http.Get(preGet.URL)
	require.NoError(t, err)
	gotPre, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "video-data", string(gotPre))

	// Presigned PUT URL includes content-type in X-Amz-SignedHeaders and uploads cleanly.
	prePut, err := s3Store.PresignPut(ctx, "media/new.txt",
		storage.WithExpiry(5*time.Minute),
		storage.WithPresignContentType("text/plain"),
	)
	require.NoError(t, err)
	uPut, err := url.Parse(prePut.URL)
	require.NoError(t, err)
	assert.Equal(t, "content-type;host", uPut.Query().Get("X-Amz-SignedHeaders"))

	reqPut, _ := http.NewRequestWithContext(ctx, http.MethodPut, prePut.URL, strings.NewReader("presigned-put"))
	reqPut.Header.Set("Content-Type", "text/plain")
	respPut, err := http.DefaultClient.Do(reqPut)
	require.NoError(t, err)
	_ = respPut.Body.Close()
	assert.Equal(t, http.StatusOK, respPut.StatusCode)

	require.NoError(t, s3Store.Delete(ctx, "media/clip.mp4"))
	exists, err = s3Store.Exists(ctx, "media/clip.mp4")
	require.NoError(t, err)
	assert.False(t, exists)
}

func TestStorageApp_MountedRoutesAndDeployCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	local, err := storage.NewLocalStorage(storage.LocalConfig{
		RootDir:    t.TempDir(),
		BaseURL:    "/storage",
		SigningKey: []byte("app-mount-test-key-0123456789abcdef"),
	})
	require.NoError(t, err)
	defer func() { _ = local.Close() }()

	storageApp := storage.NewApp(
		storage.WithBackend(local),
		storage.WithMountLocalHandler("/storage"),
	)
	ta := testkit.NewTestApp(t, testkit.WithApps(storageApp))

	// Resolved Storage and Presigner from Engine.
	resolvedStore, ok := app.Resolve[storage.Storage](ta.Engine())
	require.True(t, ok)
	resolvedPresigner, ok := app.Resolve[storage.Presigner](ta.Engine())
	require.True(t, ok)

	_, err = resolvedStore.Put(ctx, "hello.txt", strings.NewReader("world"))
	require.NoError(t, err)

	pre, err := resolvedPresigner.PresignGet(ctx, "hello.txt", storage.WithExpiry(time.Minute))
	require.NoError(t, err)

	res := ta.Client().Get(t, pre.URL)
	res.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "world", string(res.Body))

	// Deploy check warns about LocalStorage in deployment.
	checkReg, ok := app.Resolve[*checks.Registry](ta.Engine())
	require.True(t, ok)
	rep := checkReg.Run(ctx, ta.Engine(), checks.RunOptions{Deploy: true, Tags: []string{checks.TagStorage}})
	require.Len(t, rep.Messages, 1)
	assert.Equal(t, storage.CheckIDDeployLocal, rep.Messages[0].ID)
}
