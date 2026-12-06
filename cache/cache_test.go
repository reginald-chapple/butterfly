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

package cache_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/app"
	"butterfly/cache"
	"butterfly/checks"
	"butterfly/middleware"
	"butterfly/testkit"
)

func TestMemoryCache_LRUEvictionTTLAndTypedHelpers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	c := cache.NewMemoryCache(cache.MemoryConfig{
		MaxEntries: 3,
		DefaultTTL: 10 * time.Second,
		KeyPrefix:  "app:",
		Clock:      clock,
	})
	defer func() { _ = c.Close() }()

	// 1. Defensive copy on Set and Get.
	orig := []byte("hello")
	require.NoError(t, c.Set(ctx, "k1", orig, 0))
	orig[0] = 'X'

	got, err := c.Get(ctx, "k1")
	require.NoError(t, err)
	assert.Equal(t, "hello", string(got))
	got[0] = 'Y'

	got2, err := c.Get(ctx, "k1")
	require.NoError(t, err)
	assert.Equal(t, "hello", string(got2))

	// 2. LRU eviction order: k1, k2, k3 inserted; access k1 so k2 is oldest -> k4 evicts k2.
	require.NoError(t, c.Set(ctx, "k2", []byte("v2"), 0))
	require.NoError(t, c.Set(ctx, "k3", []byte("v3"), 0))
	_, err = c.Get(ctx, "k1") // promotes k1 to MRU
	require.NoError(t, err)
	require.NoError(t, c.Set(ctx, "k4", []byte("v4"), 0))

	_, err = c.Get(ctx, "k2")
	require.ErrorIs(t, err, cache.ErrCacheMiss, "k2 should have been evicted by LRU")
	ok, err := c.Has(ctx, "k1")
	require.NoError(t, err)
	assert.True(t, ok)

	stats := c.Stats()
	assert.Equal(t, uint64(1), stats.Evictions)
	assert.Equal(t, 3, stats.Entries)

	// 3. TTL expiration.
	advance(11 * time.Second)
	_, err = c.Get(ctx, "k1")
	require.ErrorIs(t, err, cache.ErrCacheMiss)

	// 4. Add (SET NX semantics).
	added, err := c.Add(ctx, "once", []byte("first"), time.Minute)
	require.NoError(t, err)
	assert.True(t, added)
	added, err = c.Add(ctx, "once", []byte("second"), time.Minute)
	require.NoError(t, err)
	assert.False(t, added)

	// 5. Incr atomic counter.
	n, err := c.Incr(ctx, "hits", 1, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	n, err = c.Incr(ctx, "hits", 5, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, int64(6), n)

	// 6. GetOrSet typed JSON read-through.
	type profile struct {
		Name string `json:"name"`
	}
	loadCalls := 0
	p1, err := cache.GetOrSet(ctx, c, "user:1", time.Minute, func(_ context.Context) (profile, error) {
		loadCalls++
		return profile{Name: "Alice"}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, "Alice", p1.Name)
	assert.Equal(t, 1, loadCalls)

	p2, err := cache.GetOrSet(ctx, c, "user:1", time.Minute, func(_ context.Context) (profile, error) {
		loadCalls++
		return profile{Name: "Bob"}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, "Alice", p2.Name)
	assert.Equal(t, 1, loadCalls, "second GetOrSet should hit cache")

	// 7. Key injection rejection.
	require.ErrorIs(t, c.Set(ctx, "bad\r\nkey", []byte("x"), time.Minute), cache.ErrInvalidKey)
}

func TestMemoryCache_ConcurrentRaceSafetyAndJanitor(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	c := cache.NewMemoryCache(cache.MemoryConfig{
		MaxEntries:      128,
		DefaultTTL:      50 * time.Millisecond,
		CleanupInterval: 15 * time.Millisecond,
	})
	defer func() { _ = c.Close() }()

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				key := fmt.Sprintf("k-%d-%d", id, i%20)
				_ = c.Set(ctx, key, []byte("payload"), 30*time.Millisecond)
				_, _ = c.Get(ctx, key)
				_, _ = c.Incr(ctx, fmt.Sprintf("cnt-%d", id), 1, time.Second)
			}
		}(g)
	}
	wg.Wait()
}

func TestRedisCache_MockRESPServerProtocolAndOperations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	addr, cleanup := startMockRedisServer(t, "secretpass", 2)
	defer cleanup()

	rc, err := cache.NewRedisCache(cache.RedisConfig{
		URL:        fmt.Sprintf("redis://:secretpass@%s/2", addr),
		KeyPrefix:  "bf:",
		DefaultTTL: 30 * time.Second,
		PoolSize:   4,
	})
	require.NoError(t, err)
	defer func() { _ = rc.Close() }()

	require.NoError(t, rc.Ping(ctx))

	// Miss -> ErrCacheMiss.
	_, err = rc.Get(ctx, "missing")
	require.ErrorIs(t, err, cache.ErrCacheMiss)

	// Set & Get.
	require.NoError(t, rc.Set(ctx, "greeting", []byte("hello redis"), 5*time.Second))
	val, err := rc.Get(ctx, "greeting")
	require.NoError(t, err)
	assert.Equal(t, "hello redis", string(val))

	// Has & Add (NX).
	has, err := rc.Has(ctx, "greeting")
	require.NoError(t, err)
	assert.True(t, has)

	ok, err := rc.Add(ctx, "greeting", []byte("overwrite"), 5*time.Second)
	require.NoError(t, err)
	assert.False(t, ok)

	ok, err = rc.Add(ctx, "fresh", []byte("created"), 5*time.Second)
	require.NoError(t, err)
	assert.True(t, ok)

	// Incr.
	n, err := rc.Incr(ctx, "counter", 3, 10*time.Second)
	require.NoError(t, err)
	assert.Equal(t, int64(3), n)
	n, err = rc.Incr(ctx, "counter", 2, 10*time.Second)
	require.NoError(t, err)
	assert.Equal(t, int64(5), n)

	// Delete.
	require.NoError(t, rc.Delete(ctx, "greeting"))
	_, err = rc.Get(ctx, "greeting")
	require.ErrorIs(t, err, cache.ErrCacheMiss)

	// Clear using SCAN + DEL with KeyPrefix.
	require.NoError(t, rc.Clear(ctx))
	has, err = rc.Has(ctx, "fresh")
	require.NoError(t, err)
	assert.False(t, has)
}

func TestRedisCache_RealRedisParity(t *testing.T) {
	redisURL := strings.TrimSpace(os.Getenv("TEST_REDIS_URL"))
	if redisURL == "" {
		t.Skip("TEST_REDIS_URL not set; skipping live Redis test")
	}
	ctx := t.Context()

	rc, err := cache.NewRedisCache(cache.RedisConfig{
		URL:        redisURL,
		KeyPrefix:  "butterfly:test:",
		DefaultTTL: 10 * time.Second,
	})
	require.NoError(t, err)
	defer func() {
		_ = rc.Clear(context.Background())
		_ = rc.Close()
	}()

	require.NoError(t, rc.Ping(ctx))
	require.NoError(t, rc.Set(ctx, "k", []byte("v"), 5*time.Second))
	got, err := rc.Get(ctx, "k")
	require.NoError(t, err)
	assert.Equal(t, "v", string(got))
}

func TestETagMiddleware_304NotModifiedAndEdgeCases(t *testing.T) {
	t.Parallel()

	var version atomic.Int32
	version.Store(1)

	type itemResp struct {
		Version int32  `json:"version"`
		Title   string `json:"title"`
	}

	ta := testkit.NewTestApp(t,
		testkit.WithMiddleware(
			middleware.ETag(cache.WithDefaultCacheControl("private, max-age=0, must-revalidate")),
		),
	)

	require.NoError(t, api.Get(ta.Router(), "/items/1", func(_ context.Context, _ api.Empty) (itemResp, error) {
		return itemResp{Version: version.Load(), Title: "Butterfly"}, nil
	}))
	require.NoError(t, api.Post(ta.Router(), "/items/1", func(_ context.Context, _ api.Empty) (itemResp, error) {
		return itemResp{Version: version.Add(1), Title: "Updated"}, nil
	}))

	// 1. Initial GET returns 200 OK with weak ETag and Cache-Control.
	res1 := ta.Client().Get(t, "/items/1")
	res1.RequireStatus(t, http.StatusOK)
	etag1 := res1.Header.Get("ETag")
	require.True(t, strings.HasPrefix(etag1, `W/"`), "expected weak ETag, got %q", etag1)
	assert.Equal(t, "private, max-age=0, must-revalidate", res1.Header.Get("Cache-Control"))
	assert.NotEmpty(t, res1.Body)

	// 2. Conditional GET with matching If-None-Match returns 304 Not Modified and empty body!
	res304 := ta.Client().WithHeader("If-None-Match", etag1).Get(t, "/items/1")
	res304.RequireStatus(t, http.StatusNotModified)
	assert.Equal(t, etag1, res304.Header.Get("ETag"))
	assert.Empty(t, res304.Body)

	// 3. Comma-separated If-None-Match containing strong form also matches per RFC 9110 weak comparison.
	strongForm := strings.TrimPrefix(etag1, "W/")
	res304List := ta.Client().WithHeader("If-None-Match", `"other-etag", `+strongForm).Get(t, "/items/1")
	res304List.RequireStatus(t, http.StatusNotModified)
	assert.Empty(t, res304List.Body)

	// 4. Wildcard If-None-Match: * returns 304 Not Modified.
	res304Star := ta.Client().WithHeader("If-None-Match", "*").Get(t, "/items/1")
	res304Star.RequireStatus(t, http.StatusNotModified)

	// 5. Mutating via POST bypasses ETag and changes representation -> old ETag now returns 200 OK with new ETag.
	resPost := ta.Client().Post(t, "/items/1", nil)
	resPost.RequireStatus(t, http.StatusOK)
	assert.Empty(t, resPost.Header.Get("ETag"))

	res2 := ta.Client().WithHeader("If-None-Match", etag1).Get(t, "/items/1")
	res2.RequireStatus(t, http.StatusOK)
	etag2 := res2.Header.Get("ETag")
	assert.NotEmpty(t, etag2)
	assert.NotEqual(t, etag1, etag2)
	assert.Contains(t, string(res2.Body), `"version":2`)

	// 6. Oversized response exceeding MaxBufferBytes streams directly without truncation.
	largePayload := strings.Repeat("Z", 2048)
	h := cache.ETag(cache.WithETagMaxBufferBytes(256))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, largePayload)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/big", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, largePayload, rec.Body.String())
	assert.Empty(t, rec.Header().Get("ETag"))
}

func TestCacheApp_LifecycleAndDeployCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	cacheApp := cache.NewApp()
	ta := testkit.NewTestApp(t, testkit.WithApps(cacheApp))

	c, ok := app.Resolve[cache.Cache](ta.Engine())
	require.True(t, ok)
	require.NoError(t, c.Set(ctx, "hello", []byte("world"), time.Minute))
	got, err := c.Get(ctx, "hello")
	require.NoError(t, err)
	assert.Equal(t, "world", string(got))

	checkReg, ok := app.Resolve[*checks.Registry](ta.Engine())
	require.True(t, ok)
	rep := checkReg.Run(ctx, ta.Engine(), checks.RunOptions{Deploy: true, Tags: []string{checks.TagCache}})
	require.Len(t, rep.Messages, 1)
	assert.Equal(t, cache.CheckIDDeployMemory, rep.Messages[0].ID)
}

func BenchmarkMemoryCacheSet(b *testing.B) {
	ctx := context.Background()
	c := cache.NewMemoryCache(cache.MemoryConfig{MaxEntries: 10000, DefaultTTL: time.Minute})
	defer func() { _ = c.Close() }()
	val := []byte("benchmark-cache-payload-value-0123456789")

	b.ResetTimer()
	for i := range b.N {
		_ = c.Set(ctx, "key-"+strconv.Itoa(i%1000), val, 0)
	}
}

func BenchmarkMemoryCacheGet(b *testing.B) {
	ctx := context.Background()
	c := cache.NewMemoryCache(cache.MemoryConfig{MaxEntries: 10000, DefaultTTL: time.Minute})
	defer func() { _ = c.Close() }()
	val := []byte("benchmark-cache-payload-value-0123456789")
	for i := range 1000 {
		_ = c.Set(ctx, "key-"+strconv.Itoa(i), val, 0)
	}

	b.ResetTimer()
	for i := range b.N {
		_, _ = c.Get(ctx, "key-"+strconv.Itoa(i%1000))
	}
}

func BenchmarkMemoryCacheParallel(b *testing.B) {
	ctx := context.Background()
	c := cache.NewMemoryCache(cache.MemoryConfig{MaxEntries: 10000, DefaultTTL: time.Minute})
	defer func() { _ = c.Close() }()
	val := []byte("benchmark-cache-payload-value-0123456789")
	for i := range 1000 {
		_ = c.Set(ctx, "key-"+strconv.Itoa(i), val, 0)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			k := "key-" + strconv.Itoa(i%1000)
			if i%5 == 0 {
				_ = c.Set(ctx, k, val, 0)
			} else {
				_, _ = c.Get(ctx, k)
			}
			i++
		}
	})
}

// startMockRedisServer starts a minimal in-process RESP2 server for deterministic RedisCache tests.
func startMockRedisServer(t *testing.T, wantPass string, wantDB int) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu   sync.Mutex
		data = make(map[string]string)
		wg   sync.WaitGroup
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				authed := wantPass == ""
				selectedDB := 0

				for {
					args, err := readMockRESPArray(r)
					if err != nil {
						return
					}
					if len(args) == 0 {
						continue
					}
					cmd := strings.ToUpper(args[0])
					if cmd == "AUTH" {
						pass := args[len(args)-1]
						if pass != wantPass {
							_, _ = w.WriteString("-ERR invalid password\r\n")
						} else {
							authed = true
							_, _ = w.WriteString("+OK\r\n")
						}
						_ = w.Flush()
						continue
					}
					if !authed {
						_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
						_ = w.Flush()
						continue
					}

					switch cmd {
					case "SELECT":
						dbNum, _ := strconv.Atoi(args[1])
						selectedDB = dbNum
						_, _ = w.WriteString("+OK\r\n")
					case "PING":
						_, _ = w.WriteString("+PONG\r\n")
					case "GET":
						mu.Lock()
						v, ok := data[fmt.Sprintf("%d:%s", selectedDB, args[1])]
						mu.Unlock()
						if !ok {
							_, _ = w.WriteString("$-1\r\n")
						} else {
							_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(v), v)
						}
					case "SET":
						key := fmt.Sprintf("%d:%s", selectedDB, args[1])
						val := args[2]
						nx := false
						for _, opt := range args[3:] {
							if strings.EqualFold(opt, "NX") {
								nx = true
							}
						}
						mu.Lock()
						_, exists := data[key]
						if nx && exists {
							mu.Unlock()
							_, _ = w.WriteString("$-1\r\n")
						} else {
							data[key] = val
							mu.Unlock()
							_, _ = w.WriteString("+OK\r\n")
						}
					case "DEL":
						deleted := 0
						mu.Lock()
						for _, k := range args[1:] {
							fk := fmt.Sprintf("%d:%s", selectedDB, k)
							if _, ok := data[fk]; ok {
								delete(data, fk)
								deleted++
							}
						}
						mu.Unlock()
						_, _ = fmt.Fprintf(w, ":%d\r\n", deleted)
					case "EXISTS":
						mu.Lock()
						_, ok := data[fmt.Sprintf("%d:%s", selectedDB, args[1])]
						mu.Unlock()
						if ok {
							_, _ = w.WriteString(":1\r\n")
						} else {
							_, _ = w.WriteString(":0\r\n")
						}
					case "INCRBY":
						fk := fmt.Sprintf("%d:%s", selectedDB, args[1])
						delta, _ := strconv.ParseInt(args[2], 10, 64)
						mu.Lock()
						cur, _ := strconv.ParseInt(data[fk], 10, 64)
						next := cur + delta
						data[fk] = strconv.FormatInt(next, 10)
						mu.Unlock()
						_, _ = fmt.Fprintf(w, ":%d\r\n", next)
					case "PEXPIRE":
						_, _ = w.WriteString(":1\r\n")
					case "SCAN":
						prefix := ""
						for i := 2; i < len(args)-1; i++ {
							if strings.EqualFold(args[i], "MATCH") {
								prefix = strings.TrimSuffix(args[i+1], "*")
							}
						}
						dbPrefix := fmt.Sprintf("%d:", wantDB)
						var matched []string
						mu.Lock()
						for k := range data {
							if strings.HasPrefix(k, dbPrefix) {
								rawKey := strings.TrimPrefix(k, dbPrefix)
								if strings.HasPrefix(rawKey, prefix) {
									matched = append(matched, rawKey)
								}
							}
						}
						mu.Unlock()
						_, _ = fmt.Fprintf(w, "*2\r\n$1\r\n0\r\n*%d\r\n", len(matched))
						for _, mk := range matched {
							_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(mk), mk)
						}
					default:
						_, _ = w.WriteString("+OK\r\n")
					}
					_ = w.Flush()
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func readMockRESPArray(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected array, got %q", line)
	}
	count, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, count)
	for i := range count {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lenLine = strings.TrimRight(lenLine, "\r\n")
		n, err := strconv.Atoi(lenLine[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:n])
	}
	return args, nil
}
