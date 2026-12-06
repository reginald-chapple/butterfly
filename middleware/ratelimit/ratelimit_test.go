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

package ratelimit_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/auth"
	"butterfly/auth/identity"
	"butterfly/auth/session"
	"butterfly/middleware/ratelimit"
	"butterfly/testkit"
)

func TestMemoryStore_TokenBucketBurstRefillAnd429Headers(t *testing.T) {
	t.Parallel()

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

	store := ratelimit.NewMemoryStore(ratelimit.MemoryConfig{
		Clock:           clock,
		CleanupInterval: 0,
	})
	defer func() { _ = store.Close() }()

	lim, err := ratelimit.New(ratelimit.Config{
		Store:   store,
		Rate:    ratelimit.PerSecond(0.5), // 1 token every 2 seconds
		Burst:   3,
		KeyFunc: ratelimit.KeyByIP(),
	})
	require.NoError(t, err)

	r := api.NewRouter()
	r.Use(lim.Middleware())
	require.NoError(t, api.Get(r, "/ping", func(context.Context, api.Empty) (map[string]string, error) {
		return map[string]string{"ok": "true"}, nil
	}))

	send := func(remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/ping", nil)
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// First 3 requests consume burst tokens: remaining 2, 1, 0.
	for i := range 3 {
		rec := send("203.0.113.10:4000")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "3", rec.Header().Get(ratelimit.HeaderLimit))
		assert.Equal(t, strconv.Itoa(2-i), rec.Header().Get(ratelimit.HeaderRemaining))
		assert.NotEmpty(t, rec.Header().Get(ratelimit.HeaderReset))
		assert.Empty(t, rec.Header().Get(ratelimit.HeaderRetryAfter))
	}

	// 4th request is rejected with 429, Retry-After >= 2, and RFC 9457 Problem JSON.
	rec := send("203.0.113.10:4000")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "0", rec.Header().Get(ratelimit.HeaderRemaining))
	retryAfter, err := strconv.Atoi(rec.Header().Get(ratelimit.HeaderRetryAfter))
	require.NoError(t, err)
	assert.Equal(t, 2, retryAfter)
	assert.Contains(t, rec.Header().Get("Content-Type"), "application/problem+json")

	var prob api.Problem
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &prob))
	assert.Equal(t, http.StatusTooManyRequests, prob.Status)
	assert.Equal(t, "https://butterfly.dev/problems/rate-limit-exceeded", prob.Type)

	// Independent IP still has full quota.
	other := send("203.0.113.11:5000")
	assert.Equal(t, http.StatusOK, other.Code)
	assert.Equal(t, "2", other.Header().Get(ratelimit.HeaderRemaining))

	// Advance 2 seconds -> 1 token refilled.
	advance(2 * time.Second)
	refilled := send("203.0.113.10:4000")
	assert.Equal(t, http.StatusOK, refilled.Code)
	assert.Equal(t, "0", refilled.Header().Get(ratelimit.HeaderRemaining))
}

func TestKeyByIP_TrustedProxyAndSpoofDefense(t *testing.T) {
	t.Parallel()

	// Without trusted proxies, X-Forwarded-For MUST be ignored.
	noProxy := ratelimit.KeyByIP()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.20:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	assert.Equal(t, "ip:198.51.100.20", noProxy(req))

	// With trusted proxy CIDR, walk right-to-left and stop at first untrusted IP.
	withProxy := ratelimit.KeyByIP("10.0.0.0/8", "127.0.0.1")
	reqProxied := httptest.NewRequest(http.MethodGet, "/", nil)
	reqProxied.RemoteAddr = "10.0.1.5:443"
	reqProxied.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.55, 10.0.0.2")
	assert.Equal(t, "ip:203.0.113.55", withProxy(reqProxied))

	// Direct connection from untrusted remote ignores spoofed XFF.
	reqUntrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUntrusted.RemoteAddr = "198.51.100.99:5555"
	reqUntrusted.Header.Set("X-Forwarded-For", "203.0.113.55")
	assert.Equal(t, "ip:198.51.100.99", withProxy(reqUntrusted))

	// KeyByIdentityOrIP uses authenticated identity ID when present.
	idKey := ratelimit.KeyByIdentityOrIP()
	authedReq := httptest.NewRequest(http.MethodGet, "/", nil)
	authedReq.RemoteAddr = "198.51.100.99:5555"
	authedReq = authedReq.WithContext(session.WithIdentity(authedReq.Context(), &identity.Identity{ID: "user-42"}))
	assert.Equal(t, "user:user-42", idKey(authedReq))
}

func TestMemoryStore_ConcurrentAtomicityAndBoundedEviction(t *testing.T) {
	t.Parallel()

	store := ratelimit.NewMemoryStore(ratelimit.MemoryConfig{
		MaxBuckets:      5,
		IdleTTL:         time.Minute,
		CleanupInterval: 0,
	})
	defer func() { _ = store.Close() }()

	// Concurrent race-condition test (TOCTOU defense): 50 goroutines hit a burst=10 bucket;
	// strictly 10 must be allowed and 40 rejected.
	var allowedCount atomic.Int64
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			dec, err := store.Allow(t.Context(), "race-key", 0.0001, 10)
			if err == nil && dec.Allowed {
				allowedCount.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int64(10), allowedCount.Load(), "exactly burst tokens may be consumed concurrently")

	// Bounded memory eviction: inserting 20 distinct keys must never exceed MaxBuckets.
	for i := range 20 {
		_, err := store.Allow(t.Context(), fmt.Sprintf("ip:%d", i), 1, 5)
		require.NoError(t, err)
	}
	assert.LessOrEqual(t, store.Len(), 5)
}

type failingStore struct{}

func (failingStore) Allow(context.Context, string, float64, int) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, errors.New("redis unreachable")
}
func (failingStore) Close() error { return nil }

func TestMiddleware_FailOpenAndFailClosed(t *testing.T) {
	t.Parallel()

	// Default FailOpen=true degrades gracefully when store errors.
	limOpen, err := ratelimit.New(ratelimit.Config{
		Store: failingStore{},
		Rate:  1,
		Burst: 1,
	})
	require.NoError(t, err)
	hOpen := limOpen.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	hOpen.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	// FailOpen=false returns 503 RFC 9457 Problem.
	failClosed := false
	limClosed, err := ratelimit.New(ratelimit.Config{
		Store:    failingStore{},
		Rate:     1,
		Burst:    1,
		FailOpen: &failClosed,
	})
	require.NoError(t, err)
	hClosed := limClosed.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec2 := httptest.NewRecorder()
	hClosed.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec2.Code)
	assert.Contains(t, rec2.Header().Get("Content-Type"), "application/problem+json")
}

func TestRedisStore_MockRESPServerTokenBucket(t *testing.T) {
	t.Parallel()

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

	addr, stop := startMockRedisEvalServer(t, "secret", 1)
	defer stop()

	rs, err := ratelimit.NewRedisStore(ratelimit.RedisConfig{
		URL:       fmt.Sprintf("redis://:secret@%s/1", addr),
		KeyPrefix: "rl:",
		Clock:     clock,
	})
	require.NoError(t, err)
	defer func() { _ = rs.Close() }()

	require.NoError(t, rs.Ping(t.Context()))

	// Burst of 2 at 0.5 tok/sec.
	d1, err := rs.Allow(t.Context(), "login:ip:1.2.3.4", 0.5, 2)
	require.NoError(t, err)
	assert.True(t, d1.Allowed)
	assert.Equal(t, 1, d1.Remaining)

	d2, err := rs.Allow(t.Context(), "login:ip:1.2.3.4", 0.5, 2)
	require.NoError(t, err)
	assert.True(t, d2.Allowed)
	assert.Equal(t, 0, d2.Remaining)

	d3, err := rs.Allow(t.Context(), "login:ip:1.2.3.4", 0.5, 2)
	require.NoError(t, err)
	assert.False(t, d3.Allowed)
	assert.Equal(t, 0, d3.Remaining)
	assert.GreaterOrEqual(t, d3.RetryAfter, 2*time.Second)

	advance(2 * time.Second)
	d4, err := rs.Allow(t.Context(), "login:ip:1.2.3.4", 0.5, 2)
	require.NoError(t, err)
	assert.True(t, d4.Allowed)
}

func TestAuthApp_PreWiredRateLimiting(t *testing.T) {
	t.Parallel()

	ta := testkit.NewTestApp(t, testkit.WithApps(
		auth.NewApp(auth.WithRateLimit(auth.RateLimitConfig{
			RequestsPerMinute: 2,
			Burst:             2,
		})),
	))

	// First 2 failed login attempts are processed normally (401 invalid credentials)
	// and carry X-RateLimit-* headers.
	for i := range 2 {
		resp := ta.Client().Post(t, "/auth/login", map[string]string{
			"email":    "nobody@example.com",
			"password": "wrongpassword",
		})
		resp.RequireStatus(t, http.StatusUnauthorized)
		assert.Equal(t, "2", resp.Header.Get(ratelimit.HeaderLimit))
		assert.Equal(t, strconv.Itoa(1-i), resp.Header.Get(ratelimit.HeaderRemaining))
	}

	// 3rd login attempt is blocked by the pre-wired rate limiter with 429 + Retry-After.
	blocked := ta.Client().Post(t, "/auth/login", map[string]string{
		"email":    "nobody@example.com",
		"password": "wrongpassword",
	})
	blocked.RequireStatus(t, http.StatusTooManyRequests)
	assert.NotEmpty(t, blocked.Header.Get(ratelimit.HeaderRetryAfter))
	prob := blocked.Problem(t)
	assert.Equal(t, "https://butterfly.dev/problems/rate-limit-exceeded", prob.Type)

	// Separate auth endpoint (/auth/register) has its own isolated bucket and still succeeds.
	ta.Client().Post(t, "/auth/register", map[string]string{
		"email":    "fresh@example.com",
		"password": "CorrectHorseBattery99!",
	}).RequireStatus(t, http.StatusCreated)
}

func BenchmarkMemoryStore_Allow(b *testing.B) {
	store := ratelimit.NewMemoryStore(ratelimit.MemoryConfig{CleanupInterval: 0})
	defer func() { _ = store.Close() }()
	ctx := b.Context()

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = store.Allow(ctx, "bench:ip:127.0.0.1", 1_000_000, 1_000_000)
		}
	})
}

// startMockRedisEvalServer spins up a lightweight pure-Go RESP2 server
// implementing AUTH, SELECT, PING, and token-bucket EVAL for testing RedisStore.
func startMockRedisEvalServer(t *testing.T, expectedPass string, expectedDB int) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	type state struct {
		tokens float64
		ts     int64
	}
	var mu sync.Mutex
	buckets := make(map[string]state)

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				bw := bufio.NewWriter(conn)
				authed := expectedPass == ""

				for {
					args, err := readRESPArray(br)
					if err != nil {
						return
					}
					if len(args) == 0 {
						continue
					}
					cmd := strings.ToUpper(args[0])
					switch cmd {
					case "AUTH":
						if len(args) >= 2 && args[len(args)-1] == expectedPass {
							authed = true
							_, _ = bw.WriteString("+OK\r\n")
						} else {
							_, _ = bw.WriteString("-ERR invalid password\r\n")
						}
					case "SELECT":
						if !authed {
							_, _ = bw.WriteString("-NOAUTH authentication required\r\n")
						} else if len(args) == 2 && args[1] == strconv.Itoa(expectedDB) {
							_, _ = bw.WriteString("+OK\r\n")
						} else {
							_, _ = bw.WriteString("-ERR invalid DB index\r\n")
						}
					case "PING":
						if !authed {
							_, _ = bw.WriteString("-NOAUTH authentication required\r\n")
						} else {
							_, _ = bw.WriteString("+PONG\r\n")
						}
					case "EVAL":
						if !authed {
							_, _ = bw.WriteString("-NOAUTH authentication required\r\n")
							break
						}
						// EVAL <script> 1 <key> <rate> <burst> <now_ms>
						if len(args) < 7 {
							_, _ = bw.WriteString("-ERR wrong number of arguments\r\n")
							break
						}
						key := args[3]
						rate, _ := strconv.ParseFloat(args[4], 64)
						burst, _ := strconv.Atoi(args[5])
						nowMS, _ := strconv.ParseInt(args[6], 10, 64)

						mu.Lock()
						st, ok := buckets[key]
						if !ok {
							st = state{tokens: float64(burst), ts: nowMS}
						}
						allowed, newTokens, retryMS, resetMS := ratelimit.EvaluateTokenBucket(st.tokens, st.ts, rate, burst, nowMS)
						buckets[key] = state{tokens: newTokens, ts: nowMS}
						mu.Unlock()

						allowInt := 0
						if allowed {
							allowInt = 1
						}
						rem := int64(math.Floor(newTokens))
						_, _ = fmt.Fprintf(bw, "*4\r\n:%d\r\n:%d\r\n:%d\r\n:%d\r\n", allowInt, rem, retryMS, resetMS)
					default:
						_, _ = fmt.Fprintf(bw, "-ERR unknown command %q\r\n", cmd)
					}
					_ = bw.Flush()
				}
			})
		}
	})

	cleanup := func() {
		_ = ln.Close()
		wg.Wait()
	}
	return ln.Addr().String(), cleanup
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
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
		if !strings.HasPrefix(lenLine, "$") {
			return nil, fmt.Errorf("expected bulk string, got %q", lenLine)
		}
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
