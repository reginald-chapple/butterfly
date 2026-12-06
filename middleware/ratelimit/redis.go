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

package ratelimit

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultRedisPoolSize     = 8
	defaultRedisDialTimeout  = 5 * time.Second
	defaultRedisReadTimeout  = 3 * time.Second
	defaultRedisWriteTimeout = 3 * time.Second
)

// tokenBucketLuaScript atomically refills and consumes 1 token in Redis,
// returning {allowed (0|1), remaining_tokens, retry_after_ms, reset_after_ms}.
const tokenBucketLuaScript = `
local key = KEYS[1]
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])

local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])

if tokens == nil or ts == nil then
	tokens = burst
	ts = now_ms
else
	local elapsed_sec = math.max(0, (now_ms - ts) / 1000.0)
	tokens = math.min(burst, tokens + elapsed_sec * rate)
	ts = now_ms
end

local allowed = 0
local retry_ms = 0
if tokens >= 1.0 then
	tokens = tokens - 1.0
	allowed = 1
else
	retry_ms = math.ceil(((1.0 - tokens) / rate) * 1000.0)
end

local reset_ms = math.ceil(((burst - tokens) / rate) * 1000.0)
local ttl_ms = math.max(1000, math.ceil((burst / rate) * 2000.0))

redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(ts))
redis.call('PEXPIRE', key, ttl_ms)

return {allowed, math.floor(tokens), retry_ms, reset_ms}
`

// RedisConfig configures Butterfly's zero-dependency pure-Go RESP2 Redis
// token-bucket Store for distributed multi-replica rate limiting.
type RedisConfig struct {
	// URL parses redis://[user:pass@]host:port[/db] or rediss://... for TLS.
	URL          string
	Addr         string
	Username     string
	Password     string
	DB           int
	KeyPrefix    string
	UseTLS       bool
	TLSConfig    *tls.Config
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	PoolSize     int
	Clock        func() time.Time
}

type redisConn struct {
	raw net.Conn
	br  *bufio.Reader
	bw  *bufio.Writer
}

func (rc *redisConn) close() { _ = rc.raw.Close() }

// RedisStore implements distributed atomic token-bucket rate limiting over
// Redis RESP2 using Lua EVAL with connection pooling and TLS support.
type RedisStore struct {
	cfg    RedisConfig
	clock  func() time.Time
	mu     sync.Mutex
	pool   chan *redisConn
	closed bool
}

var _ Store = (*RedisStore)(nil)

// NewRedisStore validates cfg and creates a pooled RedisStore.
func NewRedisStore(cfg RedisConfig) (*RedisStore, error) {
	resolved, err := normalizeRedisConfig(cfg)
	if err != nil {
		return nil, err
	}
	clock := resolved.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &RedisStore{
		cfg:   resolved,
		clock: clock,
		pool:  make(chan *redisConn, resolved.PoolSize),
	}, nil
}

// UseTLS reports whether TLS is enabled for this RedisStore.
func (r *RedisStore) UseTLS() bool { return r.cfg.UseTLS }

// Addr returns the resolved host:port address.
func (r *RedisStore) Addr() string { return r.cfg.Addr }

// Ping verifies Redis connectivity via PING.
func (r *RedisStore) Ping(ctx context.Context) error {
	val, err := r.do(ctx, "PING")
	if err != nil {
		return err
	}
	if val.str != "PONG" {
		return fmt.Errorf("ratelimit/redis: unexpected PING response %q", val.str)
	}
	return nil
}

// Allow executes the atomic token-bucket Lua script in Redis for key.
func (r *RedisStore) Allow(ctx context.Context, key string, ratePerSecond float64, burst int) (Decision, error) {
	if ratePerSecond <= 0 || burst <= 0 {
		return Decision{}, ErrInvalidConfig
	}
	if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "\r\n\x00 ") {
		return Decision{}, fmt.Errorf("%w: invalid rate limit key", ErrInvalidConfig)
	}

	now := r.clock()
	fullKey := r.cfg.KeyPrefix + key

	val, err := r.do(ctx,
		"EVAL",
		tokenBucketLuaScript,
		"1",
		fullKey,
		strconv.FormatFloat(ratePerSecond, 'f', 6, 64),
		strconv.Itoa(burst),
		strconv.FormatInt(now.UnixMilli(), 10),
	)
	if err != nil {
		return Decision{}, err
	}
	if len(val.array) < 4 {
		return Decision{}, fmt.Errorf("ratelimit/redis: malformed EVAL response (len=%d)", len(val.array))
	}

	allowed := val.array[0].integer == 1
	remaining := int(val.array[1].integer)
	retryMS := val.array[2].integer
	resetMS := val.array[3].integer

	dec := Decision{
		Allowed:   allowed,
		Limit:     burst,
		Remaining: max(remaining, 0),
		ResetAt:   now.Add(time.Duration(max(resetMS, 0)) * time.Millisecond),
	}
	if !allowed {
		dec.RetryAfter = time.Duration(max(retryMS, 1)) * time.Millisecond
	}
	return dec, nil
}

// Close closes all pooled Redis connections. Safe to call multiple times.
func (r *RedisStore) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.pool)
	r.mu.Unlock()

	for conn := range r.pool {
		conn.close()
	}
	return nil
}

func (r *RedisStore) do(ctx context.Context, args ...string) (respValue, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return respValue{}, err
	}

	conn, reused, err := r.acquire(ctx)
	if err != nil {
		return respValue{}, err
	}

	val, err := r.execOnConn(ctx, conn, args...)
	if err != nil && reused && isRetryableIOErr(err) {
		conn.close()
		conn, _, err = r.acquireFresh(ctx)
		if err != nil {
			return respValue{}, err
		}
		val, err = r.execOnConn(ctx, conn, args...)
	}

	if err != nil {
		if isProtocolError(err) {
			r.release(conn)
		} else {
			conn.close()
		}
		return respValue{}, err
	}

	r.release(conn)
	return val, nil
}

func (r *RedisStore) acquire(ctx context.Context) (*redisConn, bool, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, false, ErrStoreClosed
	}
	r.mu.Unlock()

	select {
	case conn, ok := <-r.pool:
		if ok && conn != nil {
			return conn, true, nil
		}
	default:
	}
	return r.acquireFresh(ctx)
}

func (r *RedisStore) acquireFresh(ctx context.Context) (*redisConn, bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, r.cfg.DialTimeout)
	defer cancel()

	var (
		raw net.Conn
		err error
	)
	if r.cfg.UseTLS {
		d := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: r.cfg.DialTimeout},
			Config:    r.effectiveTLSConfig(),
		}
		raw, err = d.DialContext(dialCtx, "tcp", r.cfg.Addr)
	} else {
		d := &net.Dialer{Timeout: r.cfg.DialTimeout}
		raw, err = d.DialContext(dialCtx, "tcp", r.cfg.Addr)
	}
	if err != nil {
		return nil, false, fmt.Errorf("ratelimit/redis: dialing %s: %w", r.cfg.Addr, err)
	}

	rc := &redisConn{
		raw: raw,
		br:  bufio.NewReader(raw),
		bw:  bufio.NewWriter(raw),
	}

	if r.cfg.Password != "" {
		var authErr error
		if r.cfg.Username != "" {
			_, authErr = r.execOnConn(ctx, rc, "AUTH", r.cfg.Username, r.cfg.Password)
		} else {
			_, authErr = r.execOnConn(ctx, rc, "AUTH", r.cfg.Password)
		}
		if authErr != nil {
			rc.close()
			return nil, false, fmt.Errorf("ratelimit/redis: AUTH failed: %w", authErr)
		}
	}

	if r.cfg.DB > 0 {
		if _, err := r.execOnConn(ctx, rc, "SELECT", strconv.Itoa(r.cfg.DB)); err != nil {
			rc.close()
			return nil, false, fmt.Errorf("ratelimit/redis: SELECT %d failed: %w", r.cfg.DB, err)
		}
	}

	return rc, false, nil
}

func (r *RedisStore) release(rc *redisConn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		rc.close()
		return
	}
	select {
	case r.pool <- rc:
	default:
		rc.close()
	}
}

func (r *RedisStore) execOnConn(ctx context.Context, rc *redisConn, args ...string) (respValue, error) {
	deadline := time.Now().Add(r.cfg.WriteTimeout + r.cfg.ReadTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = rc.raw.SetDeadline(deadline)

	if err := writeRESPCommand(rc.bw, args...); err != nil {
		return respValue{}, err
	}
	if err := rc.bw.Flush(); err != nil {
		return respValue{}, err
	}
	return readRESPValue(rc.br)
}

func (r *RedisStore) effectiveTLSConfig() *tls.Config {
	var cfg *tls.Config
	if r.cfg.TLSConfig != nil {
		cfg = r.cfg.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		if host, _, err := net.SplitHostPort(r.cfg.Addr); err == nil {
			cfg.ServerName = host
		}
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

func normalizeRedisConfig(cfg RedisConfig) (RedisConfig, error) {
	if raw := strings.TrimSpace(cfg.URL); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return RedisConfig{}, fmt.Errorf("%w: invalid redis URL", ErrInvalidConfig)
		}
		switch strings.ToLower(u.Scheme) {
		case "redis":
		case "rediss":
			cfg.UseTLS = true
		default:
			return RedisConfig{}, fmt.Errorf("%w: unsupported redis URL scheme %q", ErrInvalidConfig, u.Scheme)
		}
		if cfg.Addr == "" {
			addr := u.Host
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "6379")
			}
			cfg.Addr = addr
		}
		if u.User != nil {
			if cfg.Username == "" {
				cfg.Username = u.User.Username()
			}
			if cfg.Password == "" {
				if p, ok := u.User.Password(); ok {
					cfg.Password = p
				}
			}
		}
		if cfg.DB == 0 && len(u.Path) > 1 {
			dbStr := strings.TrimPrefix(u.Path, "/")
			if parsedDB, err := strconv.Atoi(dbStr); err == nil && parsedDB >= 0 {
				cfg.DB = parsedDB
			} else {
				return RedisConfig{}, fmt.Errorf("%w: invalid redis DB %q", ErrInvalidConfig, dbStr)
			}
		}
	}

	cfg.Addr = strings.TrimSpace(cfg.Addr)
	if cfg.Addr == "" {
		return RedisConfig{}, fmt.Errorf("%w: redis addr or url is required", ErrInvalidConfig)
	}
	if cfg.PoolSize <= 0 {
		cfg.PoolSize = defaultRedisPoolSize
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultRedisDialTimeout
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = defaultRedisReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = defaultRedisWriteTimeout
	}
	return cfg, nil
}

type respError string

func (e respError) Error() string { return "ratelimit/redis: " + string(e) }

func isProtocolError(err error) bool {
	var re respError
	return errors.As(err, &re)
}

func isRetryableIOErr(err error) bool {
	return !isProtocolError(err) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

type respValue struct {
	str     string
	bytes   []byte
	integer int64
	array   []respValue
	isNil   bool
}

func writeRESPCommand(w *bufio.Writer, args ...string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			return err
		}
	}
	return nil
}

func readRESPValue(r *bufio.Reader) (respValue, error) {
	prefix, err := r.ReadByte()
	if err != nil {
		return respValue{}, err
	}
	line, err := readRESPLine(r)
	if err != nil {
		return respValue{}, err
	}

	switch prefix {
	case '+':
		return respValue{str: line}, nil
	case '-':
		return respValue{}, respError(line)
	case ':':
		n, err := strconv.ParseInt(line, 10, 64)
		if err != nil {
			return respValue{}, fmt.Errorf("ratelimit/redis: invalid integer %q: %w", line, err)
		}
		return respValue{integer: n}, nil
	case '$':
		length, err := strconv.Atoi(line)
		if err != nil {
			return respValue{}, fmt.Errorf("ratelimit/redis: invalid bulk length %q: %w", line, err)
		}
		if length < 0 {
			return respValue{isNil: true}, nil
		}
		buf := make([]byte, length+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return respValue{}, err
		}
		return respValue{bytes: buf[:length]}, nil
	case '*':
		count, err := strconv.Atoi(line)
		if err != nil {
			return respValue{}, fmt.Errorf("ratelimit/redis: invalid array length %q: %w", line, err)
		}
		if count < 0 {
			return respValue{isNil: true}, nil
		}
		items := make([]respValue, count)
		for i := range count {
			item, err := readRESPValue(r)
			if err != nil {
				return respValue{}, err
			}
			items[i] = item
		}
		return respValue{array: items}, nil
	default:
		return respValue{}, fmt.Errorf("ratelimit/redis: unexpected RESP prefix %q", prefix)
	}
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}

// EvaluateTokenBucket computes the exact same token-bucket math in Go as
// tokenBucketLuaScript (exported for deterministic reference testing).
func EvaluateTokenBucket(tokens float64, lastMS int64, rate float64, burst int, nowMS int64) (allowed bool, newTokens float64, retryMS int64, resetMS int64) {
	elapsedSec := max(0.0, float64(nowMS-lastMS)/1000.0)
	tokens = min(float64(burst), tokens+elapsedSec*rate)
	if tokens >= 1.0 {
		tokens -= 1.0
		allowed = true
	} else {
		retryMS = int64(math.Ceil(((1.0 - tokens) / rate) * 1000.0))
	}
	resetMS = int64(math.Ceil(((float64(burst) - tokens) / rate) * 1000.0))
	return allowed, tokens, retryMS, resetMS
}
