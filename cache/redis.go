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
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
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
	defaultRedisReadTimeout  = 5 * time.Second
	defaultRedisWriteTimeout = 5 * time.Second
)

// RedisConfig configures Butterfly's zero-dependency pure-Go RESP2 RedisCache.
type RedisConfig struct {
	// URL parses redis://[user:pass@]host:port[/db] or rediss://... for TLS.
	// Explicit fields below override parsed URL values when non-empty.
	URL          string
	Addr         string
	Username     string
	Password     string
	DB           int
	KeyPrefix    string
	DefaultTTL   time.Duration
	UseTLS       bool
	TLSConfig    *tls.Config
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	PoolSize     int
}

type redisConn struct {
	raw net.Conn
	br  *bufio.Reader
	bw  *bufio.Writer
}

func (rc *redisConn) close() {
	_ = rc.raw.Close()
}

// RedisCache implements Cache over Redis's RESP2 wire protocol with connection
// pooling, TLS support (rediss://), AUTH/SELECT, and KeyPrefix isolation.
type RedisCache struct {
	cfg    RedisConfig
	mu     sync.Mutex
	pool   chan *redisConn
	closed bool
}

var _ Cache = (*RedisCache)(nil)

// NewRedisCache validates cfg and constructs a pooled RedisCache client.
func NewRedisCache(cfg RedisConfig) (*RedisCache, error) {
	resolved, err := normalizeRedisConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &RedisCache{
		cfg:  resolved,
		pool: make(chan *redisConn, resolved.PoolSize),
	}, nil
}

// UseTLS reports whether TLS is enabled for this RedisCache connection.
func (r *RedisCache) UseTLS() bool { return r.cfg.UseTLS }

// Addr returns the resolved host:port address.
func (r *RedisCache) Addr() string { return r.cfg.Addr }

// Ping verifies Redis connectivity using PING.
func (r *RedisCache) Ping(ctx context.Context) error {
	val, err := r.do(ctx, "PING")
	if err != nil {
		return err
	}
	if val.str != "PONG" {
		return fmt.Errorf("cache/redis: unexpected PING response %q", val.str)
	}
	return nil
}

// Get retrieves key from Redis, returning ErrCacheMiss if the key does not exist.
func (r *RedisCache) Get(ctx context.Context, key string) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	val, err := r.do(ctx, "GET", r.cfg.KeyPrefix+key)
	if err != nil {
		return nil, err
	}
	if val.isNil {
		return nil, ErrCacheMiss
	}
	return val.bytes, nil
}

// Set stores value under key in Redis with PX millisecond TTL.
func (r *RedisCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := validateKey(key); err != nil {
		return err
	}
	fullKey := r.cfg.KeyPrefix + key
	if ttl < 0 {
		return r.Delete(ctx, key)
	}
	effective := ttl
	if effective == 0 {
		effective = r.cfg.DefaultTTL
	}
	if effective > 0 {
		ms := max(effective.Milliseconds(), 1)
		_, err := r.do(ctx, "SET", fullKey, string(value), "PX", strconv.FormatInt(ms, 10))
		return err
	}
	_, err := r.do(ctx, "SET", fullKey, string(value))
	return err
}

// Add atomically sets key only if it does not already exist (SET ... NX).
func (r *RedisCache) Add(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	if ttl < 0 {
		return false, nil
	}
	fullKey := r.cfg.KeyPrefix + key
	effective := ttl
	if effective == 0 {
		effective = r.cfg.DefaultTTL
	}

	var (
		val respValue
		err error
	)
	if effective > 0 {
		ms := max(effective.Milliseconds(), 1)
		val, err = r.do(ctx, "SET", fullKey, string(value), "NX", "PX", strconv.FormatInt(ms, 10))
	} else {
		val, err = r.do(ctx, "SET", fullKey, string(value), "NX")
	}
	if err != nil {
		return false, err
	}
	if val.isNil {
		return false, nil
	}
	return strings.EqualFold(val.str, "OK"), nil
}

// Delete removes one or more keys via DEL.
func (r *RedisCache) Delete(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	args := make([]string, 0, len(keys)+1)
	args = append(args, "DEL")
	for _, k := range keys {
		if err := validateKey(k); err != nil {
			return err
		}
		args = append(args, r.cfg.KeyPrefix+k)
	}
	_, err := r.do(ctx, args...)
	return err
}

// Has checks key existence via EXISTS.
func (r *RedisCache) Has(ctx context.Context, key string) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	val, err := r.do(ctx, "EXISTS", r.cfg.KeyPrefix+key)
	if err != nil {
		return false, err
	}
	return val.integer > 0, nil
}

// Incr atomically adds delta to key via INCRBY and sets PEXPIRE when the key is created.
func (r *RedisCache) Incr(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	if err := validateKey(key); err != nil {
		return 0, err
	}
	fullKey := r.cfg.KeyPrefix + key
	val, err := r.do(ctx, "INCRBY", fullKey, strconv.FormatInt(delta, 10))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "not an integer") {
			return 0, ErrNotInteger
		}
		return 0, err
	}
	effective := ttl
	if effective == 0 {
		effective = r.cfg.DefaultTTL
	}
	if effective > 0 && val.integer == delta {
		ms := max(effective.Milliseconds(), 1)
		_, _ = r.do(ctx, "PEXPIRE", fullKey, strconv.FormatInt(ms, 10))
	}
	return val.integer, nil
}

// Clear removes all keys matching KeyPrefix via SCAN + DEL, or runs FLUSHDB
// when no KeyPrefix is configured.
func (r *RedisCache) Clear(ctx context.Context) error {
	if r.cfg.KeyPrefix == "" {
		_, err := r.do(ctx, "FLUSHDB")
		return err
	}

	cursor := "0"
	pattern := r.cfg.KeyPrefix + "*"
	for {
		val, err := r.do(ctx, "SCAN", cursor, "MATCH", pattern, "COUNT", "200")
		if err != nil {
			return err
		}
		if len(val.array) != 2 {
			return fmt.Errorf("cache/redis: malformed SCAN response")
		}
		cursor = string(val.array[0].bytes)
		if len(val.array[1].array) > 0 {
			delArgs := make([]string, 0, len(val.array[1].array)+1)
			delArgs = append(delArgs, "DEL")
			for _, item := range val.array[1].array {
				delArgs = append(delArgs, string(item.bytes))
			}
			if _, err := r.do(ctx, delArgs...); err != nil {
				return err
			}
		}
		if cursor == "0" {
			return nil
		}
	}
}

// Close closes all pooled connections. Safe to call multiple times.
func (r *RedisCache) Close() error {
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

func (r *RedisCache) do(ctx context.Context, args ...string) (respValue, error) {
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
		// Retry once on a fresh connection if a pooled idle connection was closed by the server.
		conn, _, err = r.acquireFresh(ctx)
		if err != nil {
			return respValue{}, err
		}
		val, err = r.execOnConn(ctx, conn, args...)
	}

	if err != nil {
		if isProtocolError(err) {
			// Application-level Redis error (e.g. WRONGTYPE): connection stream is still valid.
			r.release(conn)
		} else {
			conn.close()
		}
		return respValue{}, err
	}

	r.release(conn)
	return val, nil
}

func (r *RedisCache) acquire(ctx context.Context) (*redisConn, bool, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, false, errors.New("cache/redis: client is closed")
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

func (r *RedisCache) acquireFresh(ctx context.Context) (*redisConn, bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, r.cfg.DialTimeout)
	defer cancel()

	var (
		raw net.Conn
		err error
	)
	if r.cfg.UseTLS {
		tlsCfg := r.effectiveTLSConfig()
		d := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: r.cfg.DialTimeout},
			Config:    tlsCfg,
		}
		raw, err = d.DialContext(dialCtx, "tcp", r.cfg.Addr)
	} else {
		d := &net.Dialer{Timeout: r.cfg.DialTimeout}
		raw, err = d.DialContext(dialCtx, "tcp", r.cfg.Addr)
	}
	if err != nil {
		return nil, false, fmt.Errorf("cache/redis: dialing %s: %w", r.cfg.Addr, err)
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
			return nil, false, fmt.Errorf("cache/redis: AUTH failed: %w", authErr)
		}
	}

	if r.cfg.DB > 0 {
		if _, err := r.execOnConn(ctx, rc, "SELECT", strconv.Itoa(r.cfg.DB)); err != nil {
			rc.close()
			return nil, false, fmt.Errorf("cache/redis: SELECT %d failed: %w", r.cfg.DB, err)
		}
	}

	return rc, false, nil
}

func (r *RedisCache) release(rc *redisConn) {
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

func (r *RedisCache) execOnConn(ctx context.Context, rc *redisConn, args ...string) (respValue, error) {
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

func (r *RedisCache) effectiveTLSConfig() *tls.Config {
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

func (e respError) Error() string { return "cache/redis: " + string(e) }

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
			return respValue{}, fmt.Errorf("cache/redis: invalid integer %q: %w", line, err)
		}
		return respValue{integer: n}, nil
	case '$':
		length, err := strconv.Atoi(line)
		if err != nil {
			return respValue{}, fmt.Errorf("cache/redis: invalid bulk length %q: %w", line, err)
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
			return respValue{}, fmt.Errorf("cache/redis: invalid array length %q: %w", line, err)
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
		return respValue{}, fmt.Errorf("cache/redis: unexpected RESP prefix %q", prefix)
	}
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}
