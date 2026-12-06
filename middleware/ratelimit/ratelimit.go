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

// Package ratelimit provides token-bucket HTTP rate limiting middleware for
// Butterfly with an in-memory default store, a pure-Go Redis RESP2 Lua store
// for multi-replica deployments, trusted-proxy IP extraction, standard rate
// limit headers, and RFC 9457 429 Too Many Requests responses.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"butterfly/api"
	"butterfly/auth/session"
	"butterfly/log"
)

// Sentinel errors returned by rate limiter configuration and stores.
var (
	ErrInvalidConfig = errors.New("ratelimit: invalid configuration")
	ErrStoreClosed   = errors.New("ratelimit: store is closed")
)

// Standard HTTP rate limiting response headers.
const (
	HeaderLimit      = "X-RateLimit-Limit"
	HeaderRemaining  = "X-RateLimit-Remaining"
	HeaderReset      = "X-RateLimit-Reset"
	HeaderRetryAfter = "Retry-After"
)

// Decision is the result of evaluating a token-bucket quota for a key.
type Decision struct {
	Allowed    bool
	Limit      int
	Remaining  int
	ResetAt    time.Time
	RetryAfter time.Duration
}

// Store persists and atomically updates token-bucket state across requests.
type Store interface {
	Allow(ctx context.Context, key string, ratePerSecond float64, burst int) (Decision, error)
	Close() error
}

// KeyFunc extracts the rate-limit bucket key for an incoming HTTP request.
type KeyFunc func(r *http.Request) string

// PerSecond converts requests-per-second into a token refill rate.
func PerSecond(n float64) float64 { return n }

// PerMinute converts requests-per-minute into a tokens-per-second refill rate.
func PerMinute(n float64) float64 { return n / 60.0 }

// PerHour converts requests-per-hour into a tokens-per-second refill rate.
func PerHour(n float64) float64 { return n / 3600.0 }

// Config configures token-bucket HTTP rate limiting middleware.
type Config struct {
	// Store backs token-bucket state. When nil, an in-memory MemoryStore is created.
	Store Store
	// Rate is the steady-state refill rate in tokens per second (use PerSecond/PerMinute/PerHour).
	Rate float64
	// Burst is the maximum bucket capacity (must be >= 1; defaults to ceil(Rate) or 1).
	Burst int
	// KeyFunc extracts the client bucket key (defaults to KeyByIP()).
	KeyFunc KeyFunc
	// FailOpen allows traffic through when Store returns a transient error (default true).
	FailOpen *bool
	// Skip optionally exempts specific requests from rate limiting.
	Skip func(r *http.Request) bool
}

// Limiter wraps a token-bucket Store and configuration to produce reusable
// api.Middleware and direct programmatic checks.
type Limiter struct {
	store    Store
	owned    bool
	rate     float64
	burst    int
	keyFunc  KeyFunc
	failOpen bool
	skip     func(*http.Request) bool
}

// New validates cfg and constructs a Limiter.
func New(cfg Config) (*Limiter, error) {
	if cfg.Rate <= 0 {
		return nil, fmt.Errorf("%w: rate must be > 0", ErrInvalidConfig)
	}
	burst := cfg.Burst
	if burst <= 0 {
		burst = max(int(math.Ceil(cfg.Rate)), 1)
	}

	store := cfg.Store
	owned := false
	if store == nil {
		store = NewMemoryStore(MemoryConfig{})
		owned = true
	}

	keyFn := cfg.KeyFunc
	if keyFn == nil {
		keyFn = KeyByIP()
	}

	failOpen := true
	if cfg.FailOpen != nil {
		failOpen = *cfg.FailOpen
	}

	return &Limiter{
		store:    store,
		owned:    owned,
		rate:     cfg.Rate,
		burst:    burst,
		keyFunc:  keyFn,
		failOpen: failOpen,
		skip:     cfg.Skip,
	}, nil
}

// Allow evaluates the token bucket for key directly.
func (l *Limiter) Allow(ctx context.Context, key string) (Decision, error) {
	return l.store.Allow(ctx, key, l.rate, l.burst)
}

// Close closes the underlying Store if it was created by New.
func (l *Limiter) Close() error {
	if l.owned && l.store != nil {
		return l.store.Close()
	}
	return nil
}

// Middleware returns an api.Middleware enforcing this Limiter's token bucket.
func (l *Limiter) Middleware() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if l.skip != nil && l.skip(r) {
				next.ServeHTTP(w, r)
				return
			}

			key := strings.TrimSpace(l.keyFunc(r))
			if key == "" {
				key = "ip:unknown"
			}

			dec, err := l.store.Allow(r.Context(), key, l.rate, l.burst)
			if err != nil {
				log.FromContext(r.Context()).Warn("rate limit store error",
					slog.String("key", key),
					slog.Any("error", err),
					slog.Bool("fail_open", l.failOpen),
				)
				if l.failOpen {
					next.ServeHTTP(w, r)
					return
				}
				api.WriteProblem(w, r, api.NewProblem(http.StatusServiceUnavailable, "rate limit service temporarily unavailable").
					WithType("https://butterfly.dev/problems/rate-limit-unavailable"))
				return
			}

			w.Header().Set(HeaderLimit, strconv.Itoa(dec.Limit))
			w.Header().Set(HeaderRemaining, strconv.Itoa(max(dec.Remaining, 0)))
			if !dec.ResetAt.IsZero() {
				w.Header().Set(HeaderReset, strconv.FormatInt(dec.ResetAt.Unix(), 10))
			}

			if !dec.Allowed {
				retrySecs := max(int(math.Ceil(dec.RetryAfter.Seconds())), 1)
				w.Header().Set(HeaderRetryAfter, strconv.Itoa(retrySecs))
				api.WriteProblem(w, r, api.TooManyRequests("rate limit exceeded; please retry later").
					WithType("https://butterfly.dev/problems/rate-limit-exceeded"))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// Middleware is a convenience constructor that builds a Limiter and returns its
// api.Middleware. If cfg is invalid, it panics during router wiring.
func Middleware(cfg Config) api.Middleware {
	lim, err := New(cfg)
	if err != nil {
		panic(err)
	}
	return lim.Middleware()
}

// WithScope prefixes keys generated by inner with "<scope>:" so independent
// endpoints maintain separate token buckets.
func WithScope(scope string, inner KeyFunc) KeyFunc {
	clean := strings.TrimSpace(scope)
	if inner == nil {
		inner = KeyByIP()
	}
	return func(r *http.Request) string {
		if clean == "" {
			return inner(r)
		}
		return clean + ":" + inner(r)
	}
}

// KeyByIP extracts the client IP address as "ip:<addr>".
//
// By default, X-Forwarded-For is NEVER trusted (preventing trivial header-spoofing
// bypasses). When trustedProxies contains one or more proxy IPs or CIDRs (e.g.
// "10.0.0.0/8", "127.0.0.1"), X-Forwarded-For is walked right-to-left to select
// the rightmost untrusted client IP whenever r.RemoteAddr matches a trusted proxy.
func KeyByIP(trustedProxies ...string) KeyFunc {
	prefixes := parseTrustedProxies(trustedProxies)
	return func(r *http.Request) string {
		return "ip:" + extractClientIP(r, prefixes)
	}
}

// KeyByIdentityOrIP keys requests by authenticated identity ID ("user:<id>")
// when present in context, falling back to client IP ("ip:<addr>").
func KeyByIdentityOrIP(trustedProxies ...string) KeyFunc {
	ipFn := KeyByIP(trustedProxies...)
	return func(r *http.Request) string {
		if id, ok := session.IdentityFromContext(r.Context()); ok && id != nil && id.ID != "" {
			return "user:" + id.ID
		}
		return ipFn(r)
	}
}

func parseTrustedProxies(raw []string) []netip.Prefix {
	var out []netip.Prefix
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if p, err := netip.ParsePrefix(trimmed); err == nil {
			out = append(out, p)
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(addr, bits))
		}
	}
	return out
}

func extractClientIP(r *http.Request, trusted []netip.Prefix) string {
	if r == nil {
		return "unknown"
	}
	remote := stripPort(r.RemoteAddr)
	if len(trusted) == 0 {
		return remote
	}
	remoteAddr, err := netip.ParseAddr(remote)
	if err != nil || !isTrusted(remoteAddr, trusted) {
		return remote
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remote
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		addr, err := netip.ParseAddr(candidate)
		if err != nil {
			return remote
		}
		if !isTrusted(addr, trusted) {
			return addr.String()
		}
	}
	return remote
}

func isTrusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func stripPort(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err == nil {
		return host
	}
	return trimmed
}
