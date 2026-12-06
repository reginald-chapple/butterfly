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

// Package cache provides Butterfly's pluggable caching layer (MemoryCache with
// O(1) LRU eviction and TTL, pure-Go RedisCache over RESP2, typed JSON
// read-through helpers, and RFC 9110 ETag / If-None-Match HTTP middleware).
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sentinel errors returned by cache backends.
var (
	ErrCacheMiss     = errors.New("cache: key not found")
	ErrInvalidKey    = errors.New("cache: invalid key")
	ErrInvalidConfig = errors.New("cache: invalid configuration")
	ErrNotInteger    = errors.New("cache: stored value is not an integer")
)

// Cache is Butterfly's backend-agnostic key-value caching interface.
type Cache interface {
	// Get retrieves the cached bytes for key, or ErrCacheMiss if absent or expired.
	Get(ctx context.Context, key string) ([]byte, error)
	// Set stores value under key for ttl (0 uses the backend's DefaultTTL).
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// Add stores value only if key does not currently exist, returning true if stored.
	Add(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error)
	// Delete removes one or more keys from the cache.
	Delete(ctx context.Context, keys ...string) error
	// Has reports whether key currently exists and has not expired.
	Has(ctx context.Context, key string) (bool, error)
	// Incr atomically adds delta to an integer counter at key (initializing it
	// to delta with ttl if missing) and returns the new value.
	Incr(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error)
	// Clear removes all keys belonging to this cache (respecting KeyPrefix when set).
	Clear(ctx context.Context) error
	// Close releases background goroutines or network connections.
	Close() error
}

// GetJSON retrieves key from c and JSON-unmarshals it into T.
func GetJSON[T any](ctx context.Context, c Cache, key string) (T, error) {
	var zero T
	raw, err := c.Get(ctx, key)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, fmt.Errorf("cache: unmarshaling key %q: %w", key, err)
	}
	return out, nil
}

// SetJSON JSON-marshals val and stores it under key in c for ttl.
func SetJSON[T any](ctx context.Context, c Cache, key string, val T, ttl time.Duration) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("cache: marshaling key %q: %w", key, err)
	}
	return c.Set(ctx, key, raw, ttl)
}

// GetOrSet implements the cache-aside read-through pattern: it returns the
// cached JSON value for key if present, or invokes loader on miss, stores the
// loaded result for ttl, and returns it.
func GetOrSet[T any](ctx context.Context, c Cache, key string, ttl time.Duration, loader func(context.Context) (T, error)) (T, error) {
	var zero T
	if val, err := GetJSON[T](ctx, c, key); err == nil {
		return val, nil
	} else if !errors.Is(err, ErrCacheMiss) {
		return zero, err
	}

	val, err := loader(ctx)
	if err != nil {
		return zero, err
	}
	if err := SetJSON(ctx, c, key, val, ttl); err != nil {
		return zero, err
	}
	return val, nil
}

func validateKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: key must not be empty", ErrInvalidKey)
	}
	if strings.ContainsAny(key, "\r\n\x00") {
		return fmt.Errorf("%w: key contains illegal control characters", ErrInvalidKey)
	}
	return nil
}
