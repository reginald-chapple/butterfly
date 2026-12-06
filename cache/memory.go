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
	"container/list"
	"context"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	DefaultMaxEntries = 10000
	DefaultTTL        = 5 * time.Minute
)

// MemoryConfig configures MemoryCache.
type MemoryConfig struct {
	// MaxEntries caps the number of cached items before LRU eviction (default 10,000).
	MaxEntries int
	// DefaultTTL is used when Set/Add/Incr is called with ttl == 0 (default 5m).
	DefaultTTL time.Duration
	// KeyPrefix namespaces all keys stored in this cache instance.
	KeyPrefix string
	// CleanupInterval enables an optional background janitor to sweep expired
	// entries periodically. Stopped cleanly by Close().
	CleanupInterval time.Duration
	// Clock overrides time.Now for deterministic expiration testing.
	Clock func() time.Time
}

// Stats captures runtime hit/miss/eviction metrics for MemoryCache.
type Stats struct {
	Hits      uint64
	Misses    uint64
	Evictions uint64
	Entries   int
}

type lruEntry struct {
	key       string
	value     []byte
	expiresAt time.Time // zero means no expiry
}

// MemoryCache is a concurrency-safe in-memory Cache with O(1) LRU eviction,
// per-entry TTL expiration, defensive byte copying, and an optional janitor.
type MemoryCache struct {
	mu         sync.Mutex
	maxEntries int
	defaultTTL time.Duration
	prefix     string
	clock      func() time.Time

	ll      *list.List
	entries map[string]*list.Element

	hits      uint64
	misses    uint64
	evictions uint64

	stopCh chan struct{}
	doneCh chan struct{}
	closed bool
}

var _ Cache = (*MemoryCache)(nil)

// NewMemoryCache constructs a new TTL + LRU MemoryCache.
func NewMemoryCache(cfg MemoryConfig) *MemoryCache {
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	defaultTTL := cfg.DefaultTTL
	if defaultTTL < 0 {
		defaultTTL = 0
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	c := &MemoryCache{
		maxEntries: maxEntries,
		defaultTTL: defaultTTL,
		prefix:     cfg.KeyPrefix,
		clock:      clock,
		ll:         list.New(),
		entries:    make(map[string]*list.Element, min(maxEntries, 256)),
	}

	if cfg.CleanupInterval > 0 {
		c.stopCh = make(chan struct{})
		c.doneCh = make(chan struct{})
		go c.runJanitor(cfg.CleanupInterval)
	}
	return c
}

func (c *MemoryCache) runJanitor(interval time.Duration) {
	defer close(c.doneCh)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.PurgeExpired()
		}
	}
}

// PurgeExpired removes all currently expired entries and returns the count removed.
func (c *MemoryCache) PurgeExpired() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock().UTC()
	removed := 0
	for el := c.ll.Back(); el != nil; {
		prev := el.Prev()
		ent := el.Value.(*lruEntry)
		if isExpired(ent, now) {
			c.removeElement(el)
			removed++
		}
		el = prev
	}
	return removed
}

// Stats returns a point-in-time snapshot of cache counters.
func (c *MemoryCache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{
		Hits:      c.hits,
		Misses:    c.misses,
		Evictions: c.evictions,
		Entries:   c.ll.Len(),
	}
}

// Get retrieves a defensive copy of the cached value for key, updating LRU recency.
func (c *MemoryCache) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateKey(key); err != nil {
		return nil, err
	}
	fullKey := c.prefix + key

	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.entries[fullKey]
	if !ok {
		c.misses++
		return nil, ErrCacheMiss
	}
	ent := el.Value.(*lruEntry)
	if isExpired(ent, c.clock().UTC()) {
		c.removeElement(el)
		c.misses++
		return nil, ErrCacheMiss
	}

	c.ll.MoveToFront(el)
	c.hits++
	return slices.Clone(ent.value), nil
}

// Set writes a defensive copy of value under key with ttl (0 uses DefaultTTL;
// negative ttl deletes the key).
func (c *MemoryCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateKey(key); err != nil {
		return err
	}
	fullKey := c.prefix + key

	c.mu.Lock()
	defer c.mu.Unlock()

	if ttl < 0 {
		if el, ok := c.entries[fullKey]; ok {
			c.removeElement(el)
		}
		return nil
	}

	expiresAt := c.computeExpiry(ttl)
	valCopy := slices.Clone(value)

	if el, ok := c.entries[fullKey]; ok {
		ent := el.Value.(*lruEntry)
		ent.value = valCopy
		ent.expiresAt = expiresAt
		c.ll.MoveToFront(el)
		return nil
	}

	c.insertNew(fullKey, valCopy, expiresAt)
	return nil
}

// Add inserts value only if key does not exist (or has expired).
func (c *MemoryCache) Add(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := validateKey(key); err != nil {
		return false, err
	}
	fullKey := c.prefix + key

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.entries[fullKey]; ok {
		ent := el.Value.(*lruEntry)
		if !isExpired(ent, c.clock().UTC()) {
			return false, nil
		}
		c.removeElement(el)
	}
	if ttl < 0 {
		return false, nil
	}
	c.insertNew(fullKey, slices.Clone(value), c.computeExpiry(ttl))
	return true, nil
}

// Delete removes one or more keys from the cache.
func (c *MemoryCache) Delete(ctx context.Context, keys ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, k := range keys {
		if err := validateKey(k); err != nil {
			return err
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range keys {
		if el, ok := c.entries[c.prefix+k]; ok {
			c.removeElement(el)
		}
	}
	return nil
}

// Has reports whether key is present and unexpired without altering hit/miss stats.
func (c *MemoryCache) Has(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := validateKey(key); err != nil {
		return false, err
	}
	fullKey := c.prefix + key

	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[fullKey]
	if !ok {
		return false, nil
	}
	if isExpired(el.Value.(*lruEntry), c.clock().UTC()) {
		c.removeElement(el)
		return false, nil
	}
	return true, nil
}

// Incr atomically increments an integer stored at key by delta. If key does not
// exist or has expired, it is initialized to delta with ttl.
func (c *MemoryCache) Incr(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := validateKey(key); err != nil {
		return 0, err
	}
	fullKey := c.prefix + key

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock().UTC()
	if el, ok := c.entries[fullKey]; ok {
		ent := el.Value.(*lruEntry)
		if !isExpired(ent, now) {
			cur, err := strconv.ParseInt(string(ent.value), 10, 64)
			if err != nil {
				return 0, ErrNotInteger
			}
			next := cur + delta
			ent.value = []byte(strconv.FormatInt(next, 10))
			c.ll.MoveToFront(el)
			return next, nil
		}
		c.removeElement(el)
	}

	c.insertNew(fullKey, []byte(strconv.FormatInt(delta, 10)), c.computeExpiry(ttl))
	return delta, nil
}

// Clear removes all entries from MemoryCache.
func (c *MemoryCache) Clear(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.entries = make(map[string]*list.Element, min(c.maxEntries, 256))
	return nil
}

// Close stops the background janitor goroutine if running. Safe to call multiple times.
func (c *MemoryCache) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	stopCh := c.stopCh
	doneCh := c.doneCh
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
		<-doneCh
	}
	return nil
}

func (c *MemoryCache) computeExpiry(ttl time.Duration) time.Time {
	effective := ttl
	if effective == 0 {
		effective = c.defaultTTL
	}
	if effective <= 0 {
		return time.Time{}
	}
	return c.clock().UTC().Add(effective)
}

func (c *MemoryCache) insertNew(fullKey string, val []byte, expiresAt time.Time) {
	el := c.ll.PushFront(&lruEntry{
		key:       fullKey,
		value:     val,
		expiresAt: expiresAt,
	})
	c.entries[fullKey] = el

	for c.ll.Len() > c.maxEntries {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.removeElement(oldest)
		c.evictions++
	}
}

func (c *MemoryCache) removeElement(el *list.Element) {
	c.ll.Remove(el)
	ent := el.Value.(*lruEntry)
	delete(c.entries, ent.key)
}

func isExpired(ent *lruEntry, now time.Time) bool {
	return !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt)
}
