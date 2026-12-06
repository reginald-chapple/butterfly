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
	"context"
	"math"
	"sync"
	"time"
)

const (
	defaultMaxBuckets      = 100_000
	defaultIdleTTL         = 15 * time.Minute
	defaultCleanupInterval = time.Minute
)

// MemoryConfig configures Butterfly's in-process token-bucket MemoryStore.
type MemoryConfig struct {
	// MaxBuckets caps tracked keys to protect against IP-spoofing memory exhaustion.
	MaxBuckets int
	// IdleTTL evicts buckets that have not been touched for this duration.
	IdleTTL time.Duration
	// CleanupInterval controls periodic background sweeping of idle buckets (0 disables background goroutine).
	CleanupInterval time.Duration
	// Clock overrides time.Now for deterministic unit tests.
	Clock func() time.Time
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

// MemoryStore is a concurrency-safe, bounded-memory token-bucket Store.
type MemoryStore struct {
	mu         sync.Mutex
	buckets    map[string]*tokenBucket
	maxBuckets int
	idleTTL    time.Duration
	clock      func() time.Time
	closed     bool
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

var _ Store = (*MemoryStore)(nil)

// NewMemoryStore constructs an in-memory token-bucket Store.
func NewMemoryStore(cfg MemoryConfig) *MemoryStore {
	maxBuckets := cfg.MaxBuckets
	if maxBuckets <= 0 {
		maxBuckets = defaultMaxBuckets
	}
	idleTTL := cfg.IdleTTL
	if idleTTL <= 0 {
		idleTTL = defaultIdleTTL
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	s := &MemoryStore{
		buckets:    make(map[string]*tokenBucket),
		maxBuckets: maxBuckets,
		idleTTL:    idleTTL,
		clock:      clock,
		stopCh:     make(chan struct{}),
	}

	interval := cfg.CleanupInterval
	if interval == 0 && cfg.Clock == nil {
		interval = defaultCleanupInterval
	}
	if interval > 0 {
		s.wg.Go(func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-s.stopCh:
					return
				case <-ticker.C:
					s.evictIdle()
				}
			}
		})
	}
	return s
}

// Allow evaluates and updates the token bucket for key atomically.
func (s *MemoryStore) Allow(ctx context.Context, key string, ratePerSecond float64, burst int) (Decision, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return Decision{}, err
		}
	}
	if ratePerSecond <= 0 || burst <= 0 {
		return Decision{}, ErrInvalidConfig
	}

	now := s.clock()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return Decision{}, ErrStoreClosed
	}

	b, exists := s.buckets[key]
	if !exists {
		if len(s.buckets) >= s.maxBuckets {
			s.evictLocked(now)
		}
		b = &tokenBucket{
			tokens:     float64(burst),
			lastRefill: now,
			lastSeen:   now,
		}
		s.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastRefill).Seconds()
		if elapsed > 0 {
			b.tokens = min(float64(burst), b.tokens+elapsed*ratePerSecond)
			b.lastRefill = now
		}
		b.lastSeen = now
	}

	maxCap := float64(burst)
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		remaining := int(math.Floor(b.tokens))
		resetDur := time.Duration(math.Ceil(((maxCap - b.tokens) / ratePerSecond) * float64(time.Second)))
		return Decision{
			Allowed:   true,
			Limit:     burst,
			Remaining: max(remaining, 0),
			ResetAt:   now.Add(resetDur),
		}, nil
	}

	deficit := 1.0 - b.tokens
	retryAfter := time.Duration(math.Ceil((deficit / ratePerSecond) * float64(time.Second)))
	resetDur := time.Duration(math.Ceil(((maxCap - b.tokens) / ratePerSecond) * float64(time.Second)))
	return Decision{
		Allowed:    false,
		Limit:      burst,
		Remaining:  0,
		ResetAt:    now.Add(resetDur),
		RetryAfter: max(retryAfter, time.Millisecond),
	}, nil
}

// Len returns the number of active tracked buckets.
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buckets)
}

// Close stops the background cleanup goroutine and releases tracked state.
func (s *MemoryStore) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopCh)
	s.buckets = nil
	s.mu.Unlock()

	s.wg.Wait()
	return nil
}

func (s *MemoryStore) evictIdle() {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	cutoff := now.Add(-s.idleTTL)
	for k, b := range s.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(s.buckets, k)
		}
	}
}

func (s *MemoryStore) evictLocked(now time.Time) {
	cutoff := now.Add(-s.idleTTL)
	for k, b := range s.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(s.buckets, k)
		}
	}
	if len(s.buckets) < s.maxBuckets {
		return
	}
	// Evict the oldest-seen bucket when full to preserve strict memory bounds.
	var (
		oldestKey  string
		oldestTime time.Time
		found      bool
	)
	for k, b := range s.buckets {
		if !found || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			found = true
		}
	}
	if found {
		delete(s.buckets, oldestKey)
	}
}
