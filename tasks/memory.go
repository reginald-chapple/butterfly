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

package tasks

import (
	"context"
	"slices"
	"sort"
	"sync"
	"time"
)

// MemoryBackendOption configures MemoryBackend.
type MemoryBackendOption func(*MemoryBackend)

// WithImmediate causes Manager.Enqueue to execute due tasks synchronously right
// after enqueue (and after db.OnCommit when inside a transaction). Ideal for
// unit tests that assert side effects such as sent emails without running a
// background worker goroutine.
func WithImmediate(enabled bool) MemoryBackendOption {
	return func(b *MemoryBackend) {
		b.immediate = enabled
	}
}

// MemoryBackend is an in-memory Backend implementation designed for fast,
// deterministic unit and integration tests. Safe for concurrent use.
type MemoryBackend struct {
	mu        sync.Mutex
	records   map[string]*Record
	order     []string
	idemKeys  map[string]string
	immediate bool
}

// NewMemoryBackend creates a new MemoryBackend.
func NewMemoryBackend(opts ...MemoryBackendOption) *MemoryBackend {
	b := &MemoryBackend{
		records:  make(map[string]*Record),
		idemKeys: make(map[string]string),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// IsImmediate reports whether immediate synchronous execution mode is enabled.
func (b *MemoryBackend) IsImmediate() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.immediate
}

// Enqueue stores rec in memory.
func (b *MemoryBackend) Enqueue(_ context.Context, rec *Record) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if rec.IdempotencyKey != "" {
		if _, exists := b.idemKeys[rec.IdempotencyKey]; exists {
			return ErrDuplicateIdempotencyKey
		}
		b.idemKeys[rec.IdempotencyKey] = rec.ID
	}

	b.records[rec.ID] = cloneRecord(rec)
	b.order = append(b.order, rec.ID)
	return nil
}

// Claim atomically selects the highest-priority due task (or expired lease)
// in one of queues and marks it StatusRunning with a lease until now+lease.
func (b *MemoryBackend) Claim(_ context.Context, workerID string, queues []string, lease time.Duration, now time.Time) (*Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now = now.UTC()
	var best *Record
	for _, id := range b.order {
		r := b.records[id]
		if r == nil {
			continue
		}
		if len(queues) > 0 && !slices.Contains(queues, r.Queue) {
			continue
		}
		claimable := (r.Status == StatusReady && !r.RunAt.After(now)) ||
			(r.Status == StatusRunning && r.LockedUntil != nil && !r.LockedUntil.After(now))
		if !claimable {
			continue
		}
		if best == nil || isHigherClaimOrder(r, best) {
			best = r
		}
	}
	if best == nil {
		return nil, nil
	}

	leaseUntil := now.Add(lease)
	best.Status = StatusRunning
	best.LockedBy = workerID
	best.LockedUntil = &leaseUntil
	best.Attempts++
	if best.StartedAt == nil {
		t := now
		best.StartedAt = &t
	}
	best.UpdatedAt = now
	return cloneRecord(best), nil
}

// Complete marks a running task as StatusSucceeded if still leased by workerID.
func (b *MemoryBackend) Complete(_ context.Context, id, workerID string, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	r, ok := b.records[id]
	if !ok {
		return ErrTaskNotFound
	}
	if r.Status != StatusRunning || r.LockedBy != workerID {
		return nil
	}
	now = now.UTC()
	r.Status = StatusSucceeded
	r.LockedBy = ""
	r.LockedUntil = nil
	r.LastError = ""
	r.UpdatedAt = now
	r.FinishedAt = &now
	return nil
}

// Fail records a task execution error and either schedules a retry or moves the
// task into StatusDeadLetter.
func (b *MemoryBackend) Fail(_ context.Context, id, workerID, errMsg string, retryAt *time.Time, deadLetter bool, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	r, ok := b.records[id]
	if !ok {
		return ErrTaskNotFound
	}
	if r.Status != StatusRunning || r.LockedBy != workerID {
		return nil
	}
	now = now.UTC()
	r.LockedBy = ""
	r.LockedUntil = nil
	r.LastError = errMsg
	r.UpdatedAt = now
	if deadLetter || retryAt == nil {
		r.Status = StatusDeadLetter
		r.FinishedAt = &now
	} else {
		r.Status = StatusReady
		r.RunAt = retryAt.UTC()
	}
	return nil
}

// Get returns a copy of the task record for id.
func (b *MemoryBackend) Get(_ context.Context, id string) (*Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	r, ok := b.records[id]
	if !ok {
		return nil, ErrTaskNotFound
	}
	return cloneRecord(r), nil
}

// List returns task records matching filter ordered by CreatedAt ascending.
func (b *MemoryBackend) List(_ context.Context, filter ListFilter) ([]*Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	var out []*Record
	for _, id := range b.order {
		r := b.records[id]
		if r == nil {
			continue
		}
		if filter.Queue != "" && r.Queue != filter.Queue {
			continue
		}
		if filter.Name != "" && r.Name != filter.Name {
			continue
		}
		if filter.Status != "" && r.Status != filter.Status {
			continue
		}
		out = append(out, cloneRecord(r))
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

// RequeueDeadLetter resets a dead-lettered task back to StatusReady.
func (b *MemoryBackend) RequeueDeadLetter(_ context.Context, id string, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	r, ok := b.records[id]
	if !ok {
		return ErrTaskNotFound
	}
	if r.Status != StatusDeadLetter {
		return ErrNotDeadLetter
	}
	now = now.UTC()
	r.Status = StatusReady
	r.Attempts = 0
	r.RunAt = now
	r.LastError = ""
	r.LockedBy = ""
	r.LockedUntil = nil
	r.FinishedAt = nil
	r.UpdatedAt = now
	return nil
}

// Reset clears all stored tasks (useful in test helpers).
func (b *MemoryBackend) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.records = make(map[string]*Record)
	b.order = nil
	b.idemKeys = make(map[string]string)
}

func isHigherClaimOrder(a, b *Record) bool {
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if !a.RunAt.Equal(b.RunAt) {
		return a.RunAt.Before(b.RunAt)
	}
	return a.CreatedAt.Before(b.CreatedAt)
}
