// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are inspired by Django's django.tasks
// and Ory Kratos's courier dispatcher (https://github.com/ory/kratos/courier),
// Copyright © Ory Corp.
// Modifications: Single-binary typed background task queue with transactional
// outbox semantics, exponential backoff retries, and dead-letter handling.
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

// Package tasks provides Butterfly's single-binary background task queue and
// transactional outbox with typed task definitions, MemoryBackend and DBBackend
// (SQLite + PostgreSQL), exponential backoff retries, dead-letter handling,
// and an in-process / standalone worker pool.
package tasks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"butterfly/db"
)

const (
	// DefaultQueue is the default queue name when none is specified.
	DefaultQueue = "default"
	// DefaultMaxAttempts is the default total execution attempts (1 initial + 4 retries).
	DefaultMaxAttempts = 5
	// DefaultBaseBackoff is the initial retry delay before exponential doubling.
	DefaultBaseBackoff = 1 * time.Second
	// DefaultMaxBackoff caps exponential retry delays.
	DefaultMaxBackoff = 5 * time.Minute
	// DefaultTaskTimeout bounds a single task attempt execution.
	DefaultTaskTimeout = 5 * time.Minute
	// DefaultMaxPayloadBytes caps serialized JSON task payloads (1 MiB).
	DefaultMaxPayloadBytes = 1 << 20

	timeFormat = "2006-01-02T15:04:05.000000000Z"
)

// Status represents the lifecycle state of a queued task record.
type Status string

const (
	StatusReady      Status = "ready"
	StatusRunning    Status = "running"
	StatusSucceeded  Status = "succeeded"
	StatusDeadLetter Status = "dead_letter"
)

// Sentinel errors returned by the tasks package.
var (
	ErrTaskNotFound            = errors.New("tasks: task not found")
	ErrDuplicateTask           = errors.New("tasks: task definition already registered")
	ErrUnknownTask             = errors.New("tasks: unknown task name")
	ErrInvalidTask             = errors.New("tasks: invalid task definition")
	ErrPayloadTooLarge         = errors.New("tasks: payload exceeds maximum size")
	ErrInvalidPayload          = errors.New("tasks: invalid task payload")
	ErrNoManager               = errors.New("tasks: task manager not configured")
	ErrNoBackend               = errors.New("tasks: task backend must not be nil")
	ErrDuplicateIdempotencyKey = errors.New("tasks: duplicate idempotency key")
	ErrNotDeadLetter           = errors.New("tasks: task is not in dead_letter state")
)

type permanentError struct {
	err error
}

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent wraps err to signal that the task must NOT be retried and should
// transition immediately to StatusDeadLetter.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err: err}
}

// IsPermanent reports whether err (or any wrapped error) was marked non-retryable.
func IsPermanent(err error) bool {
	var pe *permanentError
	return errors.As(err, &pe)
}

// Record represents a persisted or in-memory task instance.
type Record struct {
	ID             string
	Name           string
	Queue          string
	Payload        []byte
	Status         Status
	Priority       int
	Attempts       int
	MaxAttempts    int
	RunAt          time.Time
	LockedBy       string
	LockedUntil    *time.Time
	LastError      string
	IdempotencyKey string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	StartedAt      *time.Time
	FinishedAt     *time.Time
}

// ListFilter narrows task queries in Backend.List.
type ListFilter struct {
	Queue  string
	Name   string
	Status Status
	Limit  int
}

// Backend is the persistence and claiming contract for background tasks.
type Backend interface {
	Enqueue(ctx context.Context, rec *Record) error
	Claim(ctx context.Context, workerID string, queues []string, lease time.Duration, now time.Time) (*Record, error)
	Complete(ctx context.Context, id, workerID string, now time.Time) error
	Fail(ctx context.Context, id, workerID string, errMsg string, retryAt *time.Time, deadLetter bool, now time.Time) error
	Get(ctx context.Context, id string) (*Record, error)
	List(ctx context.Context, filter ListFilter) ([]*Record, error)
	RequeueDeadLetter(ctx context.Context, id string, now time.Time) error
}

// TransactionalBackend is implemented by backends (such as DBBackend) whose
// Enqueue writes directly inside the caller's active *db.DB transaction.
type TransactionalBackend interface {
	Backend
	// ParticipatesInTx reports whether Enqueue participates in ctx's active DB transaction.
	ParticipatesInTx(ctx context.Context) bool
}

// HandlerFunc executes a typed background task payload.
type HandlerFunc[P any] func(ctx context.Context, payload P) error

// Definition describes a strongly typed background task and its default execution policy.
type Definition[P any] struct {
	Name        string
	Queue       string
	Priority    int
	MaxAttempts int
	BaseBackoff time.Duration
	MaxBackoff  time.Duration
	Timeout     time.Duration
	Handler     HandlerFunc[P]
}

// DefOption customizes a Definition constructed via Define.
type DefOption func(*defSettings)

type defSettings struct {
	queue       string
	priority    int
	maxAttempts int
	baseBackoff time.Duration
	maxBackoff  time.Duration
	timeout     time.Duration
}

// WithDefaultQueue sets the task definition's default queue name.
func WithDefaultQueue(queue string) DefOption {
	return func(s *defSettings) { s.queue = strings.TrimSpace(queue) }
}

// WithDefaultPriority sets the task definition's default priority (higher runs first).
func WithDefaultPriority(priority int) DefOption {
	return func(s *defSettings) { s.priority = priority }
}

// WithDefaultMaxAttempts sets the maximum total execution attempts before dead-lettering.
func WithDefaultMaxAttempts(n int) DefOption {
	return func(s *defSettings) { s.maxAttempts = n }
}

// WithBackoff sets the exponential retry base and maximum backoff durations.
func WithBackoff(base, maxDelay time.Duration) DefOption {
	return func(s *defSettings) {
		s.baseBackoff = base
		s.maxBackoff = maxDelay
	}
}

// WithTimeout sets the per-attempt execution timeout.
func WithTimeout(d time.Duration) DefOption {
	return func(s *defSettings) { s.timeout = d }
}

// Define creates a typed task Definition with sensible defaults.
func Define[P any](name string, handler HandlerFunc[P], opts ...DefOption) Definition[P] {
	s := defSettings{
		queue:       DefaultQueue,
		maxAttempts: DefaultMaxAttempts,
		baseBackoff: DefaultBaseBackoff,
		maxBackoff:  DefaultMaxBackoff,
		timeout:     DefaultTaskTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&s)
		}
	}
	if s.queue == "" {
		s.queue = DefaultQueue
	}
	if s.maxAttempts <= 0 {
		s.maxAttempts = DefaultMaxAttempts
	}
	if s.baseBackoff <= 0 {
		s.baseBackoff = DefaultBaseBackoff
	}
	if s.maxBackoff < s.baseBackoff {
		s.maxBackoff = s.baseBackoff
	}
	if s.timeout <= 0 {
		s.timeout = DefaultTaskTimeout
	}

	return Definition[P]{
		Name:        strings.TrimSpace(name),
		Queue:       s.queue,
		Priority:    s.priority,
		MaxAttempts: s.maxAttempts,
		BaseBackoff: s.baseBackoff,
		MaxBackoff:  s.maxBackoff,
		Timeout:     s.timeout,
		Handler:     handler,
	}
}

// Enqueue enqueues payload for d using m (convenience wrapper around tasks.Enqueue).
func (d Definition[P]) Enqueue(ctx context.Context, m *Manager, payload P, opts ...EnqueueOption) (*Record, error) {
	return Enqueue(ctx, m, d, payload, opts...)
}

// EnqueueOption overrides per-enqueue scheduling and retry parameters.
type EnqueueOption func(*enqueueSettings)

type enqueueSettings struct {
	queue          string
	priority       *int
	maxAttempts    *int
	runAt          *time.Time
	delay          time.Duration
	idempotencyKey string
}

// WithQueue overrides the target queue for this task instance.
func WithQueue(queue string) EnqueueOption {
	return func(s *enqueueSettings) { s.queue = strings.TrimSpace(queue) }
}

// WithPriority overrides the task priority for this instance.
func WithPriority(priority int) EnqueueOption {
	return func(s *enqueueSettings) { s.priority = &priority }
}

// WithMaxAttempts overrides the maximum attempt count for this instance.
func WithMaxAttempts(n int) EnqueueOption {
	return func(s *enqueueSettings) { s.maxAttempts = &n }
}

// WithRunAt schedules the task to execute no earlier than t.
func WithRunAt(t time.Time) EnqueueOption {
	return func(s *enqueueSettings) {
		utc := t.UTC()
		s.runAt = &utc
	}
}

// WithDelay schedules the task to execute after delay d from now.
func WithDelay(d time.Duration) EnqueueOption {
	return func(s *enqueueSettings) { s.delay = d }
}

// WithIdempotencyKey attaches a unique deduplication key to the enqueued task.
func WithIdempotencyKey(key string) EnqueueOption {
	return func(s *enqueueSettings) { s.idempotencyKey = strings.TrimSpace(key) }
}

type registeredTask struct {
	name        string
	queue       string
	priority    int
	maxAttempts int
	baseBackoff time.Duration
	maxBackoff  time.Duration
	timeout     time.Duration
	exec        func(ctx context.Context, rawPayload []byte) error
}

// Registry maps registered task names to their strongly typed decoders and handlers.
// Only explicitly registered task names can be executed (preventing arbitrary
// deserialization / dispatch attacks).
type Registry struct {
	mu              sync.RWMutex
	tasks           map[string]*registeredTask
	maxPayloadBytes int
}

// NewRegistry constructs an empty task Registry.
func NewRegistry() *Registry {
	return &Registry{
		tasks:           make(map[string]*registeredTask),
		maxPayloadBytes: DefaultMaxPayloadBytes,
	}
}

// RegisterTask registers a typed Definition[P] on r.
func RegisterTask[P any](r *Registry, def Definition[P]) error {
	if r == nil {
		return ErrInvalidTask
	}
	name := strings.TrimSpace(def.Name)
	if name == "" || def.Handler == nil {
		return fmt.Errorf("%w: name and handler are required", ErrInvalidTask)
	}

	queue := strings.TrimSpace(def.Queue)
	if queue == "" {
		queue = DefaultQueue
	}
	maxAttempts := def.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	baseBackoff := def.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = DefaultBaseBackoff
	}
	maxBackoff := def.MaxBackoff
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	timeout := def.Timeout
	if timeout <= 0 {
		timeout = DefaultTaskTimeout
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.tasks[name]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateTask, name)
	}

	maxBytes := r.maxPayloadBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPayloadBytes
	}

	r.tasks[name] = &registeredTask{
		name:        name,
		queue:       queue,
		priority:    def.Priority,
		maxAttempts: maxAttempts,
		baseBackoff: baseBackoff,
		maxBackoff:  maxBackoff,
		timeout:     timeout,
		exec: func(ctx context.Context, raw []byte) error {
			if len(raw) > maxBytes {
				return Permanent(fmt.Errorf("%w: %d bytes > %d", ErrPayloadTooLarge, len(raw), maxBytes))
			}
			var payload P
			if err := decodeStrictJSON(raw, &payload); err != nil {
				return Permanent(fmt.Errorf("%w: %v", ErrInvalidPayload, err))
			}
			return def.Handler(ctx, payload)
		},
	}
	return nil
}

func (r *Registry) lookup(name string) (*registeredTask, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tasks[name]
	return t, ok
}

// Names returns all registered task names.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.tasks))
	for k := range r.tasks {
		names = append(names, k)
	}
	return names
}

// Manager coordinates task registration, transactional outbox enqueueing,
// wake-up signaling, and worker execution.
type Manager struct {
	backend         Backend
	registry        *Registry
	logger          *slog.Logger
	clock           func() time.Time
	maxPayloadBytes int
	wakeCh          chan struct{}
}

// ManagerOption configures Manager construction.
type ManagerOption func(*Manager)

// WithRegistry supplies a pre-populated task Registry.
func WithRegistry(r *Registry) ManagerOption {
	return func(m *Manager) {
		if r != nil {
			m.registry = r
		}
	}
}

// WithLogger sets the structured logger used by Manager and its Workers.
func WithLogger(logger *slog.Logger) ManagerOption {
	return func(m *Manager) {
		if logger != nil {
			m.logger = logger
		}
	}
}

// WithClock injects a custom clock for deterministic scheduling and retry tests.
func WithClock(fn func() time.Time) ManagerOption {
	return func(m *Manager) {
		if fn != nil {
			m.clock = fn
		}
	}
}

// WithMaxPayloadBytes overrides the serialized JSON payload size cap (default 1 MiB).
func WithMaxPayloadBytes(n int) ManagerOption {
	return func(m *Manager) {
		if n > 0 {
			m.maxPayloadBytes = n
		}
	}
}

// NewManager creates a Manager backed by backend.
func NewManager(backend Backend, opts ...ManagerOption) (*Manager, error) {
	if backend == nil {
		return nil, ErrNoBackend
	}
	m := &Manager{
		backend:         backend,
		registry:        NewRegistry(),
		logger:          slog.Default(),
		clock:           func() time.Time { return time.Now().UTC() },
		maxPayloadBytes: DefaultMaxPayloadBytes,
		wakeCh:          make(chan struct{}, 1),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	m.registry.maxPayloadBytes = m.maxPayloadBytes
	return m, nil
}

// Backend returns the configured Backend.
func (m *Manager) Backend() Backend { return m.backend }

// Registry returns the underlying task Registry.
func (m *Manager) Registry() *Registry { return m.registry }

// Register adds a typed task Definition[P] to m's Registry.
func Register[P any](m *Manager, def Definition[P]) error {
	if m == nil {
		return ErrNoManager
	}
	return RegisterTask(m.registry, def)
}

// Enqueue serializes payload and enqueues a task for def on m.
//
// Transactional outbox behavior:
//   - If m uses DBBackend and ctx carries an active transaction on the same DB,
//     the task row is inserted inside that transaction (so a rollback atomically
//     removes it and a commit atomically publishes it) and a db.OnCommit hook
//     wakes workers immediately after commit.
//   - Otherwise (e.g. MemoryBackend), if ctx is inside a transaction, Enqueue
//     defers backend insertion via db.OnCommit so rolled-back transactions never
//     enqueue or run the task.
//   - When MemoryBackend is configured in immediate mode, committed/non-tx
//     tasks execute synchronously right after enqueue.
func Enqueue[P any](ctx context.Context, m *Manager, def Definition[P], payload P, opts ...EnqueueOption) (*Record, error) {
	if m == nil {
		return nil, ErrNoManager
	}
	if ctx == nil {
		ctx = context.Background()
	}

	name := strings.TrimSpace(def.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: empty task name", ErrInvalidTask)
	}

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: marshaling payload: %v", ErrInvalidPayload, err)
	}
	if len(rawPayload) > m.maxPayloadBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrPayloadTooLarge, len(rawPayload), m.maxPayloadBytes)
	}

	var s enqueueSettings
	for _, opt := range opts {
		if opt != nil {
			opt(&s)
		}
	}

	queue := def.Queue
	if s.queue != "" {
		queue = s.queue
	}
	if queue == "" {
		queue = DefaultQueue
	}

	priority := def.Priority
	if s.priority != nil {
		priority = *s.priority
	}

	maxAttempts := def.MaxAttempts
	if s.maxAttempts != nil {
		maxAttempts = *s.maxAttempts
	}
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}

	now := m.clock().UTC()
	runAt := now
	if s.runAt != nil {
		runAt = s.runAt.UTC()
	} else if s.delay > 0 {
		runAt = now.Add(s.delay)
	}

	rec := &Record{
		ID:             uuid.NewString(),
		Name:           name,
		Queue:          queue,
		Payload:        rawPayload,
		Status:         StatusReady,
		Priority:       priority,
		Attempts:       0,
		MaxAttempts:    maxAttempts,
		RunAt:          runAt,
		IdempotencyKey: s.idempotencyKey,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	// Case 1: Transactional DB backend participating in the active SQL transaction.
	if tb, ok := m.backend.(TransactionalBackend); ok && tb.ParticipatesInTx(ctx) {
		if err := m.backend.Enqueue(ctx, rec); err != nil {
			return nil, err
		}
		_ = db.OnCommit(ctx, func(_ context.Context) error {
			m.notify()
			return nil
		})
		return cloneRecord(rec), nil
	}

	// Case 2: Non-transactional backend (e.g. MemoryBackend) inside a DB transaction.
	if db.InTransaction(ctx) {
		enqueuedCopy := cloneRecord(rec)
		if err := db.OnCommit(ctx, func(cbCtx context.Context) error {
			return m.enqueueDirect(cbCtx, enqueuedCopy)
		}); err != nil {
			return nil, err
		}
		return cloneRecord(rec), nil
	}

	// Case 3: Outside any transaction.
	if err := m.enqueueDirect(ctx, rec); err != nil {
		return nil, err
	}
	return cloneRecord(rec), nil
}

func (m *Manager) enqueueDirect(ctx context.Context, rec *Record) error {
	if err := m.backend.Enqueue(ctx, rec); err != nil {
		return err
	}
	m.notify()

	// Support MemoryBackend immediate-execution mode for fast synchronous unit tests.
	if mem, ok := m.backend.(*MemoryBackend); ok && mem.IsImmediate() {
		now := m.clock().UTC()
		if !rec.RunAt.After(now) {
			w := m.NewWorker(WorkerConfig{
				Concurrency: 1,
				Queues:      []string{rec.Queue},
			})
			_, _ = w.RunOnce(ctx)
		}
	}
	return nil
}

func (m *Manager) notify() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// Get retrieves a task record by ID.
func (m *Manager) Get(ctx context.Context, id string) (*Record, error) {
	return m.backend.Get(ctx, id)
}

// List returns task records matching filter.
func (m *Manager) List(ctx context.Context, filter ListFilter) ([]*Record, error) {
	return m.backend.List(ctx, filter)
}

// RequeueDeadLetter resets a dead-lettered task back to StatusReady with attempts reset to 0.
func (m *Manager) RequeueDeadLetter(ctx context.Context, id string) error {
	if err := m.backend.RequeueDeadLetter(ctx, id, m.clock().UTC()); err != nil {
		return err
	}
	m.notify()
	return nil
}

type managerContextKey struct{}

// WithManager attaches m to ctx so downstream code can call EnqueueFromContext.
func WithManager(ctx context.Context, m *Manager) context.Context {
	return context.WithValue(ctx, managerContextKey{}, m)
}

// ManagerFromContext retrieves the *Manager previously attached via WithManager.
func ManagerFromContext(ctx context.Context) (*Manager, bool) {
	if ctx == nil {
		return nil, false
	}
	m, ok := ctx.Value(managerContextKey{}).(*Manager)
	return m, ok && m != nil
}

// EnqueueFromContext enqueues payload using the *Manager stored in ctx.
func EnqueueFromContext[P any](ctx context.Context, def Definition[P], payload P, opts ...EnqueueOption) (*Record, error) {
	m, ok := ManagerFromContext(ctx)
	if !ok {
		return nil, ErrNoManager
	}
	return Enqueue(ctx, m, def, payload, opts...)
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject trailing garbage after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func cloneRecord(r *Record) *Record {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Payload != nil {
		cp.Payload = append([]byte(nil), r.Payload...)
	}
	if r.LockedUntil != nil {
		t := *r.LockedUntil
		cp.LockedUntil = &t
	}
	if r.StartedAt != nil {
		t := *r.StartedAt
		cp.StartedAt = &t
	}
	if r.FinishedAt != nil {
		t := *r.FinishedAt
		cp.FinishedAt = &t
	}
	return &cp
}
