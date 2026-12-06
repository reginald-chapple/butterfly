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
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"butterfly/log"
)

const (
	DefaultWorkerConcurrency  = 4
	DefaultWorkerPollInterval = 500 * time.Millisecond
	DefaultLeaseDuration      = 5 * time.Minute
)

// WorkerConfig configures an in-process or standalone background task worker pool.
type WorkerConfig struct {
	WorkerID      string
	Concurrency   int
	Queues        []string
	PollInterval  time.Duration
	LeaseDuration time.Duration
	Logger        *slog.Logger
}

// DefaultWorkerConfig returns sensible defaults for Butterfly's worker pool.
func DefaultWorkerConfig() WorkerConfig {
	return WorkerConfig{
		Concurrency:   DefaultWorkerConcurrency,
		Queues:        []string{DefaultQueue},
		PollInterval:  DefaultWorkerPollInterval,
		LeaseDuration: DefaultLeaseDuration,
	}
}

func (c WorkerConfig) normalized(fallbackLogger *slog.Logger) WorkerConfig {
	if strings.TrimSpace(c.WorkerID) == "" {
		c.WorkerID = "worker-" + uuid.NewString()[:8]
	}
	if c.Concurrency <= 0 {
		c.Concurrency = DefaultWorkerConcurrency
	}
	if len(c.Queues) == 0 {
		c.Queues = []string{DefaultQueue}
	} else {
		c.Queues = slices.Clone(c.Queues)
	}
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultWorkerPollInterval
	}
	if c.LeaseDuration <= 0 {
		c.LeaseDuration = DefaultLeaseDuration
	}
	if c.Logger == nil {
		if fallbackLogger != nil {
			c.Logger = fallbackLogger
		} else {
			c.Logger = slog.Default()
		}
	}
	return c
}

// Worker polls and executes tasks from a Manager's Backend across a bounded
// pool of worker goroutines with graceful shutdown and panic recovery.
type Worker struct {
	manager *Manager
	cfg     WorkerConfig

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// NewWorker creates a Worker pool attached to m.
func (m *Manager) NewWorker(cfg WorkerConfig) *Worker {
	return &Worker{
		manager: m,
		cfg:     cfg.normalized(m.logger),
	}
}

// Start launches the worker pool in the background. Call Shutdown to drain
// in-flight jobs cleanly.
func (w *Worker) Start(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	w.done = make(chan struct{})
	w.running = true

	go func() {
		defer close(w.done)
		w.runLoop(runCtx)
	}()
	return nil
}

// Shutdown signals workers to stop claiming new tasks and waits for in-flight
// tasks to finish or until ctx expires.
func (w *Worker) Shutdown(ctx context.Context) error {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return nil
	}
	cancel := w.cancel
	done := w.done
	w.running = false
	w.mu.Unlock()

	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Run runs the worker pool in the foreground until ctx is canceled and all
// in-flight tasks finish.
func (w *Worker) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.runLoop(ctx)
	return nil
}

func (w *Worker) runLoop(ctx context.Context) {
	w.cfg.Logger.Info("task worker pool started",
		slog.String("worker_id", w.cfg.WorkerID),
		slog.Int("concurrency", w.cfg.Concurrency),
		slog.Any("queues", w.cfg.Queues),
	)

	var wg sync.WaitGroup
	for i := range w.cfg.Concurrency {
		wg.Add(1)
		slotID := fmt.Sprintf("%s-%d", w.cfg.WorkerID, i+1)
		go func(id string) {
			defer wg.Done()
			w.workerLoop(ctx, id)
		}(slotID)
	}
	wg.Wait()

	w.cfg.Logger.Info("task worker pool stopped", slog.String("worker_id", w.cfg.WorkerID))
}

func (w *Worker) workerLoop(ctx context.Context, slotID string) {
	ticker := time.NewTicker(w.cfg.PollInterval)
	defer ticker.Stop()

	for {
		if ctx.Err() != nil {
			return
		}

		processed, err := w.runOneSlot(ctx, slotID)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			w.cfg.Logger.Error("task claim error", slog.String("worker", slotID), slog.Any("err", err))
		}
		if processed {
			// Immediately loop to drain any additional ready tasks without sleeping.
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-w.manager.wakeCh:
		case <-ticker.C:
		}
	}
}

// RunOnce claims and executes at most one due task, returning true if a task
// was executed. Useful for deterministic tests.
func (w *Worker) RunOnce(ctx context.Context) (bool, error) {
	return w.runOneSlot(ctx, w.cfg.WorkerID)
}

// Drain executes due tasks sequentially until no more tasks are currently due
// (or ctx is canceled), returning the number of tasks processed.
func (w *Worker) Drain(ctx context.Context) (int, error) {
	count := 0
	for {
		if ctx.Err() != nil {
			return count, ctx.Err()
		}
		processed, err := w.RunOnce(ctx)
		if err != nil {
			return count, err
		}
		if !processed {
			return count, nil
		}
		count++
	}
}

func (w *Worker) runOneSlot(ctx context.Context, slotID string) (bool, error) {
	now := w.manager.clock().UTC()
	rec, err := w.manager.backend.Claim(ctx, slotID, w.cfg.Queues, w.cfg.LeaseDuration, now)
	if err != nil {
		return false, err
	}
	if rec == nil {
		return false, nil
	}

	w.executeRecord(ctx, slotID, rec)
	return true, nil
}

func (w *Worker) executeRecord(parentCtx context.Context, slotID string, rec *Record) {
	taskLogger := w.cfg.Logger.With(
		slog.String("task_id", rec.ID),
		slog.String("task_name", rec.Name),
		slog.String("queue", rec.Queue),
		slog.Int("attempt", rec.Attempts),
		slog.Int("max_attempts", rec.MaxAttempts),
		slog.String("worker", slotID),
	)

	rt, ok := w.manager.registry.lookup(rec.Name)
	if !ok {
		errMsg := fmt.Sprintf("%s: %s", ErrUnknownTask.Error(), rec.Name)
		taskLogger.Error("unknown task dead-lettered", slog.String("error", errMsg))
		_ = w.manager.backend.Fail(context.WithoutCancel(parentCtx), rec.ID, slotID, errMsg, nil, true, w.manager.clock().UTC())
		return
	}

	execCtx := log.WithContext(parentCtx, taskLogger)
	execCtx = WithManager(execCtx, w.manager)
	var cancel context.CancelFunc
	if rt.timeout > 0 {
		execCtx, cancel = context.WithTimeout(execCtx, rt.timeout)
		defer cancel()
	}

	start := time.Now()
	execErr := invokeSafely(execCtx, rt.exec, rec.Payload, taskLogger)
	elapsed := time.Since(start)

	doneNow := w.manager.clock().UTC()
	finishCtx := context.WithoutCancel(parentCtx)

	if execErr == nil {
		if err := w.manager.backend.Complete(finishCtx, rec.ID, slotID, doneNow); err != nil {
			taskLogger.Error("failed to mark task succeeded", slog.Any("err", err))
			return
		}
		taskLogger.Debug("task succeeded", slog.Int64("duration_ms", elapsed.Milliseconds()))
		return
	}

	deadLetter := IsPermanent(execErr) || rec.Attempts >= rec.MaxAttempts
	var retryAt *time.Time
	if !deadLetter {
		backoff := computeBackoff(rec.Attempts, rt.baseBackoff, rt.maxBackoff)
		nextRun := doneNow.Add(backoff)
		retryAt = &nextRun
	}

	if err := w.manager.backend.Fail(finishCtx, rec.ID, slotID, execErr.Error(), retryAt, deadLetter, doneNow); err != nil {
		taskLogger.Error("failed to record task failure", slog.Any("err", err))
		return
	}

	if deadLetter {
		taskLogger.Error("task moved to dead_letter",
			slog.String("error", execErr.Error()),
			slog.Int64("duration_ms", elapsed.Milliseconds()),
		)
	} else {
		taskLogger.Warn("task failed; scheduled retry",
			slog.String("error", execErr.Error()),
			slog.Time("retry_at", *retryAt),
			slog.Int64("duration_ms", elapsed.Milliseconds()),
		)
	}
}

func invokeSafely(ctx context.Context, fn func(context.Context, []byte) error, payload []byte, logger *slog.Logger) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			logger.Error("task handler panicked",
				slog.Any("panic", rec),
				slog.String("stack", string(debug.Stack())),
			)
			err = fmt.Errorf("task panic: %v", rec)
		}
	}()
	return fn(ctx, payload)
}

// computeBackoff returns base * 2^(attempt-1) capped at maxDelay.
func computeBackoff(attempt int, base, maxDelay time.Duration) time.Duration {
	if base <= 0 {
		base = DefaultBaseBackoff
	}
	if maxDelay < base {
		maxDelay = base
	}
	if attempt <= 1 {
		return base
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= maxDelay/2 {
			return maxDelay
		}
		delay *= 2
	}
	if delay > maxDelay {
		return maxDelay
	}
	return delay
}
