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

package tasks_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/cli"
	"butterfly/config"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/tasks"
	"butterfly/testkit"
)

type emailJob struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
}

func silentLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func openMigratedTasksDB(t *testing.T) *db.DB {
	t.Helper()
	database, err := db.OpenMemory(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(tasks.Migration()))
	_, err = migrate.NewRunner(database, reg).Up(t.Context())
	require.NoError(t, err)
	return database
}

func TestTransactionalOutbox_DBBackendRollbackNeverRunsAndCommitExecutes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	database := openMigratedTasksDB(t)
	_, err := database.ExecContext(ctx, `CREATE TABLE orders (id TEXT PRIMARY KEY)`)
	require.NoError(t, err)

	backend, err := tasks.NewDBBackend(database)
	require.NoError(t, err)

	mgr, err := tasks.NewManager(backend, tasks.WithLogger(silentLogger()))
	require.NoError(t, err)

	var (
		mu       sync.Mutex
		executed []emailJob
	)
	def := tasks.Define("orders.notify", func(_ context.Context, p emailJob) error {
		mu.Lock()
		executed = append(executed, p)
		mu.Unlock()
		return nil
	})
	require.NoError(t, tasks.Register(mgr, def))

	// 1. Rolled-back outer transaction: task must NOT be persisted or executed.
	errRollback := errors.New("boom")
	err = database.Atomic(ctx, func(txCtx context.Context) error {
		_, err := database.ExecContext(txCtx, `INSERT INTO orders (id) VALUES (?)`, "ord-1")
		require.NoError(t, err)
		_, err = tasks.Enqueue(txCtx, mgr, def, emailJob{To: "rolledback@example.com", Subject: "never"})
		require.NoError(t, err)
		return errRollback
	})
	require.ErrorIs(t, err, errRollback)

	w := mgr.NewWorker(tasks.WorkerConfig{Concurrency: 1, Logger: silentLogger()})
	n, err := w.Drain(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Empty(t, executed)

	// 2. Committed outer tx with a rolled-back nested savepoint:
	//    only the committed task runs; the savepoint-rolled-back task never runs!
	err = database.Atomic(ctx, func(txCtx context.Context) error {
		_, err := database.ExecContext(txCtx, `INSERT INTO orders (id) VALUES (?)`, "ord-2")
		require.NoError(t, err)
		_, err = tasks.Enqueue(txCtx, mgr, def, emailJob{To: "committed@example.com", Subject: "yes"})
		require.NoError(t, err)

		spErr := database.Atomic(txCtx, func(spCtx context.Context) error {
			_, err := tasks.Enqueue(spCtx, mgr, def, emailJob{To: "savepoint-rb@example.com", Subject: "no"})
			require.NoError(t, err)
			return errRollback
		})
		require.ErrorIs(t, spErr, errRollback)
		return nil
	})
	require.NoError(t, err)

	n, err = w.Drain(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	require.Len(t, executed, 1)
	assert.Equal(t, "committed@example.com", executed[0].To)
}

func TestTransactionalOutbox_MemoryBackendHonorsOnCommit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	database := openMigratedTasksDB(t)
	mem := tasks.NewMemoryBackend(tasks.WithImmediate(true))
	mgr, err := tasks.NewManager(mem, tasks.WithLogger(silentLogger()))
	require.NoError(t, err)

	var delivered []string
	def := tasks.Define("mem.notify", func(_ context.Context, p emailJob) error {
		delivered = append(delivered, p.To)
		return nil
	})
	require.NoError(t, tasks.Register(mgr, def))

	// Rolled-back transaction suppresses immediate MemoryBackend task.
	_ = database.Atomic(ctx, func(txCtx context.Context) error {
		_, err := def.Enqueue(txCtx, mgr, emailJob{To: "nope@example.com"})
		require.NoError(t, err)
		assert.Empty(t, delivered, "task must not run before commit")
		return errors.New("abort")
	})
	assert.Empty(t, delivered)

	// Committed transaction fires task immediately on commit.
	require.NoError(t, database.Atomic(ctx, func(txCtx context.Context) error {
		_, err := def.Enqueue(txCtx, mgr, emailJob{To: "ok@example.com"})
		require.NoError(t, err)
		assert.Empty(t, delivered, "task must wait for commit")
		return nil
	}))
	assert.Equal(t, []string{"ok@example.com"}, delivered)
}

func TestDBBackend_ExponentialBackoffRetriesAndDeadLetter(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	database := openMigratedTasksDB(t)
	backend, err := tasks.NewDBBackend(database)
	require.NoError(t, err)

	mgr, err := tasks.NewManager(backend, tasks.WithClock(clock), tasks.WithLogger(silentLogger()))
	require.NoError(t, err)

	// Task 1: Flaky task succeeds on 3rd attempt (backoff 2s, then 4s).
	var flakyAttempts int
	flakyDef := tasks.Define("flaky.job", func(_ context.Context, _ emailJob) error {
		flakyAttempts++
		if flakyAttempts < 3 {
			return fmt.Errorf("temporary failure #%d", flakyAttempts)
		}
		return nil
	}, tasks.WithDefaultMaxAttempts(4), tasks.WithBackoff(2*time.Second, 30*time.Second))
	require.NoError(t, tasks.Register(mgr, flakyDef))

	// Task 2: Always fails -> dead-lettered after 2 attempts.
	alwaysFailDef := tasks.Define("broken.job", func(_ context.Context, _ emailJob) error {
		return errors.New("persistent error")
	}, tasks.WithDefaultMaxAttempts(2), tasks.WithBackoff(1*time.Second, 10*time.Second))
	require.NoError(t, tasks.Register(mgr, alwaysFailDef))

	// Task 3: Permanent error -> dead-lettered immediately on attempt 1.
	permFailDef := tasks.Define("perm.job", func(_ context.Context, _ emailJob) error {
		return tasks.Permanent(errors.New("bad input"))
	}, tasks.WithDefaultMaxAttempts(5))
	require.NoError(t, tasks.Register(mgr, permFailDef))

	w := mgr.NewWorker(tasks.WorkerConfig{Concurrency: 1, Logger: silentLogger()})

	// Test flaky retry schedule.
	rec1, err := flakyDef.Enqueue(ctx, mgr, emailJob{To: "flaky@example.com"})
	require.NoError(t, err)

	// Attempt 1 fails -> backoff = 2s.
	ran, err := w.RunOnce(ctx)
	require.NoError(t, err)
	assert.True(t, ran)
	got1, err := mgr.Get(ctx, rec1.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusReady, got1.Status)
	assert.Equal(t, 1, got1.Attempts)
	assert.Equal(t, now.Add(2*time.Second), got1.RunAt)
	assert.Contains(t, got1.LastError, "temporary failure #1")

	// 1s later: NOT due yet.
	advance(1 * time.Second)
	ran, err = w.RunOnce(ctx)
	require.NoError(t, err)
	assert.False(t, ran)

	// +1s (total 2s): Attempt 2 fails -> backoff = 4s.
	advance(1 * time.Second)
	ran, err = w.RunOnce(ctx)
	require.NoError(t, err)
	assert.True(t, ran)
	got1, err = mgr.Get(ctx, rec1.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusReady, got1.Status)
	assert.Equal(t, 2, got1.Attempts)
	assert.Equal(t, now.Add(4*time.Second), got1.RunAt)

	// +4s: Attempt 3 succeeds!
	advance(4 * time.Second)
	ran, err = w.RunOnce(ctx)
	require.NoError(t, err)
	assert.True(t, ran)
	got1, err = mgr.Get(ctx, rec1.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusSucceeded, got1.Status)
	assert.Equal(t, 3, got1.Attempts)
	assert.NotNil(t, got1.FinishedAt)

	// Test dead-letter after exhausting MaxAttempts + RequeueDeadLetter.
	rec2, err := alwaysFailDef.Enqueue(ctx, mgr, emailJob{To: "dead@example.com"})
	require.NoError(t, err)
	_, err = w.RunOnce(ctx)
	require.NoError(t, err)
	advance(2 * time.Second)
	_, err = w.RunOnce(ctx)
	require.NoError(t, err)

	got2, err := mgr.Get(ctx, rec2.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusDeadLetter, got2.Status)
	assert.Equal(t, 2, got2.Attempts)
	assert.Contains(t, got2.LastError, "persistent error")

	require.NoError(t, mgr.RequeueDeadLetter(ctx, rec2.ID))
	got2, err = mgr.Get(ctx, rec2.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusReady, got2.Status)
	assert.Equal(t, 0, got2.Attempts)

	// Test Permanent error dead-letters on first attempt.
	rec3, err := permFailDef.Enqueue(ctx, mgr, emailJob{To: "perm@example.com"})
	require.NoError(t, err)
	// Drain rec2 first or run specifically by queue; rec3 is same queue, let's check both.
	_, err = w.Drain(ctx)
	require.NoError(t, err)
	got3, err := mgr.Get(ctx, rec3.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusDeadLetter, got3.Status)
	assert.Equal(t, 1, got3.Attempts)
}

func TestWorker_PanicRecoveryStrictDeserializationAndStaleLeaseReclaim(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	database := openMigratedTasksDB(t)
	backend, err := tasks.NewDBBackend(database)
	require.NoError(t, err)
	mgr, err := tasks.NewManager(backend, tasks.WithClock(clock), tasks.WithLogger(silentLogger()))
	require.NoError(t, err)

	panicDef := tasks.Define("panic.job", func(_ context.Context, _ emailJob) error {
		panic("unexpected nil deref")
	}, tasks.WithDefaultMaxAttempts(1))
	require.NoError(t, tasks.Register(mgr, panicDef))

	strictDef := tasks.Define("strict.job", func(_ context.Context, _ emailJob) error {
		return nil
	}, tasks.WithDefaultMaxAttempts(3))
	require.NoError(t, tasks.Register(mgr, strictDef))

	// 1. Panic inside handler is caught cleanly and task moves to dead_letter.
	recPanic, err := panicDef.Enqueue(ctx, mgr, emailJob{To: "x@example.com"})
	require.NoError(t, err)
	w := mgr.NewWorker(tasks.WorkerConfig{Concurrency: 1, Logger: silentLogger()})
	_, err = w.RunOnce(ctx)
	require.NoError(t, err)
	gotPanic, err := mgr.Get(ctx, recPanic.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusDeadLetter, gotPanic.Status)
	assert.Contains(t, gotPanic.LastError, "task panic")

	// 2. Malicious payload with unknown JSON fields is rejected immediately (dead_letter).
	badRec := &tasks.Record{
		ID:          "bad-json-1",
		Name:        "strict.job",
		Queue:       tasks.DefaultQueue,
		Payload:     []byte(`{"to":"a@b.com","__proto__":{"admin":true}}`),
		Status:      tasks.StatusReady,
		MaxAttempts: 3,
		RunAt:       now,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	require.NoError(t, backend.Enqueue(ctx, badRec))
	_, err = w.RunOnce(ctx)
	require.NoError(t, err)
	gotBad, err := mgr.Get(ctx, badRec.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusDeadLetter, gotBad.Status)
	assert.Equal(t, 1, gotBad.Attempts)
	assert.Contains(t, gotBad.LastError, "unknown field")

	// 3. Stale lease reclamation after worker crash.
	var reclaimed atomic.Bool
	reclaimDef := tasks.Define("reclaim.job", func(_ context.Context, _ emailJob) error {
		reclaimed.Store(true)
		return nil
	})
	require.NoError(t, tasks.Register(mgr, reclaimDef))
	recLease, err := reclaimDef.Enqueue(ctx, mgr, emailJob{To: "lease@example.com"})
	require.NoError(t, err)

	// Simulate crashed worker holding a 10s lease.
	claimed, err := backend.Claim(ctx, "dead-worker", []string{tasks.DefaultQueue}, 10*time.Second, now)
	require.NoError(t, err)
	require.NotNil(t, claimed)
	assert.Equal(t, recLease.ID, claimed.ID)

	// Advance clock past lease expiry -> live worker reclaims and completes task.
	mu.Lock()
	now = now.Add(15 * time.Second)
	mu.Unlock()

	ran, err := w.RunOnce(ctx)
	require.NoError(t, err)
	assert.True(t, ran)
	assert.True(t, reclaimed.Load())

	gotLease, err := mgr.Get(ctx, recLease.ID)
	require.NoError(t, err)
	assert.Equal(t, tasks.StatusSucceeded, gotLease.Status)
	assert.Equal(t, 2, gotLease.Attempts)
}

func TestWorkerPool_ConcurrentExactlyOnceExecutionAndIdempotency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	database := openMigratedTasksDB(t)
	backend, err := tasks.NewDBBackend(database)
	require.NoError(t, err)
	mgr, err := tasks.NewManager(backend, tasks.WithLogger(silentLogger()))
	require.NoError(t, err)

	const totalTasks = 40
	var (
		mu      sync.Mutex
		seen    = make(map[int]int)
		doneCnt atomic.Int32
		allDone = make(chan struct{})
	)

	type countJob struct {
		N int `json:"n"`
	}
	def := tasks.Define("count.job", func(_ context.Context, p countJob) error {
		mu.Lock()
		seen[p.N]++
		mu.Unlock()
		if doneCnt.Add(1) == totalTasks {
			close(allDone)
		}
		return nil
	})
	require.NoError(t, tasks.Register(mgr, def))

	// Duplicate idempotency key is rejected.
	_, err = def.Enqueue(ctx, mgr, countJob{N: 0}, tasks.WithIdempotencyKey("uniq-0"))
	require.NoError(t, err)
	_, err = def.Enqueue(ctx, mgr, countJob{N: 0}, tasks.WithIdempotencyKey("uniq-0"))
	require.ErrorIs(t, err, tasks.ErrDuplicateIdempotencyKey)

	for i := 1; i < totalTasks; i++ {
		_, err := def.Enqueue(ctx, mgr, countJob{N: i})
		require.NoError(t, err)
	}

	w := mgr.NewWorker(tasks.WorkerConfig{
		Concurrency:  6,
		PollInterval: 10 * time.Millisecond,
		Logger:       silentLogger(),
	})
	require.NoError(t, w.Start(ctx))
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.NoError(t, w.Shutdown(shutCtx))
	}()

	select {
	case <-allDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for worker pool (completed %d/%d)", doneCnt.Load(), totalTasks)
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Len(t, seen, totalTasks)
	for i := range totalTasks {
		assert.Equal(t, 1, seen[i], "task %d should execute exactly once", i)
	}
}

func TestTasksApp_CLIWorkerAndSystemChecks(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// 1. MemoryBackend triggers tasks.W001 on --deploy.
	memTasksApp := tasks.NewApp(
		tasks.WithBackend(tasks.NewMemoryBackend()),
		tasks.WithAutoStartWorkers(false),
	)
	ta := testkit.NewTestApp(t, testkit.WithApps(memTasksApp))
	reg, ok := app.Resolve[*checks.Registry](ta.Engine())
	require.True(t, ok)

	report := reg.Run(ctx, ta.Engine(), checks.RunOptions{
		Deploy: true,
		Tags:   []string{checks.TagTasks},
	})
	require.Len(t, report.Messages, 1)
	assert.Equal(t, tasks.CheckIDMemoryBackend, report.Messages[0].ID)
	assert.Equal(t, checks.SeverityWarning, report.Messages[0].Severity)

	// 2. Standalone `butterfly worker` CLI command boots, runs, and exits cleanly on cancel.
	dbPath := filepath.Join(t.TempDir(), "cli_worker.db")
	root := cli.New(cli.Options{
		Apps: []app.App{tasks.NewApp()},
		ConfigOptions: []config.Option{
			config.WithOverrides(map[string]any{
				"database.driver": "sqlite",
				"database.dsn":    dbPath,
			}),
		},
	})

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"migrate"})
	require.NoError(t, root.Execute(), "migrate output: %s", out.String())

	out.Reset()
	root.SetArgs([]string{"worker", "--concurrency", "2", "--poll-interval", "20ms"})
	runCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	require.NoError(t, root.ExecuteContext(runCtx))
	assert.Contains(t, out.String(), "task worker pool started")

	// 3. `butterfly serve` starts the in-process worker pool by default, and `--no-worker` disables it.
	grabPort := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := ln.Addr().(*net.TCPAddr).Port
		require.NoError(t, ln.Close())
		return port
	}

	serveRoot := cli.New(cli.Options{
		Apps: []app.App{tasks.NewApp()},
		ConfigOptions: []config.Option{
			config.WithOverrides(map[string]any{
				"database.driver": "sqlite",
				"database.dsn":    dbPath,
			}),
		},
	})
	var serveBuf bytes.Buffer
	serveRoot.SetOut(&serveBuf)
	serveRoot.SetErr(&serveBuf)
	serveRoot.SetArgs([]string{"serve", "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", grabPort())})
	serveCtx, serveCancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer serveCancel()
	require.NoError(t, serveRoot.ExecuteContext(serveCtx))
	assert.Contains(t, serveBuf.String(), "http server listening")
	assert.Contains(t, serveBuf.String(), "task worker pool started")

	serveNoWorker := cli.New(cli.Options{
		Apps: []app.App{tasks.NewApp()},
		ConfigOptions: []config.Option{
			config.WithOverrides(map[string]any{
				"database.driver": "sqlite",
				"database.dsn":    dbPath,
			}),
		},
	})
	var noWorkerBuf bytes.Buffer
	serveNoWorker.SetOut(&noWorkerBuf)
	serveNoWorker.SetErr(&noWorkerBuf)
	serveNoWorker.SetArgs([]string{"serve", "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", grabPort()), "--no-worker"})
	nwCtx, nwCancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer nwCancel()
	require.NoError(t, serveNoWorker.ExecuteContext(nwCtx))
	assert.Contains(t, noWorkerBuf.String(), "http server listening")
	assert.NotContains(t, noWorkerBuf.String(), "task worker pool started")
}

func TestTasksPostgresParity(t *testing.T) {
	pgURL := strings.TrimSpace(os.Getenv("TEST_POSTGRES_URL"))
	if pgURL == "" {
		t.Skip("TEST_POSTGRES_URL not set; skipping PostgreSQL parity test")
	}
	ctx := t.Context()

	database, err := db.Open(ctx, config.DatabaseConfig{
		Driver:       config.DriverPostgres,
		DSN:          pgURL,
		MaxOpenConns: 5,
		MaxIdleConns: 2,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	reg := migrate.NewRegistry()
	require.NoError(t, reg.Register(tasks.Migration()))
	runner := migrate.NewRunner(database, reg)
	_, err = runner.Up(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = runner.Rollback(context.Background(), 1) })

	backend, err := tasks.NewDBBackend(database)
	require.NoError(t, err)
	mgr, err := tasks.NewManager(backend, tasks.WithLogger(silentLogger()))
	require.NoError(t, err)

	var got string
	def := tasks.Define("pg.echo", func(_ context.Context, p emailJob) error {
		got = p.To
		return nil
	})
	require.NoError(t, tasks.Register(mgr, def))

	require.NoError(t, database.Atomic(ctx, func(txCtx context.Context) error {
		_, err := def.Enqueue(txCtx, mgr, emailJob{To: "pg@example.com"})
		return err
	}))

	w := mgr.NewWorker(tasks.WorkerConfig{Concurrency: 1, Logger: silentLogger()})
	n, err := w.Drain(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "pg@example.com", got)
}
