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

package app_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/config"
	"butterfly/log"
)

type recordingApp struct {
	name       string
	events     *[]string
	mu         *sync.Mutex
	initFn     func(ctx context.Context, e *app.Engine) error
	readyFn    func(ctx context.Context) error
	shutdownFn func(ctx context.Context) error
}

func (a *recordingApp) Name() string { return a.name }

func (a *recordingApp) record(event string) {
	if a.events == nil {
		return
	}
	if a.mu != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
	}
	*a.events = append(*a.events, a.name+":"+event)
}

func (a *recordingApp) Init(ctx context.Context, e *app.Engine) error {
	a.record("init")
	if a.initFn != nil {
		return a.initFn(ctx, e)
	}
	return nil
}

func (a *recordingApp) Ready(ctx context.Context) error {
	a.record("ready")
	if a.readyFn != nil {
		return a.readyFn(ctx)
	}
	return nil
}

func (a *recordingApp) Shutdown(ctx context.Context) error {
	a.record("shutdown")
	if a.shutdownFn != nil {
		return a.shutdownFn(ctx)
	}
	return nil
}

type minimalApp struct{ name string }

func (m minimalApp) Name() string { return m.name }

func TestRegistry_ValidationAndOrder(t *testing.T) {
	reg := app.NewRegistry()

	require.NoError(t, reg.Register(minimalApp{"core"}, minimalApp{"auth-v1"}, minimalApp{"posts_api"}))
	assert.Equal(t, 3, reg.Len())
	assert.Equal(t, []string{"core", "auth-v1", "posts_api"}, reg.Names())
	assert.True(t, reg.Has("core"))
	assert.False(t, reg.Has("missing"))

	got, ok := reg.Get("auth-v1")
	require.True(t, ok)
	assert.Equal(t, "auth-v1", got.Name())

	assert.ErrorIs(t, reg.Register(nil), app.ErrNilApp)
	assert.ErrorIs(t, reg.Register(minimalApp{""}), app.ErrInvalidAppName)
	assert.ErrorIs(t, reg.Register(minimalApp{"Auth"}), app.ErrInvalidAppName)
	assert.ErrorIs(t, reg.Register(minimalApp{"1app"}), app.ErrInvalidAppName)
	assert.ErrorIs(t, reg.Register(minimalApp{"bad.name"}), app.ErrInvalidAppName)
	assert.ErrorIs(t, reg.Register(minimalApp{"core"}), app.ErrDuplicateApp)

	// Atomic batch: duplicate within same batch must not register the first valid app.
	assert.ErrorIs(t, reg.Register(minimalApp{"billing"}, minimalApp{"billing"}), app.ErrDuplicateApp)
	assert.False(t, reg.Has("billing"))

	reg.Freeze()
	assert.True(t, reg.Frozen())
	assert.ErrorIs(t, reg.Register(minimalApp{"late"}), app.ErrRegistryFrozen)
}

func TestEngine_DeterministicLifecycleOrder(t *testing.T) {
	var events []string
	var mu sync.Mutex

	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(
			&recordingApp{name: "alpha", events: &events, mu: &mu},
			&recordingApp{name: "beta", events: &events, mu: &mu},
			&recordingApp{name: "gamma", events: &events, mu: &mu},
		),
	)
	require.NoError(t, err)
	assert.Equal(t, app.StateNew, e.State())

	require.NoError(t, e.Start(context.Background()))
	assert.Equal(t, app.StateRunning, e.State())
	assert.True(t, e.Registry().Frozen())

	// Second Start is rejected.
	assert.ErrorIs(t, e.Start(context.Background()), app.ErrAlreadyStarted)

	require.NoError(t, e.Shutdown(context.Background()))
	assert.Equal(t, app.StateStopped, e.State())

	// Second Shutdown is idempotent.
	require.NoError(t, e.Shutdown(context.Background()))

	assert.Equal(t, []string{
		"alpha:init",
		"beta:init",
		"gamma:init",
		"alpha:ready",
		"beta:ready",
		"gamma:ready",
		"gamma:shutdown",
		"beta:shutdown",
		"alpha:shutdown",
	}, events)
}

func TestEngine_TypedServiceContainer(t *testing.T) {
	type greetingService struct{ prefix string }

	var resolved string
	providerApp := &recordingApp{
		name: "provider",
		initFn: func(_ context.Context, e *app.Engine) error {
			return app.Provide(e, &greetingService{prefix: "hello"})
		},
	}
	consumerApp := &recordingApp{
		name: "consumer",
		initFn: func(_ context.Context, e *app.Engine) error {
			svc := app.MustResolve[*greetingService](e)
			resolved = svc.prefix + " butterfly"
			return nil
		},
	}

	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(providerApp, consumerApp),
	)
	require.NoError(t, err)
	require.NoError(t, e.Start(context.Background()))
	defer func() { _ = e.Shutdown(context.Background()) }()

	assert.Equal(t, "hello butterfly", resolved)
	assert.ErrorIs(t, app.Provide(e, &greetingService{prefix: "dup"}), app.ErrDuplicateService)

	_, ok := app.Resolve[string](e)
	assert.False(t, ok)

	// Verify concurrent reads are race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			svc, found := app.Resolve[*greetingService](e)
			assert.True(t, found)
			assert.Equal(t, "hello", svc.prefix)
			assert.Len(t, e.Apps(), 2)
		})
	}
	wg.Wait()
}

func TestEngine_RollbackOnInitFailure(t *testing.T) {
	var events []string
	boom := errors.New("boom during init")

	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(
			&recordingApp{name: "first", events: &events},
			&recordingApp{
				name:   "second",
				events: &events,
				initFn: func(_ context.Context, _ *app.Engine) error { return boom },
			},
			&recordingApp{name: "third", events: &events},
		),
	)
	require.NoError(t, err)

	err = e.Start(context.Background())
	require.ErrorIs(t, err, boom)
	assert.Equal(t, app.StateStopped, e.State())

	// Only "first" completed Init, so only "first" should be rolled back via Shutdown;
	// "third" must never be initialized.
	assert.Equal(t, []string{
		"first:init",
		"second:init",
		"first:shutdown",
	}, events)
}

func TestEngine_RollbackOnReadyFailure(t *testing.T) {
	var events []string
	boom := errors.New("boom during ready")

	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(
			&recordingApp{name: "first", events: &events},
			&recordingApp{
				name:    "second",
				events:  &events,
				readyFn: func(_ context.Context) error { return boom },
			},
		),
	)
	require.NoError(t, err)

	err = e.Start(context.Background())
	require.ErrorIs(t, err, boom)
	assert.Equal(t, app.StateStopped, e.State())
	assert.Equal(t, []string{
		"first:init",
		"second:init",
		"first:ready",
		"second:ready",
		"second:shutdown",
		"first:shutdown",
	}, events)
}

func TestEngine_ShutdownJoinsAllErrors(t *testing.T) {
	errA := errors.New("err-a")
	errB := errors.New("err-b")

	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(
			&recordingApp{
				name:       "a",
				shutdownFn: func(_ context.Context) error { return errA },
			},
			&recordingApp{
				name:       "b",
				shutdownFn: func(_ context.Context) error { return errB },
			},
		),
	)
	require.NoError(t, err)
	require.NoError(t, e.Start(context.Background()))

	err = e.Shutdown(context.Background())
	require.ErrorIs(t, err, errA)
	require.ErrorIs(t, err, errB)
}

func TestEngine_RunCancelsCleanly(t *testing.T) {
	var events []string
	var mu sync.Mutex

	e, err := app.New(
		config.Default(),
		app.WithLogger(log.Discard()),
		app.WithApps(&recordingApp{name: "worker", events: &events, mu: &mu}),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	require.NoError(t, e.Run(ctx))
	assert.Equal(t, app.StateStopped, e.State())
	assert.Equal(t, []string{"worker:init", "worker:ready", "worker:shutdown"}, events)
}
