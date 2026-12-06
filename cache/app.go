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
	"context"
	"fmt"
	"strings"
	"time"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/config"
)

// AppName is the canonical registry name for Butterfly's built-in cache app.
const AppName = "cache"

// Canonical system check IDs for the cache subsystem.
const (
	CheckIDRedisConfig    = "cache.E001"
	CheckIDDeployMemory   = "cache.W001"
	CheckIDRedisPlaintext = "cache.W002"
)

// AppOption customizes cache.App.
type AppOption func(*App)

// WithBackend injects an explicit Cache implementation (e.g. MemoryCache or RedisCache).
func WithBackend(backend Cache) AppOption {
	return func(a *App) {
		a.backend = backend
		a.owned = false
	}
}

// App integrates Butterfly's pluggable Cache (MemoryCache or RedisCache) into app.Engine.
type App struct {
	backend Cache
	owned   bool
}

var (
	_ app.App          = (*App)(nil)
	_ app.Initializer  = (*App)(nil)
	_ app.Shutdowner   = (*App)(nil)
	_ checks.Registrar = (*App)(nil)
)

// NewApp constructs a pluggable cache.App ready to register on *app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{owned: true}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "cache".
func (a *App) Name() string { return AppName }

// Cache returns the wired Cache backend after Init.
func (a *App) Cache() Cache { return a.backend }

// Init initializes MemoryCache or RedisCache from config (unless injected) and
// provides cache.Cache into Engine.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	if a.backend == nil {
		ccfg := e.Config().Cache
		switch strings.ToLower(strings.TrimSpace(ccfg.Backend)) {
		case config.CacheBackendRedis:
			rc, err := NewRedisCache(RedisConfig{
				URL:        ccfg.RedisURL,
				KeyPrefix:  ccfg.KeyPrefix,
				DefaultTTL: ccfg.DefaultTTL,
			})
			if err != nil {
				return fmt.Errorf("initializing redis cache: %w", err)
			}
			a.backend = rc
			a.owned = true
		default:
			a.backend = NewMemoryCache(MemoryConfig{
				MaxEntries:      ccfg.MaxEntries,
				DefaultTTL:      ccfg.DefaultTTL,
				KeyPrefix:       ccfg.KeyPrefix,
				CleanupInterval: time.Minute,
			})
			a.owned = true
		}
	}

	if err := app.Provide[Cache](e, a.backend); err != nil {
		return fmt.Errorf("providing cache backend: %w", err)
	}
	return nil
}

// Shutdown closes the cache backend if owned by this App.
func (a *App) Shutdown(_ context.Context) error {
	if !a.owned || a.backend == nil {
		return nil
	}
	return a.backend.Close()
}

// RegisterChecks registers cache system checks (cache.E001, cache.W001, cache.W002).
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(
		checks.Check{
			Name:       "cache.config",
			Tags:       []string{checks.TagCache},
			DeployOnly: false,
			Fn:         a.checkConfig,
		},
		checks.Check{
			Name:       "cache.deploy",
			Tags:       []string{checks.TagCache, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkDeploy,
		},
	)
}

func (a *App) checkConfig(_ context.Context, e *app.Engine) []checks.Message {
	if e == nil || a.backend != nil {
		return nil
	}
	ccfg := e.Config().Cache
	if strings.EqualFold(ccfg.Backend, config.CacheBackendRedis) && strings.TrimSpace(ccfg.RedisURL) == "" {
		return []checks.Message{
			checks.Error(
				CheckIDRedisConfig,
				"cache.backend is 'redis' but cache.redis_url is empty.",
				"Set BUTTERFLY_CACHE_REDIS_URL (e.g. rediss://:pass@redis.example.com:6379/0).",
			).WithObject("cache.redis").WithTag(checks.TagCache),
		}
	}
	return nil
}

func (a *App) checkDeploy(_ context.Context, _ *app.Engine) []checks.Message {
	var msgs []checks.Message
	switch b := a.backend.(type) {
	case *MemoryCache:
		msgs = append(msgs, checks.Warning(
			CheckIDDeployMemory,
			"cache app uses process-local MemoryCache in deployment; entries are not shared across multiple replicas.",
			"Use RedisCache (cache.backend=redis) if running multiple application replicas.",
		).WithObject("cache.memory").WithTag(checks.TagCache))
	case *RedisCache:
		if !b.UseTLS() {
			msgs = append(msgs, checks.Warning(
				CheckIDRedisPlaintext,
				fmt.Sprintf("RedisCache (%s) does not use TLS in deployment.", b.Addr()),
				"Use rediss:// or configure TLSConfig for encrypted Redis connections.",
			).WithObject("cache.redis").WithTag(checks.TagCache))
		}
	}
	return msgs
}
