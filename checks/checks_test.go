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

package checks_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/config"
	"butterfly/log"
)

const strongSecretKey = "s9K#mP2!vL8$qR5^wX1&nZ4*bC7@fH0%jT3"

type customCheckApp struct {
	name   string
	checks []checks.Check
}

func (a customCheckApp) Name() string { return a.name }

func (a customCheckApp) RegisterChecks(r *checks.Registry) error {
	return r.Register(a.checks...)
}

func hardenedProdConfig() config.Config {
	cfg := config.Default()
	cfg.Env = config.EnvProduction
	cfg.Debug = false
	cfg.Log.Format = config.LogFormatJSON
	cfg.Security.SecretKey = strongSecretKey
	cfg.Security.CookieSecure = true
	cfg.Security.AllowedOrigins = []string{"https://app.example.com"}
	cfg.Security.AllowCredentials = true
	return cfg
}

func TestRegistry_ValidationAndFiltering(t *testing.T) {
	reg := checks.NewRegistry()

	assert.ErrorIs(t, reg.Register(checks.Check{
		Name: "",
		Fn:   func(context.Context, *app.Engine) []checks.Message { return nil },
	}), checks.ErrInvalidCheck)

	assert.ErrorIs(t, reg.Register(checks.Check{
		Name: "nil-fn",
		Fn:   nil,
	}), checks.ErrInvalidCheck)

	require.NoError(t, reg.Register(
		checks.Check{
			Name: "db.conn",
			Tags: []string{checks.TagDatabase},
			Fn: func(context.Context, *app.Engine) []checks.Message {
				return []checks.Message{
					checks.Info("database.I001", "sqlite wal enabled").WithObject("db"),
					checks.Warning("database.W001", "high pool size", "reduce max_open_conns").WithObject("db"),
				}
			},
		},
		checks.Check{
			Name:       "auth.deploy",
			Tags:       []string{checks.TagAuth},
			DeployOnly: true,
			Fn: func(context.Context, *app.Engine) []checks.Message {
				return []checks.Message{
					checks.Critical("auth.C001", "missing jwk signing key").WithObject("auth"),
				}
			},
		},
	))

	// Duplicate across calls and atomic batch failure.
	assert.ErrorIs(t, reg.Register(checks.Check{
		Name: "db.conn",
		Fn:   func(context.Context, *app.Engine) []checks.Message { return nil },
	}), checks.ErrDuplicateCheck)
	assert.ErrorIs(t, reg.Register(
		checks.Check{Name: "batch.ok", Fn: func(context.Context, *app.Engine) []checks.Message { return nil }},
		checks.Check{Name: "batch.ok", Fn: func(context.Context, *app.Engine) []checks.Message { return nil }},
	), checks.ErrDuplicateCheck)
	assert.Equal(t, 2, reg.Len())

	// Tag discovery respects includeDeploy.
	assert.Equal(t, []string{checks.TagDatabase}, reg.Tags(false))
	assert.Equal(t, []string{checks.TagAuth, checks.TagDatabase}, reg.Tags(true))
	assert.False(t, reg.HasTag(checks.TagAuth, false))
	assert.True(t, reg.HasTag(checks.TagAuth, true))

	// Run without deploy: skips auth.deploy, no errors at default Error threshold.
	rep := reg.Run(context.Background(), nil, checks.RunOptions{})
	assert.False(t, rep.HasErrors())
	assert.NoError(t, rep.Err())
	assert.Len(t, rep.Messages, 2)
	assert.Len(t, rep.BySeverity(checks.SeverityWarning), 1)
	assert.Equal(t, checks.TagDatabase, rep.Messages[0].Tag)
	assert.Contains(t, rep.Format(), "HINT: reduce max_open_conns")

	// Strict FailLevel = Warning fails on database.W001.
	strictRep := reg.Run(context.Background(), nil, checks.RunOptions{
		FailLevel: checks.SeverityWarning,
	})
	assert.True(t, strictRep.HasErrors())
	assert.ErrorIs(t, strictRep.Err(), checks.ErrSystemCheckFailed)

	// Run with deploy + tag filter = auth: triggers auth.C001.
	deployRep := reg.Run(context.Background(), nil, checks.RunOptions{
		Deploy: true,
		Tags:   []string{checks.TagAuth},
	})
	assert.True(t, deployRep.HasErrors())
	assert.Len(t, deployRep.Messages, 1)
	assert.Equal(t, "auth.C001", deployRep.Messages[0].ID)

	// Silencing auth.C001 suppresses the failure and records it in Silenced.
	silencedRep := reg.Run(context.Background(), nil, checks.RunOptions{
		Deploy:      true,
		Tags:        []string{checks.TagAuth},
		SilencedIDs: []string{"auth.C001"},
	})
	assert.False(t, silencedRep.HasErrors())
	assert.Empty(t, silencedRep.Messages)
	assert.Len(t, silencedRep.Silenced, 1)
	assert.Contains(t, silencedRep.Format(), "1 silenced")
}

func TestRegistry_RunRespectsCanceledContext(t *testing.T) {
	reg := checks.NewRegistry()
	require.NoError(t, reg.Register(checks.Check{
		Name: "never.runs",
		Fn: func(context.Context, *app.Engine) []checks.Message {
			t.Fatal("check should not execute on canceled context")
			return nil
		},
	}))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rep := reg.Run(ctx, nil, checks.RunOptions{})
	assert.True(t, rep.HasErrors())
	assert.Equal(t, "checks.E001", rep.Messages[0].ID)
}

func TestSecurityChecks_HardenedProdPassesDeploy(t *testing.T) {
	e, err := app.New(hardenedProdConfig(), app.WithLogger(log.Discard()))
	require.NoError(t, err)

	reg := checks.NewRegistry()
	require.NoError(t, checks.RegisterDefaultSecurityChecks(reg))

	rep := reg.Run(context.Background(), e, checks.RunOptions{Deploy: true})
	assert.False(t, rep.HasErrors())
	assert.Empty(t, rep.Messages)
	assert.Equal(t, "System check identified no issues (0 silenced).", rep.Format())
}

func TestSecurityChecks_DetectsDeployAndCORSMisconfigurations(t *testing.T) {
	t.Run("dev config passes non-deploy but fails deploy checks", func(t *testing.T) {
		cfg := config.Default()
		cfg.Security.AllowedOrigins = []string{"*"}

		e, err := app.New(cfg, app.WithLogger(log.Discard()))
		require.NoError(t, err)

		reg := checks.NewRegistry()
		require.NoError(t, checks.RegisterDefaultSecurityChecks(reg))

		devRep := reg.Run(context.Background(), e, checks.RunOptions{Deploy: false})
		assert.False(t, devRep.HasErrors())
		assert.Empty(t, devRep.Messages)

		deployRep := reg.Run(context.Background(), e, checks.RunOptions{Deploy: true})
		assert.True(t, deployRep.HasErrors())

		ids := messageIDs(deployRep.Messages)
		assert.Contains(t, ids, "security.E003") // missing/weak secret key
		assert.Contains(t, ids, "security.E004") // debug=true
		assert.Contains(t, ids, "security.W001") // cookie_secure=false
		assert.Contains(t, ids, "security.W002") // wildcard CORS in deploy
		assert.Contains(t, ids, "security.W003") // text log format in deploy
		assert.Contains(t, ids, "security.W004") // env=development in deploy
	})

	t.Run("rejects low-entropy and placeholder secret keys in deploy", func(t *testing.T) {
		weakKeys := []string{
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"butterfly-insecure-0123456789abcdef0123456789",
			"django-insecure-0123456789abcdef0123456789",
		}
		for _, key := range weakKeys {
			cfg := hardenedProdConfig()
			cfg.Security.SecretKey = key

			e, err := app.New(cfg, app.WithLogger(log.Discard()))
			require.NoError(t, err)

			reg := checks.NewRegistry()
			require.NoError(t, checks.RegisterDefaultSecurityChecks(reg))

			rep := reg.Run(context.Background(), e, checks.RunOptions{Deploy: true})
			assert.Contains(t, messageIDs(rep.Messages), "security.E003", "key %q should be flagged", key)
		}
	})

	t.Run("rejects null and malformed CORS origins", func(t *testing.T) {
		cfg := config.Default()
		cfg.Security.AllowedOrigins = []string{"null", "https://example.com/trailing-path"}

		e, err := app.New(cfg, app.WithLogger(log.Discard()))
		require.NoError(t, err)

		reg := checks.NewRegistry()
		require.NoError(t, checks.RegisterDefaultSecurityChecks(reg))

		rep := reg.Run(context.Background(), e, checks.RunOptions{Deploy: false})
		assert.True(t, rep.HasErrors())
		assert.Len(t, rep.BySeverity(checks.SeverityError), 2)
	})
}

func TestApp_EngineIntegration(t *testing.T) {
	t.Run("discovers custom Registrar apps and aborts Engine.Start on Error", func(t *testing.T) {
		badApp := customCheckApp{
			name: "payments",
			checks: []checks.Check{
				{
					Name: "payments.webhook_secret",
					Tags: []string{checks.TagSecurity},
					Fn: func(context.Context, *app.Engine) []checks.Message {
						return []checks.Message{
							checks.Error("payments.E001", "missing webhook signing secret").WithObject("payments"),
						}
					},
				},
			},
		}

		e, err := app.New(
			config.Default(),
			app.WithLogger(log.Discard()),
			app.WithApps(checks.NewApp(), badApp),
		)
		require.NoError(t, err)

		err = e.Start(context.Background())
		require.ErrorIs(t, err, checks.ErrSystemCheckFailed)
		assert.Contains(t, err.Error(), "payments.E001")
		assert.Equal(t, app.StateStopped, e.State())
	})

	t.Run("auto-runs deploy checks in production and provides Registry", func(t *testing.T) {
		cfg := hardenedProdConfig()
		cfg.Debug = true // violates security.E004 in production!

		e, err := app.New(
			cfg,
			app.WithLogger(log.Discard()),
			app.WithApps(checks.NewApp()),
		)
		require.NoError(t, err)

		err = e.Start(context.Background())
		require.ErrorIs(t, err, checks.ErrSystemCheckFailed)
		assert.Contains(t, err.Error(), "security.E004")
	})

	t.Run("succeeds with hardened prod config and exposes Registry via DI", func(t *testing.T) {
		custom := customCheckApp{
			name: "posts",
			checks: []checks.Check{
				{
					Name: "posts.ok",
					Tags: []string{"posts"},
					Fn:   func(context.Context, *app.Engine) []checks.Message { return nil },
				},
			},
		}

		// Register custom app BEFORE checks.App to prove order independence.
		e, err := app.New(
			hardenedProdConfig(),
			app.WithLogger(log.Discard()),
			app.WithApps(custom, checks.NewApp()),
		)
		require.NoError(t, err)
		require.NoError(t, e.Start(context.Background()))
		defer func() { _ = e.Shutdown(context.Background()) }()

		reg, ok := app.Resolve[*checks.Registry](e)
		require.True(t, ok)
		assert.True(t, reg.HasTag("posts", false))
	})

	t.Run("WithSkipOnStart discovers checks without failing startup", func(t *testing.T) {
		badApp := customCheckApp{
			name: "broken",
			checks: []checks.Check{
				{
					Name: "broken.check",
					Fn: func(context.Context, *app.Engine) []checks.Message {
						return []checks.Message{checks.Error("broken.E001", "boom")}
					},
				},
			},
		}

		e, err := app.New(
			config.Default(),
			app.WithLogger(log.Discard()),
			app.WithApps(checks.NewApp(checks.WithSkipOnStart(true)), badApp),
		)
		require.NoError(t, err)
		require.NoError(t, e.Start(context.Background()))
		defer func() { _ = e.Shutdown(context.Background()) }()

		reg := app.MustResolve[*checks.Registry](e)
		rep := reg.Run(context.Background(), e, checks.RunOptions{})
		assert.True(t, rep.HasErrors())
		assert.Contains(t, messageIDs(rep.Messages), "broken.E001")
	})
}

func messageIDs(msgs []checks.Message) []string {
	ids := make([]string, 0, len(msgs))
	for _, m := range msgs {
		ids = append(ids, m.ID)
	}
	return ids
}
