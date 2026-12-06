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

package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/config"
)

func TestLoad_Defaults(t *testing.T) {
	t.Setenv("DATABASE_URL", "")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Equal(t, config.EnvDevelopment, cfg.Env)
	assert.True(t, cfg.IsDevelopment())
	assert.False(t, cfg.IsProduction())
	assert.True(t, cfg.Debug)
	assert.Equal(t, "127.0.0.1:8080", cfg.Server.Addr())
	assert.Equal(t, config.DriverSQLite, cfg.Database.Driver)
	assert.Equal(t, "butterfly.db", cfg.Database.DSN)
	assert.Equal(t, config.LogFormatText, cfg.EffectiveLogFormat())
}

func TestLoad_PrecedenceOverridesEnvFileDefaults(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "butterfly.yaml")
	yamlContent := `
env: staging
debug: false
server:
  host: 0.0.0.0
  port: 9000
  read_timeout: 10s
database:
  dsn: file:from-file.db
log:
  level: warn
  format: auto
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(yamlContent), 0o600))

	// Env beats file.
	t.Setenv("BUTTERFLY_SERVER_PORT", "9090")
	t.Setenv("BUTTERFLY_LOG_LEVEL", "debug")

	// Overrides beat env.
	cfg, err := config.Load(
		config.WithConfigFile(cfgPath),
		config.WithOverrides(map[string]any{
			"server.port": 7070,
		}),
	)
	require.NoError(t, err)

	assert.Equal(t, config.EnvStaging, cfg.Env)
	assert.False(t, cfg.Debug)
	assert.Equal(t, "0.0.0.0:7070", cfg.Server.Addr())
	assert.Equal(t, 10*time.Second, cfg.Server.ReadTimeout)
	assert.Equal(t, "file:from-file.db", cfg.Database.DSN)
	assert.Equal(t, config.DriverSQLite, cfg.Database.Driver)
	assert.Equal(t, "debug", cfg.Log.Level)
	assert.Equal(t, config.LogFormatJSON, cfg.EffectiveLogFormat())
}

func TestLoad_DatabaseURLAutoInfersPostgres(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/butterfly?sslmode=disable")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Equal(t, config.DriverPostgres, cfg.Database.Driver)
	assert.Equal(t, "postgres://user:pass@localhost:5432/butterfly?sslmode=disable", cfg.Database.DSN)

	// Redacted masks password in DSN.
	redacted := cfg.Redacted()
	assert.Contains(t, redacted.Database.DSN, "REDACTED")
	assert.NotContains(t, redacted.Database.DSN, "pass")
	assert.Contains(t, cfg.Database.DSN, "pass")
}

func TestLoad_PrefixedDSNBeatsDatabaseURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://user:pass@localhost:5432/ignored")
	t.Setenv("BUTTERFLY_DATABASE_DSN", "local.db")

	cfg, err := config.Load()
	require.NoError(t, err)

	assert.Equal(t, config.DriverSQLite, cfg.Database.Driver)
	assert.Equal(t, "local.db", cfg.Database.DSN)
}

func TestLoad_OptionalSearchPathMissingFileSucceeds(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	emptyDir := t.TempDir()

	cfg, err := config.Load(config.WithSearchPaths(emptyDir))
	require.NoError(t, err)
	assert.Equal(t, config.DriverSQLite, cfg.Database.Driver)
}

func TestLoad_ExplicitMissingConfigFileFails(t *testing.T) {
	_, err := config.Load(config.WithConfigFile(filepath.Join(t.TempDir(), "does-not-exist.yaml")))
	require.Error(t, err)
}

func TestValidate_Rules(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*config.Config)
		wantErr string
	}{
		{
			name:    "invalid env",
			mutate:  func(c *config.Config) { c.Env = "mars" },
			wantErr: "env",
		},
		{
			name:    "invalid port",
			mutate:  func(c *config.Config) { c.Server.Port = 70000 },
			wantErr: "server.port",
		},
		{
			name:    "invalid driver",
			mutate:  func(c *config.Config) { c.Database.Driver = "mysql" },
			wantErr: "database.driver",
		},
		{
			name:    "empty dsn",
			mutate:  func(c *config.Config) { c.Database.DSN = "   " },
			wantErr: "database.dsn",
		},
		{
			name:    "invalid log level",
			mutate:  func(c *config.Config) { c.Log.Level = "verbose" },
			wantErr: "log.level",
		},
		{
			name:    "invalid log format",
			mutate:  func(c *config.Config) { c.Log.Format = "xml" },
			wantErr: "log.format",
		},
		{
			name: "wildcard cors with credentials rejected",
			mutate: func(c *config.Config) {
				c.Security.AllowedOrigins = []string{"*"}
				c.Security.AllowCredentials = true
			},
			wantErr: "security.allowed_origins",
		},
		{
			name: "production requires 32-byte secret key",
			mutate: func(c *config.Config) {
				c.Env = config.EnvProduction
				c.Security.SecretKey = "too-short"
			},
			wantErr: "security.secret_key",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			tc.mutate(&cfg)

			err := cfg.Validate()
			require.Error(t, err)
			assert.ErrorIs(t, err, config.ErrInvalidConfig)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestConfig_RedactedSecretKey(t *testing.T) {
	cfg := config.Default()
	cfg.Env = config.EnvProduction
	cfg.Security.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.Security.SecretKeyFallbacks = []string{"old-key-0123456789abcdef01234567"}
	cfg.Mail.SMTPPassword = "smtp-super-secret"
	cfg.Storage.S3AccessKeyID = "AKIASECRET"
	cfg.Storage.S3SecretAccessKey = "s3-super-secret"
	cfg.Cache.RedisURL = "rediss://default:redispass@redis.example.com:6379/0"
	require.NoError(t, cfg.Validate())

	redacted := cfg.Redacted()
	assert.Equal(t, "[REDACTED]", redacted.Security.SecretKey)
	assert.Equal(t, []string{"[REDACTED]"}, redacted.Security.SecretKeyFallbacks)
	assert.Equal(t, "[REDACTED]", redacted.Mail.SMTPPassword)
	assert.Equal(t, "[REDACTED]", redacted.Storage.S3AccessKeyID)
	assert.Equal(t, "[REDACTED]", redacted.Storage.S3SecretAccessKey)
	assert.Contains(t, redacted.Cache.RedisURL, "REDACTED")
	assert.NotContains(t, redacted.Cache.RedisURL, "redispass")
	assert.Equal(t, "0123456789abcdef0123456789abcdef", cfg.Security.SecretKey)
}
