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

package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/viper"
)

const (
	// DefaultEnvPrefix is the default environment variable prefix for Butterfly config.
	DefaultEnvPrefix = "BUTTERFLY"
	// DefaultConfigName is the base filename searched when no explicit config file is given.
	DefaultConfigName = "butterfly"
)

type loadOptions struct {
	configFile  string
	configName  string
	searchPaths []string
	envPrefix   string
	defaultsFn  func(*viper.Viper)
	overrides   map[string]any
}

// Option customizes how Load resolves configuration layers.
type Option func(*loadOptions)

// WithConfigFile sets an explicit configuration file path (YAML, TOML, or JSON).
// If set, the file must exist and be readable.
func WithConfigFile(path string) Option {
	return func(o *loadOptions) {
		o.configFile = path
	}
}

// WithConfigName overrides the base config filename (default "butterfly").
func WithConfigName(name string) Option {
	return func(o *loadOptions) {
		o.configName = name
	}
}

// WithSearchPaths adds directories to search for an optional config file.
func WithSearchPaths(paths ...string) Option {
	return func(o *loadOptions) {
		o.searchPaths = append(o.searchPaths, paths...)
	}
}

// WithEnvPrefix overrides the environment variable prefix (default "BUTTERFLY").
func WithEnvPrefix(prefix string) Option {
	return func(o *loadOptions) {
		o.envPrefix = prefix
	}
}

// WithDefaults allows callers to register additional Viper defaults before loading.
func WithDefaults(fn func(*viper.Viper)) Option {
	return func(o *loadOptions) {
		o.defaultsFn = fn
	}
}

// WithOverrides supplies highest-priority key/value overrides (e.g., from CLI flags or tests).
func WithOverrides(values map[string]any) Option {
	return func(o *loadOptions) {
		if o.overrides == nil {
			o.overrides = make(map[string]any, len(values))
		}
		for k, v := range values {
			o.overrides[k] = v
		}
	}
}

// Load resolves configuration using an isolated viper.New() instance with precedence:
// overrides > environment variables > config file > defaults.
func Load(opts ...Option) (*Config, error) {
	o := loadOptions{
		configName: DefaultConfigName,
		envPrefix:  DefaultEnvPrefix,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	v := viper.New()
	setDefaults(v, Default())
	if o.defaultsFn != nil {
		o.defaultsFn(v)
	}

	v.SetEnvPrefix(o.envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if o.configFile != "" {
		v.SetConfigFile(o.configFile)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("reading config file %q: %w", o.configFile, err)
		}
	} else if len(o.searchPaths) > 0 {
		v.SetConfigName(o.configName)
		for _, p := range o.searchPaths {
			v.AddConfigPath(p)
		}
		if err := v.ReadInConfig(); err != nil {
			var notFound viper.ConfigFileNotFoundError
			if !errors.As(err, &notFound) {
				return nil, fmt.Errorf("reading config: %w", err)
			}
		}
	}

	for k, val := range o.overrides {
		v.Set(k, val)
	}

	// Support standard 12-Factor DATABASE_URL when BUTTERFLY_DATABASE_DSN is not set
	// and no override was provided for database.dsn.
	applyDatabaseURLFallback(v, o.envPrefix, o.overrides)

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshaling config: %w", err)
	}

	// Auto-infer database driver when not explicitly configured:
	// postgres:// or postgresql:// DSN -> postgres, otherwise sqlite.
	if strings.TrimSpace(cfg.Database.Driver) == "" {
		if isPostgresDSN(cfg.Database.DSN) {
			cfg.Database.Driver = DriverPostgres
		} else {
			cfg.Database.Driver = DriverSQLite
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func setDefaults(v *viper.Viper, d Config) {
	v.SetDefault("env", d.Env)
	v.SetDefault("debug", d.Debug)

	v.SetDefault("server.host", d.Server.Host)
	v.SetDefault("server.port", d.Server.Port)
	v.SetDefault("server.read_timeout", d.Server.ReadTimeout)
	v.SetDefault("server.write_timeout", d.Server.WriteTimeout)
	v.SetDefault("server.idle_timeout", d.Server.IdleTimeout)
	v.SetDefault("server.shutdown_timeout", d.Server.ShutdownTimeout)
	v.SetDefault("server.max_body_bytes", d.Server.MaxBodyBytes)

	// Leave database.driver empty in Viper defaults so Load can auto-infer
	// postgres from a postgres:// DSN while still honoring explicit overrides.
	v.SetDefault("database.driver", "")
	v.SetDefault("database.dsn", d.Database.DSN)
	v.SetDefault("database.max_open_conns", d.Database.MaxOpenConns)
	v.SetDefault("database.max_idle_conns", d.Database.MaxIdleConns)
	v.SetDefault("database.conn_max_lifetime", d.Database.ConnMaxLifetime)
	v.SetDefault("database.busy_timeout", d.Database.BusyTimeout)

	v.SetDefault("log.level", d.Log.Level)
	v.SetDefault("log.format", d.Log.Format)
	v.SetDefault("log.add_source", d.Log.AddSource)

	v.SetDefault("security.secret_key", d.Security.SecretKey)
	v.SetDefault("security.allowed_origins", d.Security.AllowedOrigins)
	v.SetDefault("security.allow_credentials", d.Security.AllowCredentials)
	v.SetDefault("security.cookie_secure", d.Security.CookieSecure)
}

func applyDatabaseURLFallback(v *viper.Viper, envPrefix string, overrides map[string]any) {
	if _, ok := overrides["database.dsn"]; ok {
		return
	}
	prefixedKey := strings.ToUpper(envPrefix) + "_DATABASE_DSN"
	if _, ok := os.LookupEnv(prefixedKey); ok {
		return
	}
	if dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL")); dbURL != "" {
		v.Set("database.dsn", dbURL)
	}
}

func isPostgresDSN(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	return strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://")
}
