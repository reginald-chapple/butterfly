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

// Package config provides typed, layered configuration loading and validation
// for Butterfly applications.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ErrInvalidConfig is returned when configuration validation fails.
var ErrInvalidConfig = errors.New("invalid configuration")

// Supported environment names.
const (
	EnvDevelopment = "development"
	EnvTest        = "test"
	EnvStaging     = "staging"
	EnvProduction  = "production"
)

// Supported database drivers.
const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

// Supported log formats.
const (
	LogFormatAuto = "auto"
	LogFormatText = "text"
	LogFormatJSON = "json"
)

// Supported Wave 4 battery backends.
const (
	TaskBackendDB     = "db"
	TaskBackendMemory = "memory"

	MailBackendConsole = "console"
	MailBackendMemory  = "memory"
	MailBackendSMTP    = "smtp"

	StorageBackendLocal = "local"
	StorageBackendS3    = "s3"

	CacheBackendMemory = "memory"
	CacheBackendRedis  = "redis"

	RateLimitBackendMemory = "memory"
	RateLimitBackendRedis  = "redis"
)

// Config is the root typed configuration for a Butterfly application.
type Config struct {
	Env       string          `mapstructure:"env"`
	Debug     bool            `mapstructure:"debug"`
	Server    ServerConfig    `mapstructure:"server"`
	Database  DatabaseConfig  `mapstructure:"database"`
	Log       LogConfig       `mapstructure:"log"`
	Security  SecurityConfig  `mapstructure:"security"`
	Tasks     TasksConfig     `mapstructure:"tasks"`
	Mail      MailConfig      `mapstructure:"mail"`
	Storage   StorageConfig   `mapstructure:"storage"`
	Cache     CacheConfig     `mapstructure:"cache"`
	RateLimit RateLimitConfig `mapstructure:"rate_limit"`
}

// ServerConfig controls the HTTP server listener and timeouts.
type ServerConfig struct {
	Host            string        `mapstructure:"host"`
	Port            int           `mapstructure:"port"`
	ReadTimeout     time.Duration `mapstructure:"read_timeout"`
	WriteTimeout    time.Duration `mapstructure:"write_timeout"`
	IdleTimeout     time.Duration `mapstructure:"idle_timeout"`
	ShutdownTimeout time.Duration `mapstructure:"shutdown_timeout"`
	MaxBodyBytes    int64         `mapstructure:"max_body_bytes"`
}

// Addr returns the host:port listen address.
func (s ServerConfig) Addr() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}

// DatabaseConfig configures the SQLite-first (with PostgreSQL option) database layer.
type DatabaseConfig struct {
	Driver          string        `mapstructure:"driver"`
	DSN             string        `mapstructure:"dsn"`
	MaxOpenConns    int           `mapstructure:"max_open_conns"`
	MaxIdleConns    int           `mapstructure:"max_idle_conns"`
	ConnMaxLifetime time.Duration `mapstructure:"conn_max_lifetime"`
	BusyTimeout     time.Duration `mapstructure:"busy_timeout"`
}

// LogConfig controls structured logging output.
type LogConfig struct {
	Level     string `mapstructure:"level"`
	Format    string `mapstructure:"format"`
	AddSource bool   `mapstructure:"add_source"`
}

// SecurityConfig controls secret keys, CORS, and cookie defaults.
type SecurityConfig struct {
	SecretKey          string   `mapstructure:"secret_key"`
	SecretKeyFallbacks []string `mapstructure:"secret_key_fallbacks"`
	AllowedOrigins     []string `mapstructure:"allowed_origins"`
	AllowCredentials   bool     `mapstructure:"allow_credentials"`
	CookieSecure       bool     `mapstructure:"cookie_secure"`
}

// TasksConfig configures Butterfly's background task queue and worker pool.
type TasksConfig struct {
	Backend       string        `mapstructure:"backend"`
	RunWorkers    bool          `mapstructure:"run_workers"`
	Concurrency   int           `mapstructure:"concurrency"`
	Queues        []string      `mapstructure:"queues"`
	PollInterval  time.Duration `mapstructure:"poll_interval"`
	LeaseDuration time.Duration `mapstructure:"lease_duration"`
}

// MailConfig configures Butterfly's pluggable email delivery backend.
type MailConfig struct {
	Backend      string `mapstructure:"backend"`
	From         string `mapstructure:"from"`
	SMTPHost     string `mapstructure:"smtp_host"`
	SMTPPort     int    `mapstructure:"smtp_port"`
	SMTPUsername string `mapstructure:"smtp_username"`
	SMTPPassword string `mapstructure:"smtp_password"`
	SMTPTLSMode  string `mapstructure:"smtp_tls_mode"`
}

// StorageConfig configures Butterfly's pluggable file storage backend.
type StorageConfig struct {
	Backend           string `mapstructure:"backend"`
	LocalRoot         string `mapstructure:"local_root"`
	BaseURL           string `mapstructure:"base_url"`
	S3Bucket          string `mapstructure:"s3_bucket"`
	S3Region          string `mapstructure:"s3_region"`
	S3Endpoint        string `mapstructure:"s3_endpoint"`
	S3AccessKeyID     string `mapstructure:"s3_access_key_id"`
	S3SecretAccessKey string `mapstructure:"s3_secret_access_key"`
	S3UsePathStyle    bool   `mapstructure:"s3_use_path_style"`
}

// CacheConfig configures Butterfly's pluggable caching backend.
type CacheConfig struct {
	Backend    string        `mapstructure:"backend"`
	MaxEntries int           `mapstructure:"max_entries"`
	DefaultTTL time.Duration `mapstructure:"default_ttl"`
	KeyPrefix  string        `mapstructure:"key_prefix"`
	RedisURL   string        `mapstructure:"redis_url"`
}

// RateLimitConfig configures Butterfly's token-bucket API and auth rate limiting.
type RateLimitConfig struct {
	Enabled        bool     `mapstructure:"enabled"`
	Backend        string   `mapstructure:"backend"`
	RedisURL       string   `mapstructure:"redis_url"`
	KeyPrefix      string   `mapstructure:"key_prefix"`
	AuthPerMinute  float64  `mapstructure:"auth_per_minute"`
	AuthBurst      int      `mapstructure:"auth_burst"`
	TrustedProxies []string `mapstructure:"trusted_proxies"`
}

// Default returns a Config populated with safe development defaults
// (SQLite-first, localhost HTTP listener, text logging).
func Default() Config {
	return Config{
		Env:   EnvDevelopment,
		Debug: true,
		Server: ServerConfig{
			Host:            "127.0.0.1",
			Port:            8080,
			ReadTimeout:     15 * time.Second,
			WriteTimeout:    30 * time.Second,
			IdleTimeout:     60 * time.Second,
			ShutdownTimeout: 15 * time.Second,
			MaxBodyBytes:    1 << 20, // 1 MiB
		},
		Database: DatabaseConfig{
			Driver:          DriverSQLite,
			DSN:             "butterfly.db",
			MaxOpenConns:    10,
			MaxIdleConns:    5,
			ConnMaxLifetime: 30 * time.Minute,
			BusyTimeout:     5 * time.Second,
		},
		Log: LogConfig{
			Level:     "info",
			Format:    LogFormatAuto,
			AddSource: false,
		},
		Security: SecurityConfig{
			SecretKey:          "",
			SecretKeyFallbacks: []string{},
			AllowedOrigins:     []string{},
			AllowCredentials:   false,
			CookieSecure:       false,
		},
		Tasks: TasksConfig{
			Backend:       TaskBackendDB,
			RunWorkers:    true,
			Concurrency:   4,
			Queues:        []string{"default"},
			PollInterval:  500 * time.Millisecond,
			LeaseDuration: 5 * time.Minute,
		},
		Mail: MailConfig{
			Backend:     MailBackendConsole,
			From:        "noreply@localhost",
			SMTPPort:    587,
			SMTPTLSMode: "starttls",
		},
		Storage: StorageConfig{
			Backend:   StorageBackendLocal,
			LocalRoot: "./storage_data",
			S3Region:  "us-east-1",
		},
		Cache: CacheConfig{
			Backend:    CacheBackendMemory,
			MaxEntries: 10000,
			DefaultTTL: 5 * time.Minute,
		},
		RateLimit: RateLimitConfig{
			Enabled:        true,
			Backend:        RateLimitBackendMemory,
			KeyPrefix:      "rl:",
			AuthPerMinute:  10,
			AuthBurst:      10,
			TrustedProxies: []string{},
		},
	}
}

// IsDevelopment reports whether the environment is development.
func (c Config) IsDevelopment() bool {
	return strings.EqualFold(c.Env, EnvDevelopment)
}

// IsTest reports whether the environment is test.
func (c Config) IsTest() bool {
	return strings.EqualFold(c.Env, EnvTest)
}

// IsProduction reports whether the environment is production.
func (c Config) IsProduction() bool {
	return strings.EqualFold(c.Env, EnvProduction)
}

// EffectiveLogFormat resolves "auto" to "text" in development/test and "json" in staging/production.
func (c Config) EffectiveLogFormat() string {
	format := strings.ToLower(strings.TrimSpace(c.Log.Format))
	if format != LogFormatAuto && format != "" {
		return format
	}
	if c.IsDevelopment() || c.IsTest() {
		return LogFormatText
	}
	return LogFormatJSON
}

// Redacted returns a shallow copy of Config with secrets and DSN passwords masked
// so it is safe to log or inspect.
func (c Config) Redacted() Config {
	out := c
	if out.Security.SecretKey != "" {
		out.Security.SecretKey = "[REDACTED]"
	}
	if len(out.Security.SecretKeyFallbacks) > 0 {
		redactedFallbacks := make([]string, len(out.Security.SecretKeyFallbacks))
		for i, k := range out.Security.SecretKeyFallbacks {
			if k != "" {
				redactedFallbacks[i] = "[REDACTED]"
			}
		}
		out.Security.SecretKeyFallbacks = redactedFallbacks
	}
	out.Database.DSN = redactDSN(out.Database.DSN)
	if out.Mail.SMTPPassword != "" {
		out.Mail.SMTPPassword = "[REDACTED]"
	}
	if out.Storage.S3AccessKeyID != "" {
		out.Storage.S3AccessKeyID = "[REDACTED]"
	}
	if out.Storage.S3SecretAccessKey != "" {
		out.Storage.S3SecretAccessKey = "[REDACTED]"
	}
	if out.Cache.RedisURL != "" {
		out.Cache.RedisURL = redactDSN(out.Cache.RedisURL)
	}
	if out.RateLimit.RedisURL != "" {
		out.RateLimit.RedisURL = redactDSN(out.RateLimit.RedisURL)
	}
	return out
}

// Validate checks all configuration invariants and returns a joined error wrapping
// ErrInvalidConfig if any field is invalid.
func (c *Config) Validate() error {
	var errs []error

	c.Env = strings.ToLower(strings.TrimSpace(c.Env))
	switch c.Env {
	case EnvDevelopment, EnvTest, EnvStaging, EnvProduction:
	default:
		errs = append(errs, fmt.Errorf("env %q must be one of development, test, staging, production", c.Env))
	}

	if c.Server.Port < 1 || c.Server.Port > 65535 {
		errs = append(errs, fmt.Errorf("server.port %d must be between 1 and 65535", c.Server.Port))
	}
	if c.Server.ReadTimeout <= 0 {
		errs = append(errs, errors.New("server.read_timeout must be > 0"))
	}
	if c.Server.WriteTimeout <= 0 {
		errs = append(errs, errors.New("server.write_timeout must be > 0"))
	}
	if c.Server.IdleTimeout <= 0 {
		errs = append(errs, errors.New("server.idle_timeout must be > 0"))
	}
	if c.Server.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("server.shutdown_timeout must be > 0"))
	}
	if c.Server.MaxBodyBytes <= 0 {
		errs = append(errs, errors.New("server.max_body_bytes must be > 0"))
	}

	c.Database.Driver = strings.ToLower(strings.TrimSpace(c.Database.Driver))
	if c.Database.Driver != DriverSQLite && c.Database.Driver != DriverPostgres {
		errs = append(errs, fmt.Errorf("database.driver %q must be sqlite or postgres", c.Database.Driver))
	}
	if strings.TrimSpace(c.Database.DSN) == "" {
		errs = append(errs, errors.New("database.dsn must not be empty"))
	}
	if c.Database.MaxOpenConns < 1 {
		errs = append(errs, errors.New("database.max_open_conns must be >= 1"))
	}
	if c.Database.MaxIdleConns < 0 {
		errs = append(errs, errors.New("database.max_idle_conns must be >= 0"))
	}
	if c.Database.BusyTimeout < 0 {
		errs = append(errs, errors.New("database.busy_timeout must be >= 0"))
	}

	c.Log.Level = strings.ToLower(strings.TrimSpace(c.Log.Level))
	switch c.Log.Level {
	case "debug", "info", "warn", "warning", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level %q must be one of debug, info, warn, error", c.Log.Level))
	}

	c.Log.Format = strings.ToLower(strings.TrimSpace(c.Log.Format))
	switch c.Log.Format {
	case LogFormatAuto, LogFormatText, LogFormatJSON:
	default:
		errs = append(errs, fmt.Errorf("log.format %q must be one of auto, text, json", c.Log.Format))
	}

	if c.Security.AllowCredentials && slices.Contains(c.Security.AllowedOrigins, "*") {
		errs = append(errs, errors.New("security.allowed_origins cannot contain '*' when security.allow_credentials is true"))
	}

	if c.IsProduction() {
		if len(c.Security.SecretKey) < 32 {
			errs = append(errs, errors.New("security.secret_key must be at least 32 bytes in production"))
		}
	}

	if c.Tasks.Backend != "" {
		c.Tasks.Backend = strings.ToLower(strings.TrimSpace(c.Tasks.Backend))
		if c.Tasks.Backend != TaskBackendDB && c.Tasks.Backend != TaskBackendMemory {
			errs = append(errs, fmt.Errorf("tasks.backend %q must be db or memory", c.Tasks.Backend))
		}
	}
	if c.Tasks.Concurrency < 0 {
		errs = append(errs, errors.New("tasks.concurrency must be >= 0"))
	}
	if c.Tasks.PollInterval < 0 {
		errs = append(errs, errors.New("tasks.poll_interval must be >= 0"))
	}

	if c.Mail.Backend != "" {
		c.Mail.Backend = strings.ToLower(strings.TrimSpace(c.Mail.Backend))
		switch c.Mail.Backend {
		case MailBackendConsole, MailBackendMemory, MailBackendSMTP:
		default:
			errs = append(errs, fmt.Errorf("mail.backend %q must be console, memory, or smtp", c.Mail.Backend))
		}
	}
	if c.Mail.SMTPPort < 0 || c.Mail.SMTPPort > 65535 {
		errs = append(errs, fmt.Errorf("mail.smtp_port %d must be between 0 and 65535", c.Mail.SMTPPort))
	}

	if c.Storage.Backend != "" {
		c.Storage.Backend = strings.ToLower(strings.TrimSpace(c.Storage.Backend))
		if c.Storage.Backend != StorageBackendLocal && c.Storage.Backend != StorageBackendS3 {
			errs = append(errs, fmt.Errorf("storage.backend %q must be local or s3", c.Storage.Backend))
		}
	}

	if c.Cache.Backend != "" {
		c.Cache.Backend = strings.ToLower(strings.TrimSpace(c.Cache.Backend))
		if c.Cache.Backend != CacheBackendMemory && c.Cache.Backend != CacheBackendRedis {
			errs = append(errs, fmt.Errorf("cache.backend %q must be memory or redis", c.Cache.Backend))
		}
	}
	if c.Cache.MaxEntries < 0 {
		errs = append(errs, errors.New("cache.max_entries must be >= 0"))
	}

	if c.RateLimit.Backend != "" {
		c.RateLimit.Backend = strings.ToLower(strings.TrimSpace(c.RateLimit.Backend))
		if c.RateLimit.Backend != RateLimitBackendMemory && c.RateLimit.Backend != RateLimitBackendRedis {
			errs = append(errs, fmt.Errorf("rate_limit.backend %q must be memory or redis", c.RateLimit.Backend))
		}
	}
	if c.RateLimit.AuthPerMinute < 0 {
		errs = append(errs, errors.New("rate_limit.auth_per_minute must be >= 0"))
	}
	if c.RateLimit.AuthBurst < 0 {
		errs = append(errs, errors.New("rate_limit.auth_burst must be >= 0"))
	}

	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, errors.Join(errs...))
	}
	return nil
}

func redactDSN(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" || u.User == nil {
		return dsn
	}
	if _, hasPassword := u.User.Password(); !hasPassword {
		return dsn
	}
	u.User = url.UserPassword(u.User.Username(), "REDACTED")
	return u.String()
}
