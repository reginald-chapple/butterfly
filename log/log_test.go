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

package log_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/config"
	"butterfly/log"
)

func TestNewFromConfig_AutoFormat(t *testing.T) {
	t.Run("development uses text format", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := config.Default()
		logger, err := log.NewFromConfig(cfg, log.WithWriter(&buf))
		require.NoError(t, err)

		logger.Info("hello", slog.String("env", "dev"))
		out := buf.String()
		assert.Contains(t, out, "msg=hello")
		assert.Contains(t, out, "env=dev")
	})

	t.Run("production uses json format", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := config.Default()
		cfg.Env = config.EnvProduction
		cfg.Security.SecretKey = "0123456789abcdef0123456789abcdef"

		logger, err := log.NewFromConfig(cfg, log.WithWriter(&buf))
		require.NoError(t, err)

		logger.Info("hello", slog.String("service", "butterfly"))

		var record map[string]any
		require.NoError(t, json.Unmarshal(buf.Bytes(), &record))
		assert.Equal(t, "hello", record["msg"])
		assert.Equal(t, "butterfly", record["service"])
	})
}

func TestNew_RedactsSensitiveAttributesByDefault(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(
		log.WithWriter(&buf),
		log.WithFormat(config.LogFormatJSON),
	)

	logger.Info("auth event",
		slog.String("user_id", "usr_123"),
		slog.String("password", "super-secret"),
		slog.String("access_token", "tok_live_xyz"),
		slog.String("Authorization", "Bearer abc"),
		slog.String("api_key", "key_999"),
	)

	var record map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &record))
	assert.Equal(t, "usr_123", record["user_id"])
	assert.Equal(t, "[REDACTED]", record["password"])
	assert.Equal(t, "[REDACTED]", record["access_token"])
	assert.Equal(t, "[REDACTED]", record["Authorization"])
	assert.Equal(t, "[REDACTED]", record["api_key"])
}

func TestContextPropagation(t *testing.T) {
	var buf bytes.Buffer
	base := log.New(log.WithWriter(&buf), log.WithFormat(config.LogFormatJSON))

	// Nil or empty context falls back to slog.Default() without panicking.
	assert.NotNil(t, log.FromContext(context.Background()))

	ctx := log.WithContext(context.Background(), base)
	ctx = log.WithRequestID(ctx, "req_42")
	ctx = log.WithAttrs(ctx, slog.String("tenant", "acme"))

	log.FromContext(ctx).Info("handled request")

	var record map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &record))
	assert.Equal(t, "req_42", record[log.RequestIDKey])
	assert.Equal(t, "acme", record["tenant"])
	assert.Equal(t, "handled request", record["msg"])
}

func TestParseLevel(t *testing.T) {
	tests := []struct {
		input   string
		want    slog.Level
		wantErr bool
	}{
		{"debug", slog.LevelDebug, false},
		{"INFO", slog.LevelInfo, false},
		{"", slog.LevelInfo, false},
		{"warn", slog.LevelWarn, false},
		{"warning", slog.LevelWarn, false},
		{"error", slog.LevelError, false},
		{"trace", slog.LevelInfo, true},
	}

	for _, tc := range tests {
		got, err := log.ParseLevel(tc.input)
		if tc.wantErr {
			assert.Error(t, err)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, tc.want, got)
	}
}

func TestDiscard(t *testing.T) {
	logger := log.Discard()
	require.NotNil(t, logger)
	logger.Info("dropped")
}
