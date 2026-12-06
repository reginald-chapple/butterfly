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

// Package log provides structured slog-based logging, sensitive-attribute
// redaction, and request-scoped logger propagation via context.Context.
package log

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"butterfly/config"
)

const redactedValue = "[REDACTED]"

// RequestIDKey is the canonical structured attribute key for request IDs.
const RequestIDKey = "request_id"

type contextKey struct{}

type options struct {
	writer    io.Writer
	level     slog.Level
	format    string
	addSource bool
	redact    bool
}

// Option customizes logger construction.
type Option func(*options)

// WithWriter directs log output to w (defaults to os.Stdout).
func WithWriter(w io.Writer) Option {
	return func(o *options) {
		if w != nil {
			o.writer = w
		}
	}
}

// WithLevel sets the minimum slog.Level.
func WithLevel(level slog.Level) Option {
	return func(o *options) {
		o.level = level
	}
}

// WithFormat sets the output format ("text" or "json").
func WithFormat(format string) Option {
	return func(o *options) {
		o.format = strings.ToLower(strings.TrimSpace(format))
	}
}

// WithAddSource toggles source file/line attributes on log records.
func WithAddSource(addSource bool) Option {
	return func(o *options) {
		o.addSource = addSource
	}
}

// WithRedaction toggles automatic redaction of sensitive attribute keys (enabled by default).
func WithRedaction(enabled bool) Option {
	return func(o *options) {
		o.redact = enabled
	}
}

// New constructs a structured *slog.Logger with the given options.
// By default it writes text-formatted info logs to os.Stdout with secret redaction enabled.
func New(opts ...Option) *slog.Logger {
	o := options{
		writer: os.Stdout,
		level:  slog.LevelInfo,
		format: config.LogFormatText,
		redact: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	handlerOpts := &slog.HandlerOptions{
		Level:     o.level,
		AddSource: o.addSource,
	}
	if o.redact {
		handlerOpts.ReplaceAttr = redactSensitiveAttr
	}

	var handler slog.Handler
	if o.format == config.LogFormatJSON {
		handler = slog.NewJSONHandler(o.writer, handlerOpts)
	} else {
		handler = slog.NewTextHandler(o.writer, handlerOpts)
	}
	return slog.New(handler)
}

// NewFromConfig constructs a *slog.Logger configured from a Butterfly Config.
// In development/test environments, "auto" selects human-readable text output;
// in staging/production, "auto" selects structured JSON output.
func NewFromConfig(cfg config.Config, opts ...Option) (*slog.Logger, error) {
	level, err := ParseLevel(cfg.Log.Level)
	if err != nil {
		return nil, err
	}

	baseOpts := []Option{
		WithLevel(level),
		WithFormat(cfg.EffectiveLogFormat()),
		WithAddSource(cfg.Log.AddSource),
	}
	baseOpts = append(baseOpts, opts...)
	return New(baseOpts...), nil
}

// ParseLevel converts a case-insensitive level string into a slog.Level.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("unknown log level %q", s)
	}
}

// WithContext returns a derived context carrying logger.
func WithContext(ctx context.Context, logger *slog.Logger) context.Context {
	if logger == nil {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, logger)
}

// FromContext retrieves the *slog.Logger from ctx, falling back to slog.Default()
// so callers never receive a nil logger.
func FromContext(ctx context.Context) *slog.Logger {
	if ctx != nil {
		if logger, ok := ctx.Value(contextKey{}).(*slog.Logger); ok && logger != nil {
			return logger
		}
	}
	return slog.Default()
}

// WithAttrs attaches a child logger enriched with the given slog attributes to ctx.
func WithAttrs(ctx context.Context, attrs ...any) context.Context {
	return WithContext(ctx, FromContext(ctx).With(attrs...))
}

// WithRequestID attaches a child logger carrying request_id to ctx.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	if requestID == "" {
		return ctx
	}
	return WithAttrs(ctx, slog.String(RequestIDKey, requestID))
}

// Discard returns a logger that drops all output (useful in tests).
func Discard() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

var sensitiveKeyTokens = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"authorization",
	"cookie",
	"api_key",
	"apikey",
	"private_key",
	"credential",
}

func redactSensitiveAttr(_ []string, a slog.Attr) slog.Attr {
	key := strings.ToLower(a.Key)
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(key, tok) {
			return slog.String(a.Key, redactedValue)
		}
	}
	return a
}
