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

// Package checks provides Butterfly's startup and deployment system check
// framework, inspired by Django's django.core.checks.
package checks

import (
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors returned by the checks registry and runner.
var (
	ErrSystemCheckFailed = errors.New("system check failed")
	ErrInvalidCheck      = errors.New("invalid system check")
	ErrDuplicateCheck    = errors.New("duplicate system check name")
)

// Severity indicates how serious a check finding is.
// Numeric values intentionally mirror Django's check severity ordering.
type Severity int

const (
	SeverityInfo     Severity = 20
	SeverityWarning  Severity = 30
	SeverityError    Severity = 40
	SeverityCritical Severity = 50
)

// String returns the uppercase severity label.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "INFO"
	case SeverityWarning:
		return "WARNING"
	case SeverityError:
		return "ERROR"
	case SeverityCritical:
		return "CRITICAL"
	default:
		return fmt.Sprintf("LEVEL(%d)", int(s))
	}
}

// Built-in check tags for categorizing system checks.
const (
	TagAdmin    = "admin"
	TagAuth     = "auth"
	TagCache    = "cache"
	TagDatabase = "database"
	TagMail     = "mail"
	TagRealtime = "realtime"
	TagRoutes   = "routes"
	TagSecurity = "security"
	TagStorage  = "storage"
	TagTasks    = "tasks"
)

// Message represents a single finding emitted by a system check.
type Message struct {
	ID       string
	Severity Severity
	Object   string
	Text     string
	Hint     string
	Tag      string
}

// Info creates an informational check message.
func Info(id, text string, hint ...string) Message {
	return newMessage(SeverityInfo, id, text, hint...)
}

// Warning creates a warning check message.
func Warning(id, text string, hint ...string) Message {
	return newMessage(SeverityWarning, id, text, hint...)
}

// Error creates an error check message that aborts startup by default.
func Error(id, text string, hint ...string) Message {
	return newMessage(SeverityError, id, text, hint...)
}

// Critical creates a critical check message that always indicates severe misconfiguration.
func Critical(id, text string, hint ...string) Message {
	return newMessage(SeverityCritical, id, text, hint...)
}

func newMessage(sev Severity, id, text string, hint ...string) Message {
	m := Message{
		ID:       id,
		Severity: sev,
		Text:     text,
	}
	if len(hint) > 0 {
		m.Hint = hint[0]
	}
	return m
}

// WithObject returns a copy of m with Object set.
func (m Message) WithObject(obj string) Message {
	m.Object = obj
	return m
}

// WithTag returns a copy of m with Tag set.
func (m Message) WithTag(tag string) Message {
	m.Tag = tag
	return m
}

// IsSerious reports whether m's severity meets or exceeds level.
func (m Message) IsSerious(level Severity) bool {
	return m.Severity >= level
}

// String renders the message in Django-style diagnostic format:
//
//	[ERROR] config.security: (security.E001) message text
//		HINT: actionable hint
func (m Message) String() string {
	obj := m.Object
	if obj == "" {
		obj = "?"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[%s] %s: ", m.Severity.String(), obj)
	if m.ID != "" {
		fmt.Fprintf(&b, "(%s) ", m.ID)
	}
	b.WriteString(m.Text)
	if m.Hint != "" {
		fmt.Fprintf(&b, "\n\tHINT: %s", m.Hint)
	}
	return b.String()
}
