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

// Package db provides Butterfly's SQLite-first, PostgreSQL-ready database
// abstraction with dialect-aware placeholder rebinding, SQLite WAL read/write
// pool separation, nested savepoint transactions (Atomic), and post-commit
// hooks (OnCommit), inspired by Django's django.db.transaction.
package db

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"butterfly/config"
)

// Sentinel errors returned by the db package.
var (
	ErrUnsupportedDialect        = errors.New("unsupported database dialect")
	ErrEmptyDSN                  = errors.New("database dsn must not be empty")
	ErrNilDB                     = errors.New("database handle must not be nil")
	ErrDurableInTransaction      = errors.New("durable atomic block cannot be nested inside an existing transaction")
	ErrTransactionRollbackNeeded = errors.New("transaction marked for rollback by inner non-savepoint failure")
	ErrTransactionClosed         = errors.New("transaction already committed or rolled back")
	ErrOnCommitHook              = errors.New("on-commit hook failed after transaction committed")
	ErrInvalidInExpansion        = errors.New("invalid IN clause expansion")
)

// Dialect identifies the active SQL backend dialect.
type Dialect string

const (
	// DialectSQLite targets pure-Go SQLite via modernc.org/sqlite.
	DialectSQLite Dialect = config.DriverSQLite
	// DialectPostgres targets PostgreSQL via github.com/jackc/pgx/v5/stdlib.
	DialectPostgres Dialect = config.DriverPostgres
)

// String returns the canonical lowercase dialect name.
func (d Dialect) String() string {
	return string(d)
}

// IsSQLite reports whether d is SQLite.
func (d Dialect) IsSQLite() bool {
	return d == DialectSQLite
}

// IsPostgres reports whether d is PostgreSQL.
func (d Dialect) IsPostgres() bool {
	return d == DialectPostgres
}

// ParseDialect parses a configured driver name into a Dialect.
func ParseDialect(driver string) (Dialect, error) {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case string(DialectSQLite), "sqlite3":
		return DialectSQLite, nil
	case string(DialectPostgres), "postgresql", "pgx":
		return DialectPostgres, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedDialect, driver)
	}
}

// InferDialect determines the Dialect from an optional explicit driver name
// and DSN. If driver is empty, postgres:// or postgresql:// DSNs select
// DialectPostgres and all other DSNs default to DialectSQLite.
func InferDialect(driver, dsn string) (Dialect, error) {
	if strings.TrimSpace(driver) != "" {
		return ParseDialect(driver)
	}
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return DialectPostgres, nil
	}
	return DialectSQLite, nil
}

// Placeholder returns the bind-parameter placeholder at 1-based position index
// ("?" for SQLite, "$1", "$2", ... for PostgreSQL).
func (d Dialect) Placeholder(index int) string {
	if d == DialectPostgres {
		return "$" + strconv.Itoa(index)
	}
	return "?"
}

// Rebind converts SQL bind placeholders for the target dialect while preserving
// single-quoted string literals, double-quoted identifiers, line/block comments,
// and PostgreSQL dollar-quoted strings verbatim.
//
// Canonical queries written with "?" placeholders are translated to "$1, $2, ..."
// for PostgreSQL and preserved for SQLite. Sequential "$1, $2, ..." placeholders
// are translated back to "?" for SQLite.
func (d Dialect) Rebind(query string) string {
	if query == "" {
		return query
	}

	var b strings.Builder
	b.Grow(len(query) + 16)

	argIdx := 1
	n := len(query)
	i := 0

	for i < n {
		ch := query[i]

		// Single-quoted string literal ('...' with '' escapes).
		if ch == '\'' {
			start := i
			i++
			for i < n {
				if query[i] == '\'' {
					i++
					if i < n && query[i] == '\'' {
						i++
						continue
					}
					break
				}
				i++
			}
			b.WriteString(query[start:i])
			continue
		}

		// Double-quoted identifier ("..." with "" escapes).
		if ch == '"' {
			start := i
			i++
			for i < n {
				if query[i] == '"' {
					i++
					if i < n && query[i] == '"' {
						i++
						continue
					}
					break
				}
				i++
			}
			b.WriteString(query[start:i])
			continue
		}

		// Single-line SQL comment (-- ... \n).
		if ch == '-' && i+1 < n && query[i+1] == '-' {
			start := i
			i += 2
			for i < n && query[i] != '\n' {
				i++
			}
			b.WriteString(query[start:i])
			continue
		}

		// Block SQL comment (/* ... */).
		if ch == '/' && i+1 < n && query[i+1] == '*' {
			start := i
			i += 2
			for i+1 < n && !(query[i] == '*' && query[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			b.WriteString(query[start:i])
			continue
		}

		// Dollar-quoted string ($tag$...$tag$) or Postgres numbered placeholder ($1).
		if ch == '$' {
			if tag, endIdx, ok := matchDollarQuoteTag(query, i); ok {
				closePos := strings.Index(query[endIdx:], tag)
				if closePos >= 0 {
					end := endIdx + closePos + len(tag)
					b.WriteString(query[i:end])
					i = end
					continue
				}
				b.WriteString(query[i:])
				return b.String()
			}

			if i+1 < n && isASCIIByteDigit(query[i+1]) {
				j := i + 1
				for j < n && isASCIIByteDigit(query[j]) {
					j++
				}
				if d == DialectSQLite {
					b.WriteByte('?')
				} else {
					b.WriteString(query[i:j])
				}
				i = j
				continue
			}
		}

		if ch == '?' {
			if d == DialectPostgres {
				b.WriteByte('$')
				b.WriteString(strconv.Itoa(argIdx))
				argIdx++
			} else {
				b.WriteByte('?')
			}
			i++
			continue
		}

		b.WriteByte(ch)
		i++
	}

	return b.String()
}

// ExpandIn expands slice arguments matched to "?" placeholders in query (for
// example `WHERE id IN (?)`), returning the expanded query with "?" placeholders
// and flattened argument slice. Empty slices return ErrInvalidInExpansion.
func ExpandIn(query string, args ...any) (string, []any, error) {
	if len(args) == 0 {
		return query, nil, nil
	}

	// Quick check for whether any argument is an expandable slice.
	hasSlice := false
	for _, a := range args {
		if isExpandableSlice(a) {
			hasSlice = true
			break
		}
	}
	if !hasSlice {
		return query, args, nil
	}

	var b strings.Builder
	b.Grow(len(query) + 32)
	flat := make([]any, 0, len(args))

	argPos := 0
	n := len(query)
	i := 0
	for i < n {
		ch := query[i]
		if ch == '\'' || ch == '"' {
			quote := ch
			start := i
			i++
			for i < n {
				if query[i] == quote {
					i++
					if i < n && query[i] == quote {
						i++
						continue
					}
					break
				}
				i++
			}
			b.WriteString(query[start:i])
			continue
		}
		if ch == '-' && i+1 < n && query[i+1] == '-' {
			start := i
			i += 2
			for i < n && query[i] != '\n' {
				i++
			}
			b.WriteString(query[start:i])
			continue
		}
		if ch == '/' && i+1 < n && query[i+1] == '*' {
			start := i
			i += 2
			for i+1 < n && !(query[i] == '*' && query[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			b.WriteString(query[start:i])
			continue
		}
		if ch == '?' {
			if argPos >= len(args) {
				return "", nil, fmt.Errorf("%w: fewer arguments than placeholders", ErrInvalidInExpansion)
			}
			arg := args[argPos]
			argPos++
			if isExpandableSlice(arg) {
				rv := reflect.ValueOf(arg)
				if rv.Len() == 0 {
					return "", nil, fmt.Errorf("%w: empty slice passed to IN placeholder", ErrInvalidInExpansion)
				}
				for k := range rv.Len() {
					if k > 0 {
						b.WriteString(", ")
					}
					b.WriteByte('?')
					flat = append(flat, rv.Index(k).Interface())
				}
			} else {
				b.WriteByte('?')
				flat = append(flat, arg)
			}
			i++
			continue
		}
		b.WriteByte(ch)
		i++
	}

	if argPos != len(args) {
		return "", nil, fmt.Errorf("%w: argument count (%d) does not match placeholder count (%d)", ErrInvalidInExpansion, len(args), argPos)
	}
	return b.String(), flat, nil
}

func isExpandableSlice(v any) bool {
	if v == nil {
		return false
	}
	t := reflect.TypeOf(v)
	if t.Kind() != reflect.Slice {
		return false
	}
	// Do not expand []byte (binary column values).
	return t.Elem().Kind() != reflect.Uint8
}

func matchDollarQuoteTag(s string, start int) (tag string, end int, ok bool) {
	if start >= len(s) || s[start] != '$' {
		return "", 0, false
	}
	j := start + 1
	if j < len(s) && s[j] == '$' {
		return "$$", j + 1, true
	}
	if j >= len(s) || !isIdentStart(s[j]) {
		return "", 0, false
	}
	j++
	for j < len(s) && isIdentPart(s[j]) {
		j++
	}
	if j < len(s) && s[j] == '$' {
		return s[start : j+1], j + 1, true
	}
	return "", 0, false
}

func isASCIIByteDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || isASCIIByteDigit(c)
}
