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

package db_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/db"
)

func TestParseAndInferDialect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		driver  string
		dsn     string
		want    db.Dialect
		wantErr error
	}{
		{name: "explicit sqlite", driver: "sqlite", dsn: "app.db", want: db.DialectSQLite},
		{name: "explicit sqlite3 alias", driver: "sqlite3", dsn: "app.db", want: db.DialectSQLite},
		{name: "explicit postgres", driver: "postgres", dsn: "postgres://localhost/db", want: db.DialectPostgres},
		{name: "explicit pgx alias", driver: "pgx", dsn: "postgres://localhost/db", want: db.DialectPostgres},
		{name: "infer postgres from postgres://", driver: "", dsn: "postgres://user:pass@localhost/db", want: db.DialectPostgres},
		{name: "infer postgres from postgresql://", driver: "", dsn: "postgresql://localhost/db", want: db.DialectPostgres},
		{name: "infer sqlite from file path", driver: "", dsn: "butterfly.db", want: db.DialectSQLite},
		{name: "infer sqlite from memory", driver: "", dsn: ":memory:", want: db.DialectSQLite},
		{name: "unsupported driver", driver: "mysql", dsn: "root@/db", wantErr: db.ErrUnsupportedDialect},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := db.InferDialect(tt.driver, tt.dsn)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDialect_Rebind(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		dialect db.Dialect
		in      string
		want    string
	}{
		{
			name:    "postgres simple placeholders",
			dialect: db.DialectPostgres,
			in:      "SELECT * FROM users WHERE email = ? AND status = ?",
			want:    "SELECT * FROM users WHERE email = $1 AND status = $2",
		},
		{
			name:    "sqlite preserves question marks",
			dialect: db.DialectSQLite,
			in:      "SELECT * FROM users WHERE email = ? AND status = ?",
			want:    "SELECT * FROM users WHERE email = ? AND status = ?",
		},
		{
			name:    "sqlite converts numbered postgres placeholders",
			dialect: db.DialectSQLite,
			in:      "SELECT * FROM users WHERE email = $1 AND status = $2",
			want:    "SELECT * FROM users WHERE email = ? AND status = ?",
		},
		{
			name:    "postgres preserves string literals with question marks and escaped quotes",
			dialect: db.DialectPostgres,
			in:      "SELECT 'what''s up?' FROM items WHERE name = ? AND note = 'is it ?'",
			want:    "SELECT 'what''s up?' FROM items WHERE name = $1 AND note = 'is it ?'",
		},
		{
			name:    "postgres preserves double quoted identifiers",
			dialect: db.DialectPostgres,
			in:      `SELECT "col?" FROM "tbl?" WHERE id = ?`,
			want:    `SELECT "col?" FROM "tbl?" WHERE id = $1`,
		},
		{
			name:    "postgres preserves line and block comments",
			dialect: db.DialectPostgres,
			in:      "-- question? comment\nSELECT /* another ? */ * FROM t WHERE a = ? AND b = ?",
			want:    "-- question? comment\nSELECT /* another ? */ * FROM t WHERE a = $1 AND b = $2",
		},
		{
			name:    "postgres preserves dollar-quoted strings",
			dialect: db.DialectPostgres,
			in:      "SELECT $$literal ? inside $1$$, $tag$also ?$tag$ WHERE x = ?",
			want:    "SELECT $$literal ? inside $1$$, $tag$also ?$tag$ WHERE x = $1",
		},
		{
			name:    "sqlite preserves dollar-quoted strings and literals",
			dialect: db.DialectSQLite,
			in:      "SELECT '$1', $$not $2$$ FROM t WHERE a = $1",
			want:    "SELECT '$1', $$not $2$$ FROM t WHERE a = ?",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.dialect.Rebind(tt.in))
		})
	}
}

func TestExpandIn(t *testing.T) {
	t.Parallel()

	t.Run("expands slice arguments and skips byte slices", func(t *testing.T) {
		t.Parallel()
		q, args, err := db.ExpandIn(
			"SELECT * FROM items WHERE status IN (?) AND payload = ? AND id IN (?)",
			[]string{"open", "closed"},
			[]byte{0x01, 0x02},
			[]int{10, 20, 30},
		)
		require.NoError(t, err)
		assert.Equal(t, "SELECT * FROM items WHERE status IN (?, ?) AND payload = ? AND id IN (?, ?, ?)", q)
		assert.Equal(t, []any{"open", "closed", []byte{0x01, 0x02}, 10, 20, 30}, args)
	})

	t.Run("rejects empty slice", func(t *testing.T) {
		t.Parallel()
		_, _, err := db.ExpandIn("SELECT * FROM items WHERE id IN (?)", []int{})
		require.ErrorIs(t, err, db.ErrInvalidInExpansion)
	})

	t.Run("rejects mismatched placeholder count", func(t *testing.T) {
		t.Parallel()
		_, _, err := db.ExpandIn("SELECT * FROM items WHERE id IN (?)", []int{1, 2}, "extra")
		require.ErrorIs(t, err, db.ErrInvalidInExpansion)
	})
}
