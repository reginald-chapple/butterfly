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

package pagination_test

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/api/pagination"
	"butterfly/db"
)

func TestOffsetPagination(t *testing.T) {
	t.Parallel()

	t.Run("resolves defaults and bounds page_size", func(t *testing.T) {
		t.Parallel()
		page, size, offset, err := pagination.OffsetParams{}.Resolve(20, 100)
		require.NoError(t, err)
		assert.Equal(t, 1, page)
		assert.Equal(t, 20, size)
		assert.Equal(t, 0, offset)

		page, size, offset, err = pagination.OffsetParams{Page: 3, PageSize: 500}.Resolve(20, 100)
		require.NoError(t, err)
		assert.Equal(t, 3, page)
		assert.Equal(t, 100, size)
		assert.Equal(t, 200, offset)
	})

	t.Run("rejects negative page or page_size with FieldErrors", func(t *testing.T) {
		t.Parallel()
		_, _, _, err := pagination.OffsetParams{Page: -1, PageSize: -5}.Resolve(20, 100)
		var fe *api.FieldErrors
		require.ErrorAs(t, err, &fe)
		assert.Contains(t, fe.Map(), "page")
		assert.Contains(t, fe.Map(), "page_size")
	})

	t.Run("envelope computes totals and marshals empty items as JSON array", func(t *testing.T) {
		t.Parallel()
		env := pagination.NewOffsetPage[string](nil, 0, 1, 20)
		assert.Equal(t, 0, env.TotalPages)
		assert.False(t, env.HasNext)
		assert.False(t, env.HasPrev)

		raw, err := json.Marshal(env)
		require.NoError(t, err)
		assert.Contains(t, string(raw), `"items":[]`)

		sliced := pagination.SliceOffset([]int{1, 2, 3, 4, 5}, 2, 2)
		assert.Equal(t, []int{3, 4}, sliced.Items)
		assert.Equal(t, 5, sliced.Total)
		assert.Equal(t, 3, sliced.TotalPages)
		assert.True(t, sliced.HasNext)
		assert.True(t, sliced.HasPrev)
	})
}

func TestCursorPagination_EncodeDecodeAndSQLiteKeyset(t *testing.T) {
	t.Parallel()

	t.Run("round-trips opaque base64 cursor and rejects tampering", func(t *testing.T) {
		t.Parallel()
		in := pagination.KeysetCursor{Value: "2026-12-06T00:00:00Z", ID: "post_42"}
		tok, err := pagination.EncodeCursor(in)
		require.NoError(t, err)
		assert.NotContains(t, tok, "post_42", "cursor must be opaque base64")
		assert.NotContains(t, tok, "=", "cursor must use URL-safe unpadded base64")

		got, err := pagination.DecodeCursor[pagination.KeysetCursor](tok)
		require.NoError(t, err)
		assert.Equal(t, in, got)

		// Unknown JSON field rejected.
		badJSON := base64.RawURLEncoding.EncodeToString([]byte(`{"v":"1","id":"2","injected":true}`))
		_, err = pagination.DecodeCursor[pagination.KeysetCursor](badJSON)
		require.ErrorIs(t, err, pagination.ErrInvalidCursor)

		// Corrupt base64 rejected.
		_, err = pagination.DecodeCursor[pagination.KeysetCursor]("%%%not-base64%%%")
		require.ErrorIs(t, err, pagination.ErrInvalidCursor)

		// Oversized cursor rejected.
		_, err = pagination.DecodeCursor[pagination.KeysetCursor](strings.Repeat("a", pagination.MaxCursorBytes+1))
		require.ErrorIs(t, err, pagination.ErrInvalidCursor)
	})

	t.Run("pages through SQLite rows deterministically via KeysetWhere", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		database, err := db.OpenMemory(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = database.Close() })

		_, err = database.ExecContext(ctx, `CREATE TABLE feed (id INTEGER PRIMARY KEY, score INTEGER NOT NULL)`)
		require.NoError(t, err)
		for i := 1; i <= 5; i++ {
			// Include duplicate scores to verify tie-breaking on id.
			_, err = database.ExecContext(ctx, `INSERT INTO feed (id, score) VALUES (?, ?)`, i, (i+1)/2)
			require.NoError(t, err)
		}

		type row struct {
			ID    int `json:"id"`
			Score int `json:"score"`
		}
		type feedCursor struct {
			Score int `json:"s"`
			ID    int `json:"id"`
		}

		fetchPage := func(cursor string, limit int) pagination.CursorPage[row] {
			var where pagination.WhereClause
			if cursor != "" {
				c, decErr := pagination.DecodeCursor[feedCursor](cursor)
				require.NoError(t, decErr)
				where, err = pagination.KeysetWhere("score", "id", true, c.Score, c.ID)
				require.NoError(t, err)
			}

			query := `SELECT id, score FROM feed ` + where.Clause() + ` ORDER BY score DESC, id DESC LIMIT ?`
			args := append(where.Args, limit+1)
			rows, qErr := database.QueryContext(ctx, query, args...)
			require.NoError(t, qErr)
			defer func() { _ = rows.Close() }()

			var items []row
			for rows.Next() {
				var r row
				require.NoError(t, rows.Scan(&r.ID, &r.Score))
				items = append(items, r)
			}
			require.NoError(t, rows.Err())

			page, pErr := pagination.NewCursorPage(items, limit, func(last row) (string, error) {
				return pagination.EncodeCursor(feedCursor{Score: last.Score, ID: last.ID})
			})
			require.NoError(t, pErr)
			return page
		}

		p1 := fetchPage("", 2)
		assert.Equal(t, []row{{ID: 5, Score: 3}, {ID: 4, Score: 2}}, p1.Items)
		assert.True(t, p1.HasMore)
		assert.NotEmpty(t, p1.NextCursor)

		p2 := fetchPage(p1.NextCursor, 2)
		assert.Equal(t, []row{{ID: 3, Score: 2}, {ID: 2, Score: 1}}, p2.Items)
		assert.True(t, p2.HasMore)

		p3 := fetchPage(p2.NextCursor, 2)
		assert.Equal(t, []row{{ID: 1, Score: 1}}, p3.Items)
		assert.False(t, p3.HasMore)
		assert.Empty(t, p3.NextCursor)
	})
}

func TestSortSpec_AllowlistAndSQLInjectionDefense(t *testing.T) {
	t.Parallel()

	spec, err := pagination.NewSortSpec(map[string]string{
		"created_at": "p.created_at",
		"title":      "p.title",
	}, "-created_at")
	require.NoError(t, err)

	// Default order applied when empty.
	order, err := spec.OrderBy("")
	require.NoError(t, err)
	assert.Equal(t, "ORDER BY p.created_at DESC", order)

	// Supports both -field and field:dir syntax.
	order, err = spec.OrderBy("title:asc,-created_at")
	require.NoError(t, err)
	assert.Equal(t, "ORDER BY p.title ASC, p.created_at DESC", order)

	// SQL injection payloads MUST be rejected cleanly with FieldErrors.
	sqliInputs := []string{
		"title; DROP TABLE posts--",
		"created_at DESC; SELECT 1",
		"1,(SELECT CASE WHEN (1=1) THEN id ELSE title END)",
		"nonexistent",
		"title:sideways",
	}
	for _, payload := range sqliInputs {
		_, err := spec.OrderBy(payload)
		var fe *api.FieldErrors
		require.ErrorAs(t, err, &fe, "payload %q must be rejected", payload)
		assert.Contains(t, fe.Map(), "sort")
	}

	// Defense-in-depth rejects invalid developer-supplied column names too.
	_, err = pagination.NewSortSpec(map[string]string{"bad": "id; DROP TABLE users"})
	require.ErrorIs(t, err, pagination.ErrInvalidColumn)
}

func TestFilterSpec_AllowlistTypingAndLikeEscaping(t *testing.T) {
	t.Parallel()

	spec, err := pagination.NewFilterSpec(map[string]pagination.FilterField{
		"status": {
			Column:    "p.status",
			Type:      pagination.TypeString,
			Operators: []pagination.Operator{pagination.OpEq, pagination.OpIn},
		},
		"score": {
			Column:    "p.score",
			Type:      pagination.TypeInt,
			Operators: []pagination.Operator{pagination.OpEq, pagination.OpGte, pagination.OpLte},
		},
		"title": {
			Column:    "p.title",
			Type:      pagination.TypeString,
			Operators: []pagination.Operator{pagination.OpContains, pagination.OpPrefix},
		},
		"published": {
			Column:    "p.published",
			Type:      pagination.TypeBool,
			Operators: []pagination.Operator{pagination.OpEq},
		},
	})
	require.NoError(t, err)

	t.Run("builds deterministic parameterized WHERE clause with LIKE escaping", func(t *testing.T) {
		t.Parallel()
		q := url.Values{
			"page":            {"2"},
			"sort":            {"-score"},
			"status__in":      {"open,pending"},
			"score__gte":      {"10"},
			"title__contains": {`100%_real\match`},
			"published":       {"true"},
		}
		where, err := spec.ParseQuery(q, pagination.WithStrictFilterKeys())
		require.NoError(t, err)

		assert.Equal(t,
			`WHERE p.published = ? AND p.score >= ? AND p.status IN (?, ?) AND p.title LIKE ? ESCAPE '\'`,
			where.Clause(),
		)
		assert.Equal(t, []any{
			true,
			int64(10),
			"open", "pending",
			`%100\%\_real\\match%`,
		}, where.Args)
	})

	t.Run("rejects unknown fields, disallowed operators, invalid types, and SQLi", func(t *testing.T) {
		t.Parallel()
		_, err := spec.ParseQuery(url.Values{
			"1=1 OR status": {"open"},
		}, pagination.WithStrictFilterKeys())
		var fe *api.FieldErrors
		require.ErrorAs(t, err, &fe)

		// Disallowed operator on status (gt not permitted).
		_, err = spec.ParseQuery(url.Values{"status__gt": {"a"}})
		require.ErrorAs(t, err, &fe)

		// Invalid int value rejected before touching DB.
		_, err = spec.ParseQuery(url.Values{"score__gte": {"1 OR 1=1"}})
		require.ErrorAs(t, err, &fe)
	})

	t.Run("LIKE escaping prevents wildcard matching on live SQLite", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		database, err := db.OpenMemory(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = database.Close() })

		_, err = database.ExecContext(ctx, `CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT NOT NULL)`)
		require.NoError(t, err)
		_, err = database.ExecContext(ctx, `INSERT INTO docs (id, title) VALUES (1, '100% pure'), (2, '1000 pure')`)
		require.NoError(t, err)

		docSpec, err := pagination.NewFilterSpec(map[string]pagination.FilterField{
			"title": {Column: "title", Type: pagination.TypeString, Operators: []pagination.Operator{pagination.OpContains}},
		})
		require.NoError(t, err)

		where, err := docSpec.ParseQuery(url.Values{"title__contains": {"100%"}})
		require.NoError(t, err)

		var matched int
		require.NoError(t, database.QueryRowContext(ctx, `SELECT COUNT(*) FROM docs `+where.Clause(), where.Args...).Scan(&matched))
		assert.Equal(t, 1, matched, "literal percent must not act as SQL wildcard")
	})
}
