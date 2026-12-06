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

package pagination

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"butterfly/api"
)

// MaxCursorBytes caps raw encoded cursor length to prevent memory abuse.
const MaxCursorBytes = 2048

// ErrInvalidCursor is returned when a pagination cursor cannot be decoded.
var ErrInvalidCursor = errors.New("invalid pagination cursor")

// CursorParams can be embedded directly in typed api request structs to decode
// standard ?cursor=<opaque>&limit=20 query parameters for mobile infinite scroll.
type CursorParams struct {
	Cursor string `query:"cursor"`
	Limit  int    `query:"limit"`
}

// Resolve validates and normalizes CursorParams, returning the effective page
// limit (bounded to maxLimit) and fetchLimit (limit + 1 for lookahead detection).
func (p CursorParams) Resolve(defaultLimit, maxLimit int) (limit, fetchLimit int, err error) {
	if defaultLimit <= 0 {
		defaultLimit = DefaultPageSize
	}
	if maxLimit <= 0 {
		maxLimit = DefaultMaxPageSize
	}
	if defaultLimit > maxLimit {
		defaultLimit = maxLimit
	}

	fe := api.NewFieldErrors()
	if p.Limit < 0 {
		fe.Add("limit", "must be greater than or equal to 1")
	}
	if len(p.Cursor) > MaxCursorBytes {
		fe.Add("cursor", "cursor exceeds maximum length")
	}
	if fe.HasErrors() {
		return 0, 0, fe
	}

	limit = p.Limit
	if limit == 0 {
		limit = defaultLimit
	} else if limit > maxLimit {
		limit = maxLimit
	}
	return limit, limit + 1, nil
}

// KeysetCursor is a compact, standard cursor payload for deterministic
// two-column (sort_column, id) keyset pagination.
type KeysetCursor struct {
	Value string `json:"v"`
	ID    string `json:"id"`
}

// EncodeCursor marshals payload as JSON and encodes it as an opaque URL-safe
// unpadded base64 token.
func EncodeCursor[T any](payload T) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshaling cursor payload: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	if len(token) > MaxCursorBytes {
		return "", fmt.Errorf("%w: encoded cursor exceeds %d bytes", ErrInvalidCursor, MaxCursorBytes)
	}
	return token, nil
}

// DecodeCursor decodes an opaque base64 cursor token back into T, strictly
// rejecting malformed base64, unknown JSON fields, or trailing bytes.
func DecodeCursor[T any](token string) (T, error) {
	var zero T
	token = strings.TrimSpace(token)
	if token == "" {
		return zero, fmt.Errorf("%w: empty cursor", ErrInvalidCursor)
	}
	if len(token) > MaxCursorBytes {
		return zero, fmt.Errorf("%w: cursor too long", ErrInvalidCursor)
	}

	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return zero, fmt.Errorf("%w: malformed base64", ErrInvalidCursor)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var out T
	if err := dec.Decode(&out); err != nil {
		return zero, fmt.Errorf("%w: malformed payload", ErrInvalidCursor)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return zero, fmt.Errorf("%w: unexpected trailing data", ErrInvalidCursor)
	}
	return out, nil
}

// CursorProblem converts an ErrInvalidCursor error into an RFC 9457 422
// validation error bound to the "cursor" query field.
func CursorProblem(err error) error {
	if err == nil {
		return nil
	}
	fe := api.NewFieldErrors()
	fe.Add("cursor", "invalid or corrupted pagination cursor")
	return fe
}

// KeysetWhere builds a dialect-portable parameterized SQL predicate for keyset
// pagination on (sortCol, idCol). Both column names are validated against the
// strict SQL identifier allowlist pattern.
func KeysetWhere(sortCol, idCol string, desc bool, sortVal, idVal any) (WhereClause, error) {
	if !isSafeSQLIdentifier(sortCol) {
		return WhereClause{}, fmt.Errorf("%w: %q", ErrInvalidColumn, sortCol)
	}
	if !isSafeSQLIdentifier(idCol) {
		return WhereClause{}, fmt.Errorf("%w: %q", ErrInvalidColumn, idCol)
	}
	op := ">"
	if desc {
		op = "<"
	}
	if sortCol == idCol {
		return WhereClause{
			SQL:  fmt.Sprintf("%s %s ?", idCol, op),
			Args: []any{idVal},
		}, nil
	}
	return WhereClause{
		SQL:  fmt.Sprintf("(%s %s ? OR (%s = ? AND %s %s ?))", sortCol, op, sortCol, idCol, op),
		Args: []any{sortVal, sortVal, idVal},
	}, nil
}

// CursorPage is Butterfly's standardized JSON envelope for cursor-paginated
// collections (ideal for Flutter infinite scroll feeds).
type CursorPage[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
	PrevCursor string `json:"prev_cursor,omitempty"`
	HasMore    bool   `json:"has_more"`
	Limit      int    `json:"limit"`
}

// NewCursorPage builds a CursorPage from a lookahead query of up to limit+1
// rows. If len(items) > limit, Items is trimmed to limit, HasMore is true, and
// NextCursor is produced by encodeCursor(items[limit-1]).
func NewCursorPage[T any](items []T, limit int, encodeCursor func(T) (string, error)) (CursorPage[T], error) {
	if limit < 1 {
		limit = DefaultPageSize
	}
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	if items == nil {
		items = []T{}
	}

	var nextCursor string
	if hasMore && len(items) > 0 && encodeCursor != nil {
		tok, err := encodeCursor(items[len(items)-1])
		if err != nil {
			return CursorPage[T]{}, err
		}
		nextCursor = tok
	}

	return CursorPage[T]{
		Items:      items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
		Limit:      limit,
	}, nil
}
