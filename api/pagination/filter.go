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
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"butterfly/api"
)

// Sentinel errors returned when constructing or evaluating sort/filter specs.
var (
	ErrInvalidColumn    = errors.New("invalid SQL column identifier")
	ErrInvalidSortField = errors.New("invalid sort field")
	ErrInvalidFilter    = errors.New("invalid filter")
)

var safeSQLIdentRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$`)

func isSafeSQLIdentifier(col string) bool {
	return safeSQLIdentRe.MatchString(col)
}

// SortDirection specifies ascending or descending order.
type SortDirection string

const (
	SortAsc  SortDirection = "ASC"
	SortDesc SortDirection = "DESC"
)

// SortTerm pairs a validated API field name with its trusted SQL column and direction.
type SortTerm struct {
	Field     string
	Column    string
	Direction SortDirection
}

// SortSpec enforces strict allowlist-only ORDER BY generation.
type SortSpec struct {
	allowed      map[string]string
	defaultTerms []SortTerm
}

// NewSortSpec builds a SortSpec mapping API field names to trusted SQL column
// identifiers (e.g. "created_at" -> "posts.created_at"). Every mapped SQL
// column is validated against safeSQLIdentRe as defense-in-depth.
func NewSortSpec(allowed map[string]string, defaultOrder ...string) (*SortSpec, error) {
	clean := make(map[string]string, len(allowed))
	for field, col := range allowed {
		field = strings.TrimSpace(field)
		col = strings.TrimSpace(col)
		if field == "" || !isSafeSQLIdentifier(col) {
			return nil, fmt.Errorf("%w: field %q -> column %q", ErrInvalidColumn, field, col)
		}
		clean[field] = col
	}

	spec := &SortSpec{allowed: clean}
	if len(defaultOrder) > 0 {
		terms, err := spec.Parse(strings.Join(defaultOrder, ","))
		if err != nil {
			return nil, fmt.Errorf("invalid default sort: %w", err)
		}
		spec.defaultTerms = terms
	}
	return spec, nil
}

// Parse parses a comma-separated sort expression such as "-created_at,title" or
// "created_at:desc,title:asc" against the allowlist. Unknown fields return
// *api.FieldErrors bound to "sort".
func (s *SortSpec) Parse(raw string) ([]SortTerm, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return slices.Clone(s.defaultTerms), nil
	}

	fe := api.NewFieldErrors()
	var terms []SortTerm
	seen := make(map[string]struct{})

	for part := range strings.SplitSeq(trimmed, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			fe.Add("sort", "empty sort term is not allowed")
			continue
		}

		dir := SortAsc
		field := token

		if strings.HasPrefix(token, "-") {
			dir = SortDesc
			field = token[1:]
		} else if strings.HasPrefix(token, "+") {
			field = token[1:]
		} else if name, rawDir, hasColon := strings.Cut(token, ":"); hasColon {
			field = name
			switch strings.ToLower(strings.TrimSpace(rawDir)) {
			case "asc":
				dir = SortAsc
			case "desc":
				dir = SortDesc
			default:
				fe.Add("sort", fmt.Sprintf("invalid sort direction %q for field %q (use asc or desc)", rawDir, field))
				continue
			}
		}

		col, ok := s.allowed[field]
		if !ok {
			fe.Add("sort", fmt.Sprintf("unsupported sort field %q", field))
			continue
		}
		if _, dup := seen[field]; dup {
			continue
		}
		seen[field] = struct{}{}
		terms = append(terms, SortTerm{
			Field:     field,
			Column:    col,
			Direction: dir,
		})
	}

	if fe.HasErrors() {
		return nil, fe
	}
	return terms, nil
}

// OrderBy returns a safe SQL "ORDER BY ..." clause (or "" if empty) built
// exclusively from allowlisted column identifiers.
func (s *SortSpec) OrderBy(raw string) (string, error) {
	terms, err := s.Parse(raw)
	if err != nil {
		return "", err
	}
	if len(terms) == 0 {
		return "", nil
	}

	parts := make([]string, len(terms))
	for i, t := range terms {
		parts[i] = t.Column + " " + string(t.Direction)
	}
	return "ORDER BY " + strings.Join(parts, ", "), nil
}

// FieldType controls how raw query parameter strings are parsed into typed SQL arguments.
type FieldType int

const (
	TypeString FieldType = iota
	TypeInt
	TypeFloat
	TypeBool
	TypeTime
)

// Operator defines an allowed SQL comparison operator for a filterable field.
type Operator string

const (
	OpEq       Operator = "eq"
	OpNeq      Operator = "neq"
	OpGt       Operator = "gt"
	OpGte      Operator = "gte"
	OpLt       Operator = "lt"
	OpLte      Operator = "lte"
	OpContains Operator = "contains"
	OpPrefix   Operator = "prefix"
	OpIn       Operator = "in"
)

// FilterField defines an allowlisted filterable API field, its trusted SQL
// column, value type, and permitted comparison operators.
type FilterField struct {
	Column    string
	Type      FieldType
	Operators []Operator
}

// Filter represents a single parsed filter predicate.
type Filter struct {
	Field    string
	Operator Operator
	Values   []string
}

// WhereClause holds a parameterized SQL predicate (using "?" placeholders)
// and its corresponding ordered bound arguments.
type WhereClause struct {
	SQL  string
	Args []any
}

// IsEmpty reports whether w contains no predicates.
func (w WhereClause) IsEmpty() bool {
	return strings.TrimSpace(w.SQL) == ""
}

// Clause returns "WHERE <SQL>" when non-empty, or "" when empty.
func (w WhereClause) Clause() string {
	if w.IsEmpty() {
		return ""
	}
	return "WHERE " + w.SQL
}

// And combines w with other using logical AND, returning a new WhereClause.
func (w WhereClause) And(other WhereClause) WhereClause {
	if w.IsEmpty() {
		return WhereClause{SQL: other.SQL, Args: slices.Clone(other.Args)}
	}
	if other.IsEmpty() {
		return WhereClause{SQL: w.SQL, Args: slices.Clone(w.Args)}
	}
	args := make([]any, 0, len(w.Args)+len(other.Args))
	args = append(args, w.Args...)
	args = append(args, other.Args...)
	return WhereClause{
		SQL:  "(" + w.SQL + ") AND (" + other.SQL + ")",
		Args: args,
	}
}

// FilterSpec enforces strict allowlist-only WHERE clause generation.
type FilterSpec struct {
	fields map[string]filterFieldRule
}

type filterFieldRule struct {
	column    string
	fieldType FieldType
	ops       map[Operator]struct{}
}

// NewFilterSpec constructs a FilterSpec from a map of API field names to
// FilterField rules. Every mapped SQL column is validated upfront.
func NewFilterSpec(fields map[string]FilterField) (*FilterSpec, error) {
	rules := make(map[string]filterFieldRule, len(fields))
	for name, cfg := range fields {
		name = strings.TrimSpace(name)
		col := strings.TrimSpace(cfg.Column)
		if name == "" || !isSafeSQLIdentifier(col) {
			return nil, fmt.Errorf("%w: filter %q -> column %q", ErrInvalidColumn, name, col)
		}
		ops := make(map[Operator]struct{})
		if len(cfg.Operators) == 0 {
			ops[OpEq] = struct{}{}
		} else {
			for _, op := range cfg.Operators {
				ops[op] = struct{}{}
			}
		}
		rules[name] = filterFieldRule{
			column:    col,
			fieldType: cfg.Type,
			ops:       ops,
		}
	}
	return &FilterSpec{fields: rules}, nil
}

type parseFilterOptions struct {
	strictKeys bool
	ignoreKeys map[string]struct{}
}

// FilterParseOption customizes FilterSpec.ParseQuery.
type FilterParseOption func(*parseFilterOptions)

// WithStrictFilterKeys rejects unknown query parameters (other than standard
// pagination/sort keys and ignored keys) with *api.FieldErrors.
func WithStrictFilterKeys() FilterParseOption {
	return func(o *parseFilterOptions) {
		o.strictKeys = true
	}
}

// WithIgnoredQueryKeys marks additional query parameter names to skip during ParseQuery.
func WithIgnoredQueryKeys(keys ...string) FilterParseOption {
	return func(o *parseFilterOptions) {
		for _, k := range keys {
			o.ignoreKeys[k] = struct{}{}
		}
	}
}

var defaultIgnoredQueryKeys = map[string]struct{}{
	"page":      {},
	"page_size": {},
	"limit":     {},
	"cursor":    {},
	"sort":      {},
}

// ParseQuery parses Django-style query parameters (e.g. status=open,
// priority__gte=2, title__contains=bug, status__in=open,pending) into a safe,
// parameterized WhereClause.
func (s *FilterSpec) ParseQuery(values url.Values, opts ...FilterParseOption) (WhereClause, error) {
	o := parseFilterOptions{
		ignoreKeys: make(map[string]struct{}),
	}
	for k := range defaultIgnoredQueryKeys {
		o.ignoreKeys[k] = struct{}{}
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	fe := api.NewFieldErrors()
	var filters []Filter

	for _, rawKey := range keys {
		if _, ignored := o.ignoreKeys[rawKey]; ignored {
			continue
		}
		vals := values[rawKey]
		if len(vals) == 0 {
			continue
		}

		field, rawOp, hasOp := strings.Cut(rawKey, "__")
		op := OpEq
		if hasOp {
			op = Operator(strings.ToLower(rawOp))
		}

		if _, known := s.fields[field]; !known {
			if o.strictKeys {
				fe.Add(rawKey, fmt.Sprintf("unsupported filter field %q", field))
			}
			continue
		}

		filters = append(filters, Filter{
			Field:    field,
			Operator: op,
			Values:   vals,
		})
	}

	if fe.HasErrors() {
		return WhereClause{}, fe
	}
	return s.Build(filters...)
}

// Build validates filters against the allowlist and constructs a parameterized
// WhereClause with "?" placeholders and typed bound arguments.
func (s *FilterSpec) Build(filters ...Filter) (WhereClause, error) {
	if len(filters) == 0 {
		return WhereClause{}, nil
	}

	fe := api.NewFieldErrors()
	var clauses []string
	var args []any

	for _, f := range filters {
		rule, ok := s.fields[f.Field]
		if !ok {
			fe.Add(f.Field, fmt.Sprintf("unsupported filter field %q", f.Field))
			continue
		}
		op := f.Operator
		if op == "" {
			op = OpEq
		}
		if _, allowed := rule.ops[op]; !allowed {
			fe.Add(f.Field, fmt.Sprintf("operator %q is not allowed for field %q", op, f.Field))
			continue
		}
		if len(f.Values) == 0 {
			fe.Add(f.Field, "filter value must not be empty")
			continue
		}

		switch op {
		case OpEq, OpNeq, OpGt, OpGte, OpLt, OpLte:
			val, err := parseTypedValue(rule.fieldType, f.Values[0])
			if err != nil {
				fe.Add(f.Field, err.Error())
				continue
			}
			clauses = append(clauses, fmt.Sprintf("%s %s ?", rule.column, sqlOperator(op)))
			args = append(args, val)

		case OpContains, OpPrefix:
			if rule.fieldType != TypeString {
				fe.Add(f.Field, fmt.Sprintf("operator %q is only supported on string fields", op))
				continue
			}
			escaped := escapeLike(f.Values[0])
			pattern := escaped + "%"
			if op == OpContains {
				pattern = "%" + escaped + "%"
			}
			clauses = append(clauses, fmt.Sprintf(`%s LIKE ? ESCAPE '\'`, rule.column))
			args = append(args, pattern)

		case OpIn:
			var expanded []string
			for _, raw := range f.Values {
				for part := range strings.SplitSeq(raw, ",") {
					if trimmed := strings.TrimSpace(part); trimmed != "" {
						expanded = append(expanded, trimmed)
					}
				}
			}
			if len(expanded) == 0 {
				fe.Add(f.Field, "in filter requires at least one value")
				continue
			}
			placeholders := make([]string, 0, len(expanded))
			inArgs := make([]any, 0, len(expanded))
			valid := true
			for _, item := range expanded {
				val, err := parseTypedValue(rule.fieldType, item)
				if err != nil {
					fe.Add(f.Field, err.Error())
					valid = false
					break
				}
				placeholders = append(placeholders, "?")
				inArgs = append(inArgs, val)
			}
			if !valid {
				continue
			}
			clauses = append(clauses, fmt.Sprintf("%s IN (%s)", rule.column, strings.Join(placeholders, ", ")))
			args = append(args, inArgs...)

		default:
			fe.Add(f.Field, fmt.Sprintf("unknown operator %q", op))
		}
	}

	if fe.HasErrors() {
		return WhereClause{}, fe
	}
	return WhereClause{
		SQL:  strings.Join(clauses, " AND "),
		Args: args,
	}, nil
}

func sqlOperator(op Operator) string {
	switch op {
	case OpEq:
		return "="
	case OpNeq:
		return "!="
	case OpGt:
		return ">"
	case OpGte:
		return ">="
	case OpLt:
		return "<"
	case OpLte:
		return "<="
	default:
		return "="
	}
}

func parseTypedValue(ft FieldType, raw string) (any, error) {
	switch ft {
	case TypeString:
		return raw, nil
	case TypeInt:
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, errors.New("must be a valid integer")
		}
		return n, nil
	case TypeFloat:
		n, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil {
			return nil, errors.New("must be a valid number")
		}
		return n, nil
	case TypeBool:
		b, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return nil, errors.New("must be a boolean (true or false)")
		}
		return b, nil
	case TypeTime:
		ts, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
		if err != nil {
			return nil, errors.New("must be an RFC3339 timestamp")
		}
		return ts.UTC(), nil
	default:
		return raw, nil
	}
}

func escapeLike(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`%`, `\%`,
		`_`, `\_`,
	)
	return r.Replace(s)
}
