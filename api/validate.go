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

package api

import (
	"fmt"
	"net/mail"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// Validator may be implemented by request structs to run custom domain validation
// after automatic struct-tag validation succeeds.
type Validator interface {
	Validate() error
}

// FieldErrors accumulates field-level and non-field validation errors
// (mirroring Django's ValidationError error_dict).
type FieldErrors struct {
	fields map[string][]string
}

// NewFieldErrors creates an empty FieldErrors accumulator.
func NewFieldErrors() *FieldErrors {
	return &FieldErrors{
		fields: make(map[string][]string),
	}
}

// Add appends a validation error message for field (use "non_field_errors" for
// cross-field or object-level issues).
func (f *FieldErrors) Add(field, message string) {
	if f.fields == nil {
		f.fields = make(map[string][]string)
	}
	if field == "" {
		field = "non_field_errors"
	}
	f.fields[field] = append(f.fields[field], message)
}

// HasErrors reports whether any field errors were recorded.
func (f *FieldErrors) HasErrors() bool {
	return f != nil && len(f.fields) > 0
}

// Map returns a copy of the field error map.
func (f *FieldErrors) Map() map[string][]string {
	if f == nil || len(f.fields) == 0 {
		return nil
	}
	out := make(map[string][]string, len(f.fields))
	for k, v := range f.fields {
		out[k] = slices.Clone(v)
	}
	return out
}

// Error implements the error interface.
func (f *FieldErrors) Error() string {
	if !f.HasErrors() {
		return "validation failed"
	}
	return fmt.Sprintf("validation failed on %d field(s)", len(f.fields))
}

// ToProblem converts f into a 422 RFC 9457 Problem payload.
func (f *FieldErrors) ToProblem() *Problem {
	return UnprocessableEntity("one or more fields failed validation", f.Map())
}

// Err returns f as an error if HasErrors is true, or nil otherwise.
func (f *FieldErrors) Err() error {
	if !f.HasErrors() {
		return nil
	}
	return f
}

// ValidateStruct evaluates built-in `validate:"..."` tags on a struct value
// (supporting required, min, max, email, oneof) and then invokes Validator.Validate
// if implemented.
func ValidateStruct(v any) error {
	if v == nil {
		return nil
	}

	errs := NewFieldErrors()
	rv := reflect.ValueOf(v)
	validateValue(rv, "", errs)

	if errs.HasErrors() {
		return errs
	}

	if validator, ok := v.(Validator); ok {
		return validator.Validate()
	}
	// Check pointer receiver when v was passed by value.
	if rv.Kind() == reflect.Struct {
		ptr := reflect.New(rv.Type())
		ptr.Elem().Set(rv)
		if validator, ok := ptr.Interface().(Validator); ok {
			return validator.Validate()
		}
	}
	return nil
}

func validateValue(rv reflect.Value, prefix string, errs *FieldErrors) {
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return
	}

	rt := rv.Type()
	for i := range rt.NumField() {
		sf := rt.Field(i)
		if !sf.IsExported() {
			continue
		}
		fv := rv.Field(i)
		fieldName := externalFieldName(sf)
		fullName := fieldName
		if prefix != "" && !sf.Anonymous {
			fullName = prefix + "." + fieldName
		} else if prefix != "" {
			fullName = prefix
		}

		tag := sf.Tag.Get("validate")
		if tag != "" {
			applyRules(fullName, fv, tag, errs)
		}

		// Recurse into nested structs (excluding standard value types like time.Time).
		elem := fv
		for elem.Kind() == reflect.Pointer && !elem.IsNil() {
			elem = elem.Elem()
		}
		if elem.Kind() == reflect.Struct && elem.Type().PkgPath() != "time" {
			validateValue(elem, fullName, errs)
		}
	}
}

func externalFieldName(sf reflect.StructField) string {
	for _, tagKey := range []string{"json", "query", "path", "header"} {
		if raw := sf.Tag.Get(tagKey); raw != "" {
			name, _, _ := strings.Cut(raw, ",")
			if name != "" && name != "-" {
				return name
			}
		}
	}
	return strings.ToLower(sf.Name)
}

func applyRules(field string, fv reflect.Value, tag string, errs *FieldErrors) {
	rules := strings.Split(tag, ",")
	for _, rawRule := range rules {
		rule := strings.TrimSpace(rawRule)
		if rule == "" {
			continue
		}
		key, arg, _ := strings.Cut(rule, "=")
		switch key {
		case "required":
			if isEmptyValue(fv) {
				errs.Add(field, "this field is required")
				return // skip further rules on missing required field
			}
		case "min":
			if isEmptyValue(fv) {
				continue
			}
			checkMin(field, fv, arg, errs)
		case "max":
			if isEmptyValue(fv) {
				continue
			}
			checkMax(field, fv, arg, errs)
		case "email":
			if isEmptyValue(fv) {
				continue
			}
			s, ok := derefString(fv)
			if !ok || !isValidEmail(s) {
				errs.Add(field, "must be a valid email address")
			}
		case "oneof":
			if isEmptyValue(fv) {
				continue
			}
			allowed := strings.Fields(arg)
			s, ok := derefString(fv)
			if !ok || !slices.Contains(allowed, s) {
				errs.Add(field, fmt.Sprintf("must be one of: %s", strings.Join(allowed, ", ")))
			}
		}
	}
}

func isEmptyValue(fv reflect.Value) bool {
	switch fv.Kind() {
	case reflect.Pointer, reflect.Interface:
		return fv.IsNil()
	case reflect.String:
		return strings.TrimSpace(fv.String()) == ""
	case reflect.Slice, reflect.Map, reflect.Array:
		return fv.Len() == 0
	default:
		return fv.IsZero()
	}
}

func derefString(fv reflect.Value) (string, bool) {
	for fv.Kind() == reflect.Pointer {
		if fv.IsNil() {
			return "", false
		}
		fv = fv.Elem()
	}
	if fv.Kind() != reflect.String {
		return "", false
	}
	return fv.String(), true
}

func isValidEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return false
	}
	local, domain, ok := strings.Cut(addr.Address, "@")
	return ok && local != "" && strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
}

func checkMin(field string, fv reflect.Value, arg string, errs *FieldErrors) {
	for fv.Kind() == reflect.Pointer {
		if fv.IsNil() {
			return
		}
		fv = fv.Elem()
	}
	switch fv.Kind() {
	case reflect.String:
		n, err := strconv.Atoi(arg)
		if err == nil && len([]rune(fv.String())) < n {
			errs.Add(field, fmt.Sprintf("must be at least %d characters", n))
		}
	case reflect.Slice, reflect.Array, reflect.Map:
		n, err := strconv.Atoi(arg)
		if err == nil && fv.Len() < n {
			errs.Add(field, fmt.Sprintf("must contain at least %d item(s)", n))
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(arg, 10, 64)
		if err == nil && fv.Int() < n {
			errs.Add(field, fmt.Sprintf("must be at least %d", n))
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(arg, 10, 64)
		if err == nil && fv.Uint() < n {
			errs.Add(field, fmt.Sprintf("must be at least %d", n))
		}
	case reflect.Float32, reflect.Float64:
		n, err := strconv.ParseFloat(arg, 64)
		if err == nil && fv.Float() < n {
			errs.Add(field, fmt.Sprintf("must be at least %s", arg))
		}
	}
}

func checkMax(field string, fv reflect.Value, arg string, errs *FieldErrors) {
	for fv.Kind() == reflect.Pointer {
		if fv.IsNil() {
			return
		}
		fv = fv.Elem()
	}
	switch fv.Kind() {
	case reflect.String:
		n, err := strconv.Atoi(arg)
		if err == nil && len([]rune(fv.String())) > n {
			errs.Add(field, fmt.Sprintf("must be at most %d characters", n))
		}
	case reflect.Slice, reflect.Array, reflect.Map:
		n, err := strconv.Atoi(arg)
		if err == nil && fv.Len() > n {
			errs.Add(field, fmt.Sprintf("must contain at most %d item(s)", n))
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(arg, 10, 64)
		if err == nil && fv.Int() > n {
			errs.Add(field, fmt.Sprintf("must be at most %d", n))
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(arg, 10, 64)
		if err == nil && fv.Uint() > n {
			errs.Add(field, fmt.Sprintf("must be at most %d", n))
		}
	case reflect.Float32, reflect.Float64:
		n, err := strconv.ParseFloat(arg, 64)
		if err == nil && fv.Float() > n {
			errs.Add(field, fmt.Sprintf("must be at most %s", arg))
		}
	}
}
