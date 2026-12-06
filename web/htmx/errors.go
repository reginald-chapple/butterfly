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

package htmx

import (
	"errors"
	"maps"
	"net/http"
	"slices"

	"butterfly/api"
)

// FormErrors adapts Butterfly's RFC 9457 *api.Problem payload into a
// template-friendly view model for rendering top-level alerts and field-level
// validation errors inside server-rendered HTML/HTMX forms.
type FormErrors struct {
	Detail string
	Status int
	Fields map[string][]string
}

// HasErrors reports whether any top-level detail or field-level error is present.
func (f FormErrors) HasErrors() bool {
	return f.Detail != "" || len(f.Fields) > 0
}

// HasField reports whether the named form field has at least one validation error.
func (f FormErrors) HasField(name string) bool {
	return len(f.Fields[name]) > 0
}

// Field returns all validation error messages for the named form field.
func (f FormErrors) Field(name string) []string {
	return f.Fields[name]
}

// First returns the first validation error message for the named form field, or "".
func (f FormErrors) First(name string) string {
	errs := f.Fields[name]
	if len(errs) == 0 {
		return ""
	}
	return errs[0]
}

// ExtractFormErrors maps err into a safe FormErrors value suitable for HTML rendering.
// When err wraps an *api.Problem, its public Detail, Status, and Errors map are copied.
// Non-Problem errors never leak internal messages to browser HTML.
func ExtractFormErrors(err error) FormErrors {
	if err == nil {
		return FormErrors{}
	}
	var prob *api.Problem
	if errors.As(err, &prob) && prob != nil {
		var fields map[string][]string
		if len(prob.Errors) > 0 {
			fields = make(map[string][]string, len(prob.Errors))
			for k, v := range prob.Errors {
				fields[k] = slices.Clone(v)
			}
		}
		detail := prob.Detail
		if detail == "" && len(fields) == 0 {
			detail = prob.Title
		}
		status := prob.Status
		if status == 0 {
			status = http.StatusUnprocessableEntity
		}
		return FormErrors{
			Detail: detail,
			Status: status,
			Fields: fields,
		}
	}
	return FormErrors{
		Detail: "An unexpected error occurred. Please try again.",
		Status: http.StatusInternalServerError,
	}
}

// Clone returns a deep copy of f so callers can safely mutate field errors per render.
func (f FormErrors) Clone() FormErrors {
	out := FormErrors{
		Detail: f.Detail,
		Status: f.Status,
	}
	if len(f.Fields) > 0 {
		out.Fields = make(map[string][]string, len(f.Fields))
		for k, v := range maps.All(f.Fields) {
			out.Fields[k] = slices.Clone(v)
		}
	}
	return out
}

// ValidationStatus returns the HTTP status code to emit when re-rendering a
// form fragment after an error. Validation Problems (400/422 or any Problem
// with field errors) return 422 Unprocessable Entity so butterfly-htmx.js swaps
// the updated form fragment cleanly.
func ValidationStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var prob *api.Problem
	if errors.As(err, &prob) && prob != nil {
		if len(prob.Errors) > 0 || prob.Status == http.StatusBadRequest || prob.Status == http.StatusUnprocessableEntity {
			return http.StatusUnprocessableEntity
		}
		if prob.Status >= 400 && prob.Status < 600 {
			return prob.Status
		}
	}
	return http.StatusInternalServerError
}
