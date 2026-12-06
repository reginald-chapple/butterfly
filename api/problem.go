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

// Package api provides Butterfly's headless HTTP router, generic typed handlers,
// request decoding/validation, RFC 9457 Problem Details errors, and route metadata
// for OpenAPI 3.1 generation.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"butterfly/log"
)

// ContentTypeProblemJSON is the RFC 9457 media type for HTTP Problem Details.
const ContentTypeProblemJSON = "application/problem+json; charset=utf-8"

// ContentTypeJSON is the standard JSON media type for API responses.
const ContentTypeJSON = "application/json; charset=utf-8"

type requestIDContextKey struct{}

// WithRequestID stores a request ID in ctx so API problem responses can include it.
func WithRequestID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, requestIDContextKey{}, id)
}

// RequestIDFromContext retrieves the request ID from ctx, if present.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return id
}

// Problem represents an RFC 9457 HTTP Problem Details payload with optional
// field-level validation errors designed for Flutter and Angular form binding.
type Problem struct {
	Type      string              `json:"type"`
	Title     string              `json:"title"`
	Status    int                 `json:"status"`
	Detail    string              `json:"detail,omitempty"`
	Instance  string              `json:"instance,omitempty"`
	RequestID string              `json:"request_id,omitempty"`
	Errors    map[string][]string `json:"errors,omitempty"`

	// cause holds an optional internal error for server-side logging only;
	// it is never serialized to clients.
	cause error
}

// Error implements the error interface.
func (p *Problem) Error() string {
	if p == nil {
		return "<nil>"
	}
	if p.Detail != "" {
		return fmt.Sprintf("http %d %s: %s", p.Status, p.Title, p.Detail)
	}
	return fmt.Sprintf("http %d %s", p.Status, p.Title)
}

// Unwrap exposes any underlying internal cause for errors.Is/errors.As.
func (p *Problem) Unwrap() error {
	if p == nil {
		return nil
	}
	return p.cause
}

// WithCause attaches an internal error for server-side logging without exposing it to clients.
func (p *Problem) WithCause(err error) *Problem {
	cp := *p
	cp.cause = err
	return &cp
}

// WithType sets a custom RFC 9457 problem type URI.
func (p *Problem) WithType(typeURI string) *Problem {
	cp := *p
	cp.Type = typeURI
	return &cp
}

// NewProblem constructs a Problem with sensible defaults for status and title.
func NewProblem(status int, detail string) *Problem {
	title := http.StatusText(status)
	if title == "" {
		title = "Error"
	}
	return &Problem{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: detail,
	}
}

// BadRequest creates a 400 Bad Request Problem.
func BadRequest(detail string) *Problem {
	return NewProblem(http.StatusBadRequest, detail)
}

// Unauthorized creates a 401 Unauthorized Problem.
func Unauthorized(detail string) *Problem {
	return NewProblem(http.StatusUnauthorized, detail)
}

// Forbidden creates a 403 Forbidden Problem.
func Forbidden(detail string) *Problem {
	return NewProblem(http.StatusForbidden, detail)
}

// NotFound creates a 404 Not Found Problem.
func NotFound(detail string) *Problem {
	return NewProblem(http.StatusNotFound, detail)
}

// MethodNotAllowed creates a 405 Method Not Allowed Problem.
func MethodNotAllowed(detail string) *Problem {
	return NewProblem(http.StatusMethodNotAllowed, detail)
}

// Conflict creates a 409 Conflict Problem.
func Conflict(detail string) *Problem {
	return NewProblem(http.StatusConflict, detail)
}

// RequestEntityTooLarge creates a 413 Request Entity Too Large Problem.
func RequestEntityTooLarge(detail string) *Problem {
	return NewProblem(http.StatusRequestEntityTooLarge, detail)
}

// UnsupportedMediaType creates a 415 Unsupported Media Type Problem.
func UnsupportedMediaType(detail string) *Problem {
	return NewProblem(http.StatusUnsupportedMediaType, detail)
}

// UnprocessableEntity creates a 422 Unprocessable Entity Problem with field errors.
func UnprocessableEntity(detail string, fieldErrors map[string][]string) *Problem {
	p := NewProblem(http.StatusUnprocessableEntity, detail)
	p.Type = "https://butterfly.dev/problems/validation-error"
	p.Title = "Validation Error"
	if len(fieldErrors) > 0 {
		p.Errors = fieldErrors
	}
	return p
}

// TooManyRequests creates a 429 Too Many Requests Problem.
func TooManyRequests(detail string) *Problem {
	return NewProblem(http.StatusTooManyRequests, detail)
}

// InternalServerError creates a safe 500 Internal Server Error Problem.
func InternalServerError() *Problem {
	return NewProblem(http.StatusInternalServerError, "an unexpected internal error occurred")
}

// WriteProblem serializes p as RFC 9457 application/problem+json.
func WriteProblem(w http.ResponseWriter, r *http.Request, p *Problem) {
	if p == nil {
		p = InternalServerError()
	}

	out := *p
	if out.Type == "" {
		out.Type = "about:blank"
	}
	if out.Status == 0 {
		out.Status = http.StatusInternalServerError
	}
	if out.Title == "" {
		out.Title = http.StatusText(out.Status)
	}
	if r != nil {
		if out.Instance == "" {
			out.Instance = r.URL.Path
		}
		if out.RequestID == "" {
			out.RequestID = RequestIDFromContext(r.Context())
		}
	}

	body, err := json.Marshal(out)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", ContentTypeProblemJSON)
	w.WriteHeader(out.Status)
	_, _ = w.Write(body)
}

// WriteError maps an arbitrary error into an RFC 9457 Problem response.
// *Problem and *FieldErrors are returned directly; all other errors are logged
// on the server and translated to a safe 500 Internal Server Error so internal
// details never leak to clients.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		return
	}

	if fieldErrs, ok := errors.AsType[*FieldErrors](err); ok {
		WriteProblem(w, r, fieldErrs.ToProblem())
		return
	}

	if prob, ok := errors.AsType[*Problem](err); ok {
		if prob.Status >= http.StatusInternalServerError && r != nil {
			log.FromContext(r.Context()).Error("api server problem",
				slog.Int("status", prob.Status),
				slog.String("title", prob.Title),
				slog.Any("cause", prob.cause),
			)
		}
		WriteProblem(w, r, prob)
		return
	}

	if maxBytesErr, ok := errors.AsType[*http.MaxBytesError](err); ok {
		WriteProblem(w, r, RequestEntityTooLarge(
			fmt.Sprintf("request body exceeds maximum allowed size of %d bytes", maxBytesErr.Limit),
		))
		return
	}

	if r != nil {
		log.FromContext(r.Context()).Error("unhandled api error",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Any("error", err),
		)
	}
	WriteProblem(w, r, InternalServerError())
}
