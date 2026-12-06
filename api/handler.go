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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"
)

// Empty is a convenience type for handlers with no request input or no response body.
type Empty struct{}

// HandlerFunc is Butterfly's generic typed endpoint signature.
type HandlerFunc[Req any, Resp any] func(ctx context.Context, req Req) (Resp, error)

// RouteOption customizes a registered route's metadata and HTTP behavior.
type RouteOption func(*RouteMeta)

// WithName assigns a unique reverse-lookup name to a route (e.g. "users.get").
func WithName(name string) RouteOption {
	return func(m *RouteMeta) {
		m.Name = strings.TrimSpace(name)
	}
}

// WithSummary sets the short OpenAPI summary for the route.
func WithSummary(summary string) RouteOption {
	return func(m *RouteMeta) {
		m.Summary = summary
	}
}

// WithDescription sets the detailed OpenAPI description for the route.
func WithDescription(desc string) RouteOption {
	return func(m *RouteMeta) {
		m.Description = desc
	}
}

// WithTags attaches OpenAPI grouping tags to the route.
func WithTags(tags ...string) RouteOption {
	return func(m *RouteMeta) {
		m.Tags = append(m.Tags, tags...)
	}
}

// WithStatus overrides the default HTTP success status code (default 200 OK, or 204 for Empty response).
func WithStatus(code int) RouteOption {
	return func(m *RouteMeta) {
		m.StatusCode = code
	}
}

// WithDeprecated marks the route as deprecated in OpenAPI metadata.
func WithDeprecated() RouteOption {
	return func(m *RouteMeta) {
		m.Deprecated = true
	}
}

// WithAllowUnknownFields opts a specific route out of strict unknown JSON field rejection.
func WithAllowUnknownFields() RouteOption {
	return func(m *RouteMeta) {
		m.AllowUnknownFields = true
	}
}

// WithExcludeOpenAPI excludes this route from generated OpenAPI 3.1 documents
// while keeping it active for serving and CLI route inspection.
func WithExcludeOpenAPI() RouteOption {
	return func(m *RouteMeta) {
		m.ExcludeOpenAPI = true
	}
}

// WithRouteMiddleware attaches middleware scoped exclusively to this route.
func WithRouteMiddleware(mws ...Middleware) RouteOption {
	return func(m *RouteMeta) {
		m.middleware = append(m.middleware, mws...)
	}
}

// Handle adapts a typed HandlerFunc[Req, Resp] into a standard http.Handler.
// It decodes path, query, header, and JSON body fields (rejecting unknown JSON
// fields by default to prevent mass-assignment), validates the request struct,
// invokes fn, and encodes the JSON response or RFC 9457 Problem error.
func Handle[Req any, Resp any](fn HandlerFunc[Req, Resp], opts ...RouteOption) http.Handler {
	meta := buildRouteMeta[Req, Resp]("", "", opts...)
	return wrapTypedHandler(fn, meta)
}

func buildRouteMeta[Req any, Resp any](method, pattern string, opts ...RouteOption) RouteMeta {
	reqType := reflect.TypeFor[Req]()
	respType := reflect.TypeFor[Resp]()

	defaultStatus := http.StatusOK
	if respType == reflect.TypeFor[Empty]() {
		defaultStatus = http.StatusNoContent
	}

	meta := RouteMeta{
		Method:       method,
		Pattern:      pattern,
		StatusCode:   defaultStatus,
		RequestType:  reqType,
		ResponseType: respType,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&meta)
		}
	}
	return meta
}

func wrapTypedHandler[Req any, Resp any](fn HandlerFunc[Req, Resp], meta RouteMeta) http.Handler {
	reqType := reflect.TypeFor[Req]()
	respIsEmpty := reflect.TypeFor[Resp]() == reflect.TypeFor[Empty]()
	hasJSONBody := structHasJSONFields(reqType)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Req
		if reqType != reflect.TypeFor[Empty]() {
			if err := decodeRequest(r, &req, hasJSONBody, !meta.AllowUnknownFields); err != nil {
				WriteError(w, r, err)
				return
			}
			if err := ValidateStruct(req); err != nil {
				WriteError(w, r, err)
				return
			}
		}

		resp, err := fn(r.Context(), req)
		if err != nil {
			WriteError(w, r, err)
			return
		}

		status := meta.StatusCode
		if status == 0 {
			status = http.StatusOK
		}
		if status == http.StatusNoContent || respIsEmpty {
			w.WriteHeader(status)
			return
		}

		payload, err := json.Marshal(resp)
		if err != nil {
			WriteError(w, r, fmt.Errorf("encoding json response: %w", err))
			return
		}

		w.Header().Set("Content-Type", ContentTypeJSON)
		w.WriteHeader(status)
		_, _ = w.Write(payload)
	})
}

func structHasJSONFields(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return false
	}
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		if tag := sf.Tag.Get("json"); tag != "" && tag != "-" {
			return true
		}
		if sf.Anonymous && structHasJSONFields(sf.Type) {
			return true
		}
	}
	return false
}

func decodeRequest[Req any](r *http.Request, dst *Req, hasJSONBody, strictJSON bool) error {
	if hasJSONBody && methodExpectsBody(r.Method) {
		if err := decodeJSONBody(r, dst, strictJSON); err != nil {
			return err
		}
	}

	rv := reflect.ValueOf(dst).Elem()
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			rv.Set(reflect.New(rv.Type().Elem()))
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return nil
	}

	fieldErrs := NewFieldErrors()
	decodeParams(r, rv, fieldErrs)
	return fieldErrs.Err()
}

func methodExpectsBody(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func decodeJSONBody(r *http.Request, dst any, strictJSON bool) error {
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || (mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json")) {
			return UnsupportedMediaType("Content-Type must be application/json")
		}
	}

	if r.Body == nil {
		return BadRequest("request body is required")
	}

	dec := json.NewDecoder(r.Body)
	if strictJSON {
		dec.DisallowUnknownFields()
	}

	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return BadRequest("request body must not be empty")
		}
		if maxErr, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return maxErr
		}
		if syntaxErr, ok := errors.AsType[*json.SyntaxError](err); ok {
			return BadRequest(fmt.Sprintf("malformed JSON at byte offset %d", syntaxErr.Offset))
		}
		if typeErr, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
			fe := NewFieldErrors()
			fe.Add(typeErr.Field, fmt.Sprintf("expected type %s", typeErr.Type.String()))
			return fe
		}
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			field := strings.Trim(strings.TrimPrefix(err.Error(), "json: unknown field "), `"`)
			fe := NewFieldErrors()
			fe.Add(field, "unknown field is not allowed")
			return fe
		}
		return BadRequest("invalid JSON request body")
	}

	// Reject trailing garbage after the first JSON value.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return BadRequest("request body must contain a single JSON object")
	}
	return nil
}

func decodeParams(r *http.Request, rv reflect.Value, errs *FieldErrors) {
	rt := rv.Type()
	query := r.URL.Query()

	for i := range rt.NumField() {
		sf := rt.Field(i)
		if !sf.IsExported() {
			continue
		}
		fv := rv.Field(i)
		if sf.Anonymous && fv.Kind() == reflect.Struct {
			decodeParams(r, fv, errs)
			continue
		}

		if pathKey := sf.Tag.Get("path"); pathKey != "" {
			raw := r.PathValue(pathKey)
			if raw != "" {
				if err := setScalarField(fv, raw); err != nil {
					errs.Add(pathKey, err.Error())
				}
			}
		}

		if queryKey := sf.Tag.Get("query"); queryKey != "" {
			if values, exists := query[queryKey]; exists && len(values) > 0 {
				if err := setQueryField(fv, values); err != nil {
					errs.Add(queryKey, err.Error())
				}
			}
		}

		if headerKey := sf.Tag.Get("header"); headerKey != "" {
			if raw := r.Header.Get(headerKey); raw != "" {
				if err := setScalarField(fv, raw); err != nil {
					errs.Add(headerKey, err.Error())
				}
			}
		}
	}
}

func setQueryField(fv reflect.Value, values []string) error {
	if fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.String {
		fv.Set(reflect.ValueOf(values))
		return nil
	}
	return setScalarField(fv, values[0])
}

func setScalarField(fv reflect.Value, raw string) error {
	if fv.Kind() == reflect.Pointer {
		ptr := reflect.New(fv.Type().Elem())
		if err := setScalarField(ptr.Elem(), raw); err != nil {
			return err
		}
		fv.Set(ptr)
		return nil
	}

	switch fv.Kind() {
	case reflect.String:
		fv.SetString(raw)
		return nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, fv.Type().Bits())
		if err != nil {
			return errors.New("must be a valid integer")
		}
		fv.SetInt(n)
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(raw, 10, fv.Type().Bits())
		if err != nil {
			return errors.New("must be a valid unsigned integer")
		}
		fv.SetUint(n)
		return nil
	case reflect.Float32, reflect.Float64:
		n, err := strconv.ParseFloat(raw, fv.Type().Bits())
		if err != nil {
			return errors.New("must be a valid number")
		}
		fv.SetFloat(n)
		return nil
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return errors.New("must be a boolean (true or false)")
		}
		fv.SetBool(b)
		return nil
	default:
		return fmt.Errorf("unsupported parameter type %s", fv.Type().String())
	}
}
