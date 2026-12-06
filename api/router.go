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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Sentinel errors returned by Router registration and reverse URL lookup.
var (
	ErrDuplicateRouteName = errors.New("duplicate route name")
	ErrRouteNotFound      = errors.New("route not found")
	ErrMissingPathParam   = errors.New("missing required path parameter")
)

// Middleware wraps an http.Handler with cross-cutting request/response behavior.
type Middleware func(http.Handler) http.Handler

// RouteMeta describes a registered HTTP route for introspection, CLI listing,
// reverse URL generation, and OpenAPI 3.1 schema generation.
type RouteMeta struct {
	Method             string
	Pattern            string
	Name               string
	Summary            string
	Description        string
	Tags               []string
	StatusCode         int
	Deprecated         bool
	AllowUnknownFields bool
	ExcludeOpenAPI     bool
	RequestType        reflect.Type
	ResponseType       reflect.Type

	middleware []Middleware
}

// Router wraps Go's net/http.ServeMux with route groups, scoped middleware,
// reverse URL lookup by route name, route metadata tracking, and RFC 9457
// 404/405 JSON responses.
type Router struct {
	root           *routerState
	isRoot         bool
	prefix         string
	middleware     []Middleware
	excludeOpenAPI bool
}

type routerState struct {
	mu      sync.RWMutex
	mux     *http.ServeMux
	routes  []RouteMeta
	byName  map[string]RouteMeta
	global  []Middleware
	handler http.Handler
}

// NewRouter constructs a new root API Router.
func NewRouter() *Router {
	st := &routerState{
		mux:    http.NewServeMux(),
		byName: make(map[string]RouteMeta),
	}
	return &Router{root: st, isRoot: true}
}

// Use appends middleware to this router or group. Middleware added to the root
// router wraps all requests (including 404/405 and CORS preflight). Middleware
// added to a sub-group wraps routes registered on that group.
func (r *Router) Use(mws ...Middleware) {
	if r.isRoot {
		r.root.mu.Lock()
		r.root.global = append(r.root.global, mws...)
		r.root.handler = nil // invalidate cached chain
		r.root.mu.Unlock()
		return
	}
	r.middleware = append(r.middleware, mws...)
}

// Group creates a child Router sharing the underlying ServeMux with an added
// URL path prefix (e.g. "/api/v1") and optional group-scoped middleware.
func (r *Router) Group(prefix string, mws ...Middleware) *Router {
	combinedPrefix := joinPath(r.prefix, prefix)
	combinedMW := make([]Middleware, 0, len(r.middleware)+len(mws))
	combinedMW = append(combinedMW, r.middleware...)
	combinedMW = append(combinedMW, mws...)

	return &Router{
		root:           r.root,
		prefix:         combinedPrefix,
		middleware:     combinedMW,
		excludeOpenAPI: r.excludeOpenAPI,
	}
}

// ExcludeOpenAPI returns a child Router sharing the underlying ServeMux whose
// routes (and any descendant groups) are excluded from OpenAPI 3.1 generation.
// Use this for server-rendered HTML, HTMX fragments, and static asset groups.
func (r *Router) ExcludeOpenAPI() *Router {
	return &Router{
		root:           r.root,
		prefix:         r.prefix,
		middleware:     slices.Clone(r.middleware),
		excludeOpenAPI: true,
	}
}

// HandleRaw registers a standard http.Handler for method and pattern along with metadata.
func (r *Router) HandleRaw(method, pattern string, h http.Handler, opts ...RouteOption) error {
	meta := RouteMeta{
		Method:         strings.ToUpper(strings.TrimSpace(method)),
		Pattern:        joinPath(r.prefix, pattern),
		ExcludeOpenAPI: r.excludeOpenAPI,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&meta)
		}
	}
	return r.register(meta, h)
}

// HandleFunc registers a standard http.HandlerFunc for method and pattern.
func (r *Router) HandleFunc(method, pattern string, fn http.HandlerFunc, opts ...RouteOption) error {
	return r.HandleRaw(method, pattern, fn, opts...)
}

// Register adds a typed HandlerFunc[Req, Resp] to r for method and pattern.
func Register[Req any, Resp any](r *Router, method, pattern string, fn HandlerFunc[Req, Resp], opts ...RouteOption) error {
	fullPattern := joinPath(r.prefix, pattern)
	meta := buildRouteMeta[Req, Resp](strings.ToUpper(strings.TrimSpace(method)), fullPattern, opts...)
	if r.excludeOpenAPI {
		meta.ExcludeOpenAPI = true
	}
	h := wrapTypedHandler(fn, meta)
	return r.register(meta, h)
}

// Get registers a typed GET endpoint.
func Get[Req any, Resp any](r *Router, pattern string, fn HandlerFunc[Req, Resp], opts ...RouteOption) error {
	return Register(r, http.MethodGet, pattern, fn, opts...)
}

// Post registers a typed POST endpoint.
func Post[Req any, Resp any](r *Router, pattern string, fn HandlerFunc[Req, Resp], opts ...RouteOption) error {
	return Register(r, http.MethodPost, pattern, fn, opts...)
}

// Put registers a typed PUT endpoint.
func Put[Req any, Resp any](r *Router, pattern string, fn HandlerFunc[Req, Resp], opts ...RouteOption) error {
	return Register(r, http.MethodPut, pattern, fn, opts...)
}

// Patch registers a typed PATCH endpoint.
func Patch[Req any, Resp any](r *Router, pattern string, fn HandlerFunc[Req, Resp], opts ...RouteOption) error {
	return Register(r, http.MethodPatch, pattern, fn, opts...)
}

// Delete registers a typed DELETE endpoint.
func Delete[Req any, Resp any](r *Router, pattern string, fn HandlerFunc[Req, Resp], opts ...RouteOption) error {
	return Register(r, http.MethodDelete, pattern, fn, opts...)
}

func (r *Router) register(meta RouteMeta, h http.Handler) error {
	r.root.mu.Lock()
	defer r.root.mu.Unlock()

	if meta.Name != "" {
		if _, exists := r.root.byName[meta.Name]; exists {
			return fmt.Errorf("%w: %q", ErrDuplicateRouteName, meta.Name)
		}
	}

	// Apply route middleware, then group middleware.
	wrapped := applyMiddleware(h, r.middleware, meta.middleware)

	muxPattern := meta.Pattern
	if meta.Method != "" {
		muxPattern = meta.Method + " " + meta.Pattern
	}
	r.root.mux.Handle(muxPattern, wrapped)

	stored := meta
	stored.Tags = slices.Clone(meta.Tags)
	stored.middleware = nil
	r.root.routes = append(r.root.routes, stored)
	if stored.Name != "" {
		r.root.byName[stored.Name] = stored
	}
	return nil
}

// Routes returns a snapshot of all registered routes in registration order.
func (r *Router) Routes() []RouteMeta {
	r.root.mu.RLock()
	defer r.root.mu.RUnlock()

	out := make([]RouteMeta, len(r.root.routes))
	for i, rt := range r.root.routes {
		rt.Tags = slices.Clone(rt.Tags)
		out[i] = rt
	}
	return out
}

var pathParamRegexp = regexp.MustCompile(`\{([a-zA-Z0-9_]+)(?:\.\.\.)?\}`)

// URL reverses a named route by substituting path parameters (e.g. `{id}`),
// inspired by Django's reverse().
func (r *Router) URL(name string, params map[string]string) (string, error) {
	r.root.mu.RLock()
	meta, ok := r.root.byName[name]
	r.root.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrRouteNotFound, name)
	}

	var missing []string
	resolved := pathParamRegexp.ReplaceAllStringFunc(meta.Pattern, func(token string) string {
		match := pathParamRegexp.FindStringSubmatch(token)
		key := match[1]
		val, exists := params[key]
		if !exists || val == "" {
			missing = append(missing, key)
			return token
		}
		if strings.HasSuffix(token, "...}") {
			return val
		}
		return url.PathEscape(val)
	})

	if len(missing) > 0 {
		return "", fmt.Errorf("%w: route %q requires %s", ErrMissingPathParam, name, strings.Join(missing, ", "))
	}
	return resolved, nil
}

// ServeHTTP dispatches HTTP requests through global middleware and ServeMux,
// converting ServeMux's plain-text 404/405 fallbacks into RFC 9457 JSON.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h := r.compiledHandler()
	h.ServeHTTP(w, req)
}

func (r *Router) compiledHandler() http.Handler {
	r.root.mu.RLock()
	h := r.root.handler
	r.root.mu.RUnlock()
	if h != nil {
		return h
	}

	r.root.mu.Lock()
	defer r.root.mu.Unlock()
	if r.root.handler != nil {
		return r.root.handler
	}

	base := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		handler, pattern := r.root.mux.Handler(req)
		if pattern == "" {
			// ServeMux returns a 404 or 405 handler with empty pattern when unmatched.
			// Capture the status/Allow header so we emit RFC 9457 JSON consistently.
			rec := &statusProbeWriter{header: make(http.Header)}
			handler.ServeHTTP(rec, req)
			if allow := rec.header.Get("Allow"); allow != "" {
				w.Header().Set("Allow", allow)
			}
			if rec.status == http.StatusMethodNotAllowed {
				WriteProblem(w, req, MethodNotAllowed(
					fmt.Sprintf("method %s is not allowed for %s", req.Method, req.URL.Path),
				))
				return
			}
			WriteProblem(w, req, NotFound(
				fmt.Sprintf("route %s was not found", req.URL.Path),
			))
			return
		}
		// Dispatch via ServeMux.ServeHTTP so Go 1.22+ path parameters (req.PathValue) are populated.
		r.root.mux.ServeHTTP(w, req)
	})

	r.root.handler = applyMiddleware(base, r.root.global, nil)
	return r.root.handler
}

func applyMiddleware(h http.Handler, outer, inner []Middleware) http.Handler {
	for i := len(inner) - 1; i >= 0; i-- {
		if inner[i] != nil {
			h = inner[i](h)
		}
	}
	for i := len(outer) - 1; i >= 0; i-- {
		if outer[i] != nil {
			h = outer[i](h)
		}
	}
	return h
}

func joinPath(prefix, pattern string) string {
	prefix = strings.TrimRight(strings.TrimSpace(prefix), "/")
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || pattern == "/" {
		if prefix == "" {
			return "/"
		}
		return prefix
	}
	if !strings.HasPrefix(pattern, "/") {
		pattern = "/" + pattern
	}
	if prefix == "" {
		return pattern
	}
	return prefix + pattern
}

type statusProbeWriter struct {
	header http.Header
	status int
}

func (w *statusProbeWriter) Header() http.Header         { return w.header }
func (w *statusProbeWriter) WriteHeader(code int)        { w.status = code }
func (w *statusProbeWriter) Write(p []byte) (int, error) { return len(p), nil }
