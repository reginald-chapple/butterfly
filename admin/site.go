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

package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/perm"
	"butterfly/auth/session"
)

// DefaultPrefix is the default URL mount prefix for Butterfly's headless Admin API.
const DefaultPrefix = "/admin"

type rawQueryContextKey struct{}
type pathIDContextKey struct{}

func captureRawQueryMiddleware() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), rawQueryContextKey{}, r.URL.Query())
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func rawQueryFromContext(ctx context.Context) url.Values {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(rawQueryContextKey{}).(url.Values)
	return v
}

func capturePathIDMiddleware() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			ctx := context.WithValue(r.Context(), pathIDContextKey{}, id)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func pathIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(pathIDContextKey{}).(string)
	return id
}

// SiteMeta is the root JSON payload returned by GET /admin/meta.
type SiteMeta struct {
	Title     string         `json:"title"`
	Prefix    string         `json:"prefix"`
	Resources []ResourceMeta `json:"resources"`
}

// SiteOption customizes an admin.Site.
type SiteOption func(*Site)

// WithTitle sets the human-readable title advertised in /admin/meta.
func WithTitle(title string) SiteOption {
	return func(s *Site) {
		if strings.TrimSpace(title) != "" {
			s.title = strings.TrimSpace(title)
		}
	}
}

// WithPrefix sets the URL prefix where admin routes are mounted (default "/admin").
func WithPrefix(prefix string) SiteOption {
	return func(s *Site) {
		trimmed := strings.TrimRight(strings.TrimSpace(prefix), "/")
		if trimmed != "" {
			if !strings.HasPrefix(trimmed, "/") {
				trimmed = "/" + trimmed
			}
			s.prefix = trimmed
		}
	}
}

// WithPermissionChecker configures the RBAC perm.Checker used to enforce
// per-resource, per-action permissions for non-superuser staff accounts.
func WithPermissionChecker(checker perm.Checker) SiteOption {
	return func(s *Site) {
		s.checker = checker
	}
}

// WithSuperuserOnly restricts the entire admin API to active superusers only,
// rejecting regular staff accounts with 403 Forbidden.
func WithSuperuserOnly(enabled bool) SiteOption {
	return func(s *Site) {
		s.superuserOnly = enabled
	}
}

// WithRequireAAL2 enforces MFA (AAL2 session assurance) on all admin routes.
func WithRequireAAL2(enabled bool) SiteOption {
	return func(s *Site) {
		s.requireAAL2 = enabled
	}
}

// Site holds all registered admin resources and mounts their headless metadata
// and CRUD endpoints onto an *api.Router.
type Site struct {
	mu            sync.RWMutex
	title         string
	prefix        string
	checker       perm.Checker
	superuserOnly bool
	requireAAL2   bool
	order         []string
	resources     map[string]Resource
}

// NewSite creates a headless admin Site.
func NewSite(opts ...SiteOption) *Site {
	s := &Site{
		title:     "Butterfly Admin",
		prefix:    DefaultPrefix,
		resources: make(map[string]Resource),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Title returns the configured admin title.
func (s *Site) Title() string { return s.title }

// Prefix returns the configured URL mount prefix (default "/admin").
func (s *Site) Prefix() string { return s.prefix }

// RequireAAL2 reports whether AAL2 MFA enforcement is enabled on this admin site.
func (s *Site) RequireAAL2() bool { return s.requireAAL2 }

// SetPermissionChecker assigns or replaces the RBAC permission checker used
// for non-superuser staff authorization.
func (s *Site) SetPermissionChecker(checker perm.Checker) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checker = checker
}

// Register adds one or more admin resources to s.
func (s *Site) Register(resources ...Resource) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, res := range resources {
		if res == nil {
			return ErrNilResource
		}
		if err := res.Validate(); err != nil {
			return err
		}
		slug := res.ResourceSlug()
		if _, exists := s.resources[slug]; exists {
			return fmt.Errorf("%w: %q", ErrDuplicateResource, slug)
		}
		s.resources[slug] = res
		s.order = append(s.order, slug)
	}
	return nil
}

// Register is a package-level helper that registers one or more resources on site.
func Register(site *Site, resources ...Resource) error {
	if site == nil {
		return fmt.Errorf("admin: site must not be nil")
	}
	return site.Register(resources...)
}

// Resources returns a snapshot of registered resources in registration order.
func (s *Site) Resources() []Resource {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Resource, 0, len(s.order))
	for _, slug := range s.order {
		out = append(out, s.resources[slug])
	}
	return out
}

// RegisterRoutes mounts GET <prefix>/meta, GET <prefix>/meta/{resource}, and
// CRUD endpoints for every registered resource onto r, guarded by staff/superuser
// (and optional AAL2) middleware.
func (s *Site) RegisterRoutes(r *api.Router) error {
	mws := []api.Middleware{
		captureRawQueryMiddleware(),
	}
	if s.superuserOnly {
		mws = append(mws, perm.RequireSuperuser())
	} else {
		mws = append(mws, perm.RequireStaff())
	}
	if s.requireAAL2 {
		mws = append(mws, perm.RequireAAL2())
	}

	group := r.Group(s.prefix, mws...)

	if err := api.Get(group, "/meta", s.handleSiteMeta,
		api.WithName("admin.meta"),
		api.WithSummary("Admin schema and resource metadata"),
		api.WithDescription("Returns JSON Schema 2020-12 definitions, list/filter/search/sort metadata, and caller-scoped capabilities for all registered admin resources."),
		api.WithTags("admin"),
	); err != nil {
		return err
	}

	type metaResourceParams struct {
		Resource string `path:"resource" validate:"required"`
	}
	if err := api.Get(group, "/meta/{resource}", func(ctx context.Context, req metaResourceParams) (ResourceMeta, error) {
		return s.handleResourceMeta(ctx, req.Resource)
	},
		api.WithName("admin.meta.resource"),
		api.WithSummary("Single admin resource metadata"),
		api.WithTags("admin"),
	); err != nil {
		return err
	}

	for _, res := range s.Resources() {
		if err := res.registerRoutes(group, s); err != nil {
			return fmt.Errorf("admin: registering routes for resource %q: %w", res.ResourceSlug(), err)
		}
	}
	return nil
}

func (s *Site) handleSiteMeta(ctx context.Context, _ api.Empty) (SiteMeta, error) {
	actor, ok := session.IdentityFromContext(ctx)
	if !ok {
		return SiteMeta{}, api.Unauthorized("authentication is required")
	}

	resources := s.Resources()
	metas := make([]ResourceMeta, 0, len(resources))
	for _, res := range resources {
		caps, err := s.capabilitiesFor(ctx, actor, res)
		if err != nil {
			return SiteMeta{}, err
		}
		if !caps.Any() {
			continue
		}
		metas = append(metas, res.Metadata(s.prefix, caps))
	}

	return SiteMeta{
		Title:     s.title,
		Prefix:    s.prefix,
		Resources: metas,
	}, nil
}

func (s *Site) handleResourceMeta(ctx context.Context, slug string) (ResourceMeta, error) {
	actor, ok := session.IdentityFromContext(ctx)
	if !ok {
		return ResourceMeta{}, api.Unauthorized("authentication is required")
	}

	s.mu.RLock()
	res, exists := s.resources[strings.ToLower(strings.TrimSpace(slug))]
	s.mu.RUnlock()
	if !exists {
		return ResourceMeta{}, api.NotFound(fmt.Sprintf("admin resource %q was not found", slug))
	}

	caps, err := s.capabilitiesFor(ctx, actor, res)
	if err != nil {
		return ResourceMeta{}, err
	}
	if !caps.Any() {
		return ResourceMeta{}, api.Forbidden("you do not have permission to view this admin resource").
			WithType("https://butterfly.dev/problems/permission-denied")
	}
	return res.Metadata(s.prefix, caps), nil
}

func (s *Site) capabilitiesFor(ctx context.Context, actor *identity.Identity, res Resource) (Capabilities, error) {
	var caps Capabilities
	actions := []struct {
		action Action
		dst    *bool
	}{
		{ActionList, &caps.List},
		{ActionGet, &caps.Get},
		{ActionCreate, &caps.Create},
		{ActionUpdate, &caps.Update},
		{ActionDelete, &caps.Delete},
	}

	for _, a := range actions {
		if !res.Supports(a.action) {
			continue
		}
		allowed, err := s.hasActionPermission(ctx, actor, res, a.action)
		if err != nil {
			return Capabilities{}, err
		}
		*a.dst = allowed
	}
	return caps, nil
}

func (s *Site) hasActionPermission(ctx context.Context, actor *identity.Identity, res Resource, action Action) (bool, error) {
	if actor == nil || !actor.IsActive() {
		return false, nil
	}
	if actor.IsSuperuser {
		return true, nil
	}
	if s.superuserOnly || !actor.IsStaff {
		return false, nil
	}

	s.mu.RLock()
	checker := s.checker
	s.mu.RUnlock()
	if checker == nil {
		return true, nil
	}

	codename := res.PermissionFor(action)
	if codename == "" {
		return true, nil
	}
	return checker.HasPermission(ctx, actor, codename)
}

func (s *Site) requireResourcePermission(res Resource, action Action) api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := session.IdentityFromContext(r.Context())
			if !ok {
				api.WriteProblem(w, r, api.Unauthorized("authentication is required").
					WithType("https://butterfly.dev/problems/unauthenticated"))
				return
			}
			allowed, err := s.hasActionPermission(r.Context(), actor, res, action)
			if err != nil {
				api.WriteError(w, r, err)
				return
			}
			if !allowed {
				api.WriteProblem(w, r, api.Forbidden(fmt.Sprintf("missing required permission %q", res.PermissionFor(action))).
					WithType("https://butterfly.dev/problems/permission-denied"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
