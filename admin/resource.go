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

// Package admin provides Butterfly's zero-boilerplate headless Admin API and
// JSON Schema metadata backend for Angular and Flutter admin panels,
// reimagining Django's django.contrib.admin as a strict, permission-enforced
// REST API.
package admin

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"butterfly/api"
	"butterfly/api/pagination"
	"butterfly/auth/identity"
	"butterfly/auth/session"
)

// Sentinel errors returned by admin resource registration and CRUD handlers.
var (
	ErrNilResource       = errors.New("admin: resource must not be nil")
	ErrInvalidSlug       = errors.New("admin: invalid resource slug")
	ErrDuplicateResource = errors.New("admin: duplicate resource slug")
	ErrNotFound          = errors.New("admin: record not found")
	ErrConflict          = errors.New("admin: record conflict")
	ErrForbidden         = errors.New("admin: action forbidden")
)

var validSlugRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// Action identifies a CRUD operation on an admin resource.
type Action string

const (
	ActionList   Action = "list"
	ActionGet    Action = "get"
	ActionCreate Action = "create"
	ActionUpdate Action = "update"
	ActionDelete Action = "delete"
)

// Capabilities advertises which CRUD actions the authenticated caller is
// permitted to invoke on a resource.
type Capabilities struct {
	List   bool `json:"list"`
	Get    bool `json:"get"`
	Create bool `json:"create"`
	Update bool `json:"update"`
	Delete bool `json:"delete"`
}

// Any reports whether at least one capability is enabled.
func (c Capabilities) Any() bool {
	return c.List || c.Get || c.Create || c.Update || c.Delete
}

// FilterMeta describes a filterable field in /admin/meta.
type FilterMeta struct {
	Name      string                `json:"name"`
	Label     string                `json:"label,omitempty"`
	Type      string                `json:"type"`
	Operators []pagination.Operator `json:"operators"`
	Enum      []string              `json:"enum,omitempty"`
}

// ResourceMeta is the headless schema and UI metadata returned by /admin/meta.
type ResourceMeta struct {
	Name           string       `json:"name"`
	Slug           string       `json:"slug"`
	Label          string       `json:"label"`
	PluralLabel    string       `json:"plural_label"`
	App            string       `json:"app,omitempty"`
	Endpoint       string       `json:"endpoint"`
	IDField        string       `json:"id_field"`
	ListDisplay    []string     `json:"list_display,omitempty"`
	SearchFields   []string     `json:"search_fields,omitempty"`
	SortFields     []string     `json:"sort_fields,omitempty"`
	DefaultSort    string       `json:"default_sort,omitempty"`
	FilterFields   []FilterMeta `json:"filter_fields,omitempty"`
	ReadOnlyFields []string     `json:"readonly_fields,omitempty"`
	Capabilities   Capabilities `json:"capabilities"`
	Schema         *Schema      `json:"schema,omitempty"`
	CreateSchema   *Schema      `json:"create_schema,omitempty"`
	UpdateSchema   *Schema      `json:"update_schema,omitempty"`
}

// ResourcePermissions maps admin CRUD actions to RBAC permission codenames
// (in Butterfly's app.action format, e.g. "notes.view", "notes.create").
type ResourcePermissions struct {
	View   string
	Create string
	Update string
	Delete string
}

// ListQuery contains validated pagination, search, sort, and filter parameters
// extracted from a GET /admin/<slug> request.
type ListQuery struct {
	Page     int
	PageSize int
	Offset   int
	Search   string
	Sort     string
	Filters  map[string][]string
	RawQuery url.Values
}

// Where builds a safe parameterized SQL WHERE clause from the request's query
// parameters using spec (ignoring pagination, sort, and search params).
func (q ListQuery) Where(spec *pagination.FilterSpec, opts ...pagination.FilterParseOption) (pagination.WhereClause, error) {
	if spec == nil {
		return pagination.WhereClause{}, nil
	}
	allOpts := make([]pagination.FilterParseOption, 0, len(opts)+1)
	allOpts = append(allOpts, pagination.WithIgnoredQueryKeys("q", "search"))
	allOpts = append(allOpts, opts...)
	return spec.ParseQuery(q.RawQuery, allOpts...)
}

// OrderBy builds a safe SQL ORDER BY clause using spec.
func (q ListQuery) OrderBy(spec *pagination.SortSpec) (string, error) {
	if spec == nil {
		return "", nil
	}
	return spec.OrderBy(q.Sort)
}

// Resource is the non-generic contract implemented by every resource registered
// on an admin.Site. Use ModelResource[M, C, U] for type-safe registration.
type Resource interface {
	ResourceSlug() string
	Validate() error
	Supports(action Action) bool
	PermissionFor(action Action) string
	Metadata(prefix string, caps Capabilities) ResourceMeta
	registerRoutes(group *api.Router, site *Site) error
}

// ModelResource defines a strongly typed headless admin resource with explicit
// Model (read), CreateInput (POST), and UpdateInput (PATCH/PUT) DTOs to prevent
// mass-assignment vulnerabilities (OWASP API3:2023) while generating rich JSON
// Schema 2020-12 metadata and OpenAPI 3.1 endpoints automatically.
type ModelResource[M any, C any, U any] struct {
	// Name is the machine identifier (defaults to Slug).
	Name string
	// Slug is the URL segment under /admin/<slug> (e.g. "articles"). Required.
	Slug string
	// Label is the singular human-readable display name (e.g. "Article").
	Label string
	// PluralLabel is the plural human-readable display name (e.g. "Articles").
	PluralLabel string
	// App is the owning Butterfly app name (e.g. "blog"), used to derive default RBAC codenames.
	App string
	// IDField is the JSON field name of the primary identifier (default "id").
	IDField string

	// UI & query allowlist metadata exposed via /admin/meta and enforced on List.
	ListDisplay    []string
	SearchFields   []string
	SortFields     []string
	DefaultSort    string
	FilterFields   []FilterMeta
	ReadOnlyFields []string
	HiddenFields   []string

	// DefaultPageSize and MaxPageSize override pagination defaults for this resource.
	DefaultPageSize int
	MaxPageSize     int

	// Permissions overrides the default "<app>.view/create/update/delete" RBAC codenames.
	Permissions ResourcePermissions

	// CRUD callbacks. Nil callbacks disable that operation (omitted from routes & capabilities).
	List   func(ctx context.Context, q ListQuery) (pagination.OffsetPage[M], error)
	Get    func(ctx context.Context, id string) (M, error)
	Create func(ctx context.Context, input C) (M, error)
	Update func(ctx context.Context, id string, input U) (M, error)
	Delete func(ctx context.Context, id string) error

	// Authorize is an optional object-level authorization hook (BOLA defense)
	// invoked before Get, Update, and Delete return or mutate a record.
	// Return nil to allow, *api.Problem for a custom response, or any error to deny with 403.
	Authorize func(ctx context.Context, actor *identity.Identity, action Action, obj *M) error
}

// ResourceSlug returns the normalized resource slug.
func (r *ModelResource[M, C, U]) ResourceSlug() string {
	return strings.ToLower(strings.TrimSpace(r.Slug))
}

// Validate checks that the resource has a valid, non-reserved slug and at least
// one enabled CRUD handler.
func (r *ModelResource[M, C, U]) Validate() error {
	if r == nil {
		return ErrNilResource
	}
	slug := r.ResourceSlug()
	if !validSlugRe.MatchString(slug) || slug == "meta" {
		return fmt.Errorf("%w: %q (must match ^[a-z][a-z0-9_-]{0,63}$ and not be 'meta')", ErrInvalidSlug, r.Slug)
	}
	if r.List == nil && r.Get == nil && r.Create == nil && r.Update == nil && r.Delete == nil {
		return fmt.Errorf("%w: resource %q must define at least one CRUD handler", ErrInvalidSlug, slug)
	}
	return nil
}

// Supports reports whether action has a registered handler on this resource.
func (r *ModelResource[M, C, U]) Supports(action Action) bool {
	switch action {
	case ActionList:
		return r.List != nil
	case ActionGet:
		return r.Get != nil
	case ActionCreate:
		return r.Create != nil
	case ActionUpdate:
		return r.Update != nil
	case ActionDelete:
		return r.Delete != nil
	default:
		return false
	}
}

// PermissionFor returns the RBAC permission codename required for action.
func (r *ModelResource[M, C, U]) PermissionFor(action Action) string {
	ns := strings.ToLower(strings.TrimSpace(r.App))
	if ns == "" {
		ns = r.ResourceSlug()
	}
	switch action {
	case ActionList, ActionGet:
		if r.Permissions.View != "" {
			return r.Permissions.View
		}
		return ns + ".view"
	case ActionCreate:
		if r.Permissions.Create != "" {
			return r.Permissions.Create
		}
		return ns + ".create"
	case ActionUpdate:
		if r.Permissions.Update != "" {
			return r.Permissions.Update
		}
		return ns + ".update"
	case ActionDelete:
		if r.Permissions.Delete != "" {
			return r.Permissions.Delete
		}
		return ns + ".delete"
	default:
		return ns + ".view"
	}
}

// Metadata builds the ResourceMeta descriptor (including JSON Schema 2020-12
// models for read, create, and update forms) tailored to caps.
func (r *ModelResource[M, C, U]) Metadata(prefix string, caps Capabilities) ResourceMeta {
	slug := r.ResourceSlug()
	name := strings.TrimSpace(r.Name)
	if name == "" {
		name = slug
	}
	label := strings.TrimSpace(r.Label)
	if label == "" {
		label = titleize(slug)
	}
	plural := strings.TrimSpace(r.PluralLabel)
	if plural == "" {
		plural = label + "s"
	}
	idField := strings.TrimSpace(r.IDField)
	if idField == "" {
		idField = "id"
	}

	readOnly := slices.Clone(r.ReadOnlyFields)
	if !slices.Contains(readOnly, idField) {
		readOnly = append([]string{idField}, readOnly...)
	}

	filters := make([]FilterMeta, len(r.FilterFields))
	for i, f := range r.FilterFields {
		cp := f
		if cp.Type == "" {
			cp.Type = "string"
		}
		if len(cp.Operators) == 0 {
			cp.Operators = []pagination.Operator{pagination.OpEq}
		} else {
			cp.Operators = slices.Clone(cp.Operators)
		}
		cp.Enum = slices.Clone(cp.Enum)
		filters[i] = cp
	}

	meta := ResourceMeta{
		Name:           name,
		Slug:           slug,
		Label:          label,
		PluralLabel:    plural,
		App:            r.App,
		Endpoint:       strings.TrimRight(prefix, "/") + "/" + slug,
		IDField:        idField,
		ListDisplay:    slices.Clone(r.ListDisplay),
		SearchFields:   slices.Clone(r.SearchFields),
		SortFields:     slices.Clone(r.SortFields),
		DefaultSort:    r.DefaultSort,
		FilterFields:   filters,
		ReadOnlyFields: readOnly,
		Capabilities:   caps,
		Schema: GenerateSchema(reflect.TypeFor[M](), SchemaOptions{
			ReadOnlyFields:         readOnly,
			HiddenFields:           r.HiddenFields,
			MarkAllNonOmitRequired: true,
		}),
	}

	if caps.Create {
		meta.CreateSchema = GenerateSchema(reflect.TypeFor[C](), SchemaOptions{
			ReadOnlyFields:     r.ReadOnlyFields,
			HiddenFields:       r.HiddenFields,
			DisallowAdditional: true,
		})
	}
	if caps.Update {
		meta.UpdateSchema = GenerateSchema(reflect.TypeFor[U](), SchemaOptions{
			ReadOnlyFields:     r.ReadOnlyFields,
			HiddenFields:       r.HiddenFields,
			DisallowAdditional: true,
		})
	}

	return meta
}

type listParams struct {
	pagination.OffsetParams
	Query  string `query:"q"`
	Search string `query:"search"`
	Sort   string `query:"sort"`
}

type idParams struct {
	ID string `path:"id" validate:"required"`
}

func (r *ModelResource[M, C, U]) registerRoutes(group *api.Router, site *Site) error {
	slug := r.ResourceSlug()
	basePath := "/" + slug
	itemPath := basePath + "/{id}"
	tag := "admin:" + slug

	allowedFilters := make(map[string]map[pagination.Operator]struct{}, len(r.FilterFields))
	for _, f := range r.FilterFields {
		ops := make(map[pagination.Operator]struct{})
		if len(f.Operators) == 0 {
			ops[pagination.OpEq] = struct{}{}
		} else {
			for _, op := range f.Operators {
				ops[op] = struct{}{}
			}
		}
		allowedFilters[f.Name] = ops
	}
	allowedSorts := make(map[string]struct{}, len(r.SortFields))
	for _, sf := range r.SortFields {
		allowedSorts[sf] = struct{}{}
	}
	readOnlySet := make(map[string]struct{}, len(r.ReadOnlyFields))
	for _, ro := range r.ReadOnlyFields {
		if trimmed := strings.TrimSpace(ro); trimmed != "" {
			readOnlySet[trimmed] = struct{}{}
		}
	}

	if r.List != nil {
		err := api.Get(group, basePath, func(ctx context.Context, req listParams) (pagination.OffsetPage[M], error) {
			page, pageSize, offset, err := req.Resolve(r.DefaultPageSize, r.MaxPageSize)
			if err != nil {
				return pagination.OffsetPage[M]{}, err
			}

			search := strings.TrimSpace(req.Query)
			if search == "" {
				search = strings.TrimSpace(req.Search)
			}

			sortExpr := strings.TrimSpace(req.Sort)
			if sortExpr == "" {
				sortExpr = r.DefaultSort
			}
			if sortExpr != "" && len(allowedSorts) > 0 {
				if err := validateSortAllowlist(sortExpr, allowedSorts); err != nil {
					return pagination.OffsetPage[M]{}, err
				}
			}

			rawQuery := rawQueryFromContext(ctx)
			filters, err := extractValidatedFilters(rawQuery, allowedFilters)
			if err != nil {
				return pagination.OffsetPage[M]{}, err
			}

			q := ListQuery{
				Page:     page,
				PageSize: pageSize,
				Offset:   offset,
				Search:   search,
				Sort:     sortExpr,
				Filters:  filters,
				RawQuery: rawQuery,
			}
			res, err := r.List(ctx, q)
			if err != nil {
				return pagination.OffsetPage[M]{}, mapAdminError(err)
			}
			return res, nil
		},
			api.WithName("admin."+slug+".list"),
			api.WithSummary("List "+r.displayPlural()),
			api.WithTags("admin", tag),
			api.WithRouteMiddleware(site.requireResourcePermission(r, ActionList)),
		)
		if err != nil {
			return err
		}
	}

	if r.Create != nil {
		mws := []api.Middleware{site.requireResourcePermission(r, ActionCreate)}
		if len(readOnlySet) > 0 {
			mws = append(mws, rejectReadOnlyFieldsMiddleware(readOnlySet))
		}
		err := api.Post(group, basePath, func(ctx context.Context, input C) (M, error) {
			var zero M
			if r.Authorize != nil {
				actor, _ := session.IdentityFromContext(ctx)
				if err := r.Authorize(ctx, actor, ActionCreate, nil); err != nil {
					return zero, mapAuthzError(err)
				}
			}
			created, err := r.Create(ctx, input)
			if err != nil {
				return zero, mapAdminError(err)
			}
			return created, nil
		},
			api.WithName("admin."+slug+".create"),
			api.WithSummary("Create "+r.displayLabel()),
			api.WithTags("admin", tag),
			api.WithStatus(http.StatusCreated),
			api.WithRouteMiddleware(mws...),
		)
		if err != nil {
			return err
		}
	}

	if r.Get != nil {
		err := api.Get(group, itemPath, func(ctx context.Context, req idParams) (M, error) {
			var zero M
			item, err := r.Get(ctx, req.ID)
			if err != nil {
				return zero, mapAdminError(err)
			}
			if r.Authorize != nil {
				actor, _ := session.IdentityFromContext(ctx)
				if err := r.Authorize(ctx, actor, ActionGet, &item); err != nil {
					return zero, mapAuthzError(err)
				}
			}
			return item, nil
		},
			api.WithName("admin."+slug+".get"),
			api.WithSummary("Retrieve "+r.displayLabel()),
			api.WithTags("admin", tag),
			api.WithRouteMiddleware(site.requireResourcePermission(r, ActionGet)),
		)
		if err != nil {
			return err
		}
	}

	if r.Update != nil {
		updateHandler := func(ctx context.Context, input U) (M, error) {
			var zero M
			id := pathIDFromContext(ctx)
			if id == "" {
				return zero, api.BadRequest("missing resource id path parameter")
			}
			if r.Authorize != nil {
				actor, _ := session.IdentityFromContext(ctx)
				var existingPtr *M
				if r.Get != nil {
					existing, err := r.Get(ctx, id)
					if err != nil {
						return zero, mapAdminError(err)
					}
					existingPtr = &existing
				}
				if err := r.Authorize(ctx, actor, ActionUpdate, existingPtr); err != nil {
					return zero, mapAuthzError(err)
				}
			}
			updated, err := r.Update(ctx, id, input)
			if err != nil {
				return zero, mapAdminError(err)
			}
			return updated, nil
		}

		mws := []api.Middleware{
			site.requireResourcePermission(r, ActionUpdate),
			capturePathIDMiddleware(),
		}
		if len(readOnlySet) > 0 {
			mws = append(mws, rejectReadOnlyFieldsMiddleware(readOnlySet))
		}

		if err := api.Patch(group, itemPath, updateHandler,
			api.WithName("admin."+slug+".update"),
			api.WithSummary("Update "+r.displayLabel()),
			api.WithTags("admin", tag),
			api.WithRouteMiddleware(mws...),
		); err != nil {
			return err
		}

		if err := api.Put(group, itemPath, updateHandler,
			api.WithName("admin."+slug+".replace"),
			api.WithSummary("Replace "+r.displayLabel()),
			api.WithTags("admin", tag),
			api.WithRouteMiddleware(mws...),
		); err != nil {
			return err
		}
	}

	if r.Delete != nil {
		err := api.Delete(group, itemPath, func(ctx context.Context, req idParams) (api.Empty, error) {
			if r.Authorize != nil {
				actor, _ := session.IdentityFromContext(ctx)
				var existingPtr *M
				if r.Get != nil {
					existing, err := r.Get(ctx, req.ID)
					if err != nil {
						return api.Empty{}, mapAdminError(err)
					}
					existingPtr = &existing
				}
				if err := r.Authorize(ctx, actor, ActionDelete, existingPtr); err != nil {
					return api.Empty{}, mapAuthzError(err)
				}
			}
			if err := r.Delete(ctx, req.ID); err != nil {
				return api.Empty{}, mapAdminError(err)
			}
			return api.Empty{}, nil
		},
			api.WithName("admin."+slug+".delete"),
			api.WithSummary("Delete "+r.displayLabel()),
			api.WithTags("admin", tag),
			api.WithRouteMiddleware(site.requireResourcePermission(r, ActionDelete)),
		)
		if err != nil {
			return err
		}
	}

	return nil
}

func (r *ModelResource[M, C, U]) displayLabel() string {
	if strings.TrimSpace(r.Label) != "" {
		return r.Label
	}
	return titleize(r.ResourceSlug())
}

func (r *ModelResource[M, C, U]) displayPlural() string {
	if strings.TrimSpace(r.PluralLabel) != "" {
		return r.PluralLabel
	}
	return r.displayLabel() + "s"
}

func validateSortAllowlist(raw string, allowed map[string]struct{}) error {
	fe := api.NewFieldErrors()
	for part := range strings.SplitSeq(raw, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			fe.Add("sort", "empty sort term is not allowed")
			continue
		}
		field := strings.TrimLeft(tok, "+-")
		if name, dir, hasColon := strings.Cut(field, ":"); hasColon {
			field = name
			dirLower := strings.ToLower(strings.TrimSpace(dir))
			if dirLower != "asc" && dirLower != "desc" {
				fe.Add("sort", fmt.Sprintf("invalid sort direction %q", dir))
				continue
			}
		}
		if _, ok := allowed[field]; !ok {
			fe.Add("sort", fmt.Sprintf("unsupported sort field %q", field))
		}
	}
	return fe.Err()
}

var reservedListQueryKeys = map[string]struct{}{
	"page":      {},
	"page_size": {},
	"limit":     {},
	"cursor":    {},
	"sort":      {},
	"q":         {},
	"search":    {},
}

func extractValidatedFilters(values url.Values, allowed map[string]map[pagination.Operator]struct{}) (map[string][]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	fe := api.NewFieldErrors()
	out := make(map[string][]string)

	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, rawKey := range keys {
		if _, reserved := reservedListQueryKeys[rawKey]; reserved {
			continue
		}
		vals := values[rawKey]
		if len(vals) == 0 {
			continue
		}
		field, rawOp, hasOp := strings.Cut(rawKey, "__")
		op := pagination.OpEq
		if hasOp {
			op = pagination.Operator(strings.ToLower(rawOp))
		}
		ops, ok := allowed[field]
		if !ok {
			fe.Add(rawKey, fmt.Sprintf("unsupported filter field %q", field))
			continue
		}
		if _, allowedOp := ops[op]; !allowedOp {
			fe.Add(rawKey, fmt.Sprintf("operator %q is not allowed for field %q", op, field))
			continue
		}
		out[rawKey] = slices.Clone(vals)
	}
	if fe.HasErrors() {
		return nil, fe
	}
	return out, nil
}

// rejectReadOnlyFieldsMiddleware inspects top-level JSON body keys on POST/PATCH/PUT
// requests and rejects any key explicitly marked read-only with 422 FieldErrors
// as defense-in-depth against mass assignment (OWASP API3:2023).
func rejectReadOnlyFieldsMiddleware(readOnly map[string]struct{}) api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body == nil {
				next.ServeHTTP(w, r)
				return
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				api.WriteError(w, r, err)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))

			if len(bytes.TrimSpace(raw)) > 0 {
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(raw, &obj); err == nil {
					fe := api.NewFieldErrors()
					for k := range obj {
						if _, ro := readOnly[k]; ro {
							fe.Add(k, "this field is read-only and cannot be modified")
						}
					}
					if fe.HasErrors() {
						api.WriteError(w, r, fe)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func mapAdminError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*api.Problem](err); ok {
		return err
	}
	if _, ok := errors.AsType[*api.FieldErrors](err); ok {
		return err
	}
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, sql.ErrNoRows), errors.Is(err, identity.ErrNotFound):
		return api.NotFound("requested record was not found")
	case errors.Is(err, ErrConflict), errors.Is(err, identity.ErrDuplicateIdentifier):
		return api.Conflict("record conflicts with existing state")
	case errors.Is(err, ErrForbidden):
		return api.Forbidden("you do not have permission to perform this action").
			WithType("https://butterfly.dev/problems/permission-denied")
	default:
		return err
	}
}

func mapAuthzError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*api.Problem](err); ok {
		return err
	}
	return api.Forbidden("you do not have permission to access this record").
		WithType("https://butterfly.dev/problems/permission-denied")
}

func titleize(slug string) string {
	parts := strings.FieldsFunc(slug, func(r rune) bool {
		return r == '_' || r == '-'
	})
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}
