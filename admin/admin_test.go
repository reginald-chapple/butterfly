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

package admin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/admin"
	"butterfly/api/pagination"
	"butterfly/app"
	"butterfly/auth"
	"butterfly/auth/identity"
	"butterfly/auth/perm"
	"butterfly/checks"
	"butterfly/openapi"
	"butterfly/testkit"
)

type article struct {
	ID        string    `json:"id"`
	Title     string    `json:"title" validate:"required,min=3,max=120" admin:"label=Article Title"`
	Body      string    `json:"body" admin:"widget=textarea"`
	Status    string    `json:"status" validate:"oneof=draft published archived"`
	SecretTag string    `json:"secret_tag" admin:"hidden"`
	Locked    bool      `json:"locked"`
	CreatedAt time.Time `json:"created_at"`
}

type createArticleInput struct {
	Title  string `json:"title" validate:"required,min=3,max=120"`
	Body   string `json:"body"`
	Status string `json:"status" validate:"required,oneof=draft published archived"`
}

type updateArticleInput struct {
	Title  *string `json:"title,omitempty" validate:"min=3,max=120"`
	Body   *string `json:"body,omitempty"`
	Status *string `json:"status,omitempty" validate:"oneof=draft published archived"`
}

type memoryArticlesStore struct {
	mu    sync.RWMutex
	seq   int
	items map[string]article
}

func newMemoryArticlesStore() *memoryArticlesStore {
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	return &memoryArticlesStore{
		seq: 3,
		items: map[string]article{
			"1": {ID: "1", Title: "Alpha Guide", Body: "First article", Status: "published", CreatedAt: now},
			"2": {ID: "2", Title: "Beta Draft", Body: "Second article", Status: "draft", CreatedAt: now.Add(time.Hour)},
			"3": {ID: "3", Title: "Locked Policy", Body: "Superuser only", Status: "archived", Locked: true, CreatedAt: now.Add(2 * time.Hour)},
		},
	}
}

func (s *memoryArticlesStore) resource() *admin.ModelResource[article, createArticleInput, updateArticleInput] {
	return &admin.ModelResource[article, createArticleInput, updateArticleInput]{
		Slug:           "articles",
		Label:          "Article",
		PluralLabel:    "Articles",
		App:            "blog",
		ListDisplay:    []string{"id", "title", "status", "created_at"},
		SearchFields:   []string{"title", "body"},
		SortFields:     []string{"title", "created_at"},
		DefaultSort:    "-created_at",
		ReadOnlyFields: []string{"id", "created_at", "locked"},
		FilterFields: []admin.FilterMeta{
			{
				Name:      "status",
				Label:     "Publication Status",
				Type:      "string",
				Operators: []pagination.Operator{pagination.OpEq, pagination.OpIn},
				Enum:      []string{"draft", "published", "archived"},
			},
		},
		List: func(_ context.Context, q admin.ListQuery) (pagination.OffsetPage[article], error) {
			s.mu.RLock()
			defer s.mu.RUnlock()

			var filtered []article
			for _, it := range s.items {
				if q.Search != "" {
					needle := strings.ToLower(q.Search)
					if !strings.Contains(strings.ToLower(it.Title), needle) && !strings.Contains(strings.ToLower(it.Body), needle) {
						continue
					}
				}
				if vals, ok := q.Filters["status"]; ok && len(vals) > 0 && it.Status != vals[0] {
					continue
				}
				if vals, ok := q.Filters["status__in"]; ok && len(vals) > 0 {
					allowed := strings.Split(vals[0], ",")
					if !slices.Contains(allowed, it.Status) {
						continue
					}
				}
				filtered = append(filtered, it)
			}

			slices.SortFunc(filtered, func(a, b article) int {
				switch q.Sort {
				case "title":
					return strings.Compare(a.Title, b.Title)
				case "-title":
					return strings.Compare(b.Title, a.Title)
				case "created_at":
					return a.CreatedAt.Compare(b.CreatedAt)
				default:
					return b.CreatedAt.Compare(a.CreatedAt)
				}
			})

			return pagination.SliceOffset(filtered, q.Page, q.PageSize), nil
		},
		Get: func(_ context.Context, id string) (article, error) {
			s.mu.RLock()
			defer s.mu.RUnlock()
			it, ok := s.items[id]
			if !ok {
				return article{}, admin.ErrNotFound
			}
			return it, nil
		},
		Create: func(_ context.Context, in createArticleInput) (article, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.seq++
			id := fmt.Sprintf("%d", s.seq)
			it := article{
				ID:        id,
				Title:     in.Title,
				Body:      in.Body,
				Status:    in.Status,
				CreatedAt: time.Now().UTC(),
			}
			s.items[id] = it
			return it, nil
		},
		Update: func(_ context.Context, id string, in updateArticleInput) (article, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			it, ok := s.items[id]
			if !ok {
				return article{}, admin.ErrNotFound
			}
			if in.Title != nil {
				it.Title = *in.Title
			}
			if in.Body != nil {
				it.Body = *in.Body
			}
			if in.Status != nil {
				it.Status = *in.Status
			}
			s.items[id] = it
			return it, nil
		},
		Delete: func(_ context.Context, id string) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if _, ok := s.items[id]; !ok {
				return admin.ErrNotFound
			}
			delete(s.items, id)
			return nil
		},
		// Object-level authorization (BOLA): locked articles may only be accessed/modified by superusers.
		Authorize: func(_ context.Context, actor *identity.Identity, _ admin.Action, obj *article) error {
			if obj != nil && obj.Locked && (actor == nil || !actor.IsSuperuser) {
				return admin.ErrForbidden
			}
			return nil
		},
	}
}

type blogRegistrarApp struct {
	store *memoryArticlesStore
}

func (a *blogRegistrarApp) Name() string { return "blog" }
func (a *blogRegistrarApp) RegisterAdmin(site *admin.Site) error {
	return admin.Register(site, a.store.resource())
}

func TestSite_RegistrationValidation(t *testing.T) {
	t.Parallel()
	site := admin.NewSite()

	require.ErrorIs(t, admin.Register(site, nil), admin.ErrNilResource)
	require.ErrorIs(t, admin.Register(site, &admin.ModelResource[article, createArticleInput, updateArticleInput]{
		Slug: "meta",
		Get:  func(context.Context, string) (article, error) { return article{}, nil },
	}), admin.ErrInvalidSlug)
	require.ErrorIs(t, admin.Register(site, &admin.ModelResource[article, createArticleInput, updateArticleInput]{
		Slug: "Bad Slug!",
		Get:  func(context.Context, string) (article, error) { return article{}, nil },
	}), admin.ErrInvalidSlug)
	require.ErrorIs(t, admin.Register(site, &admin.ModelResource[article, createArticleInput, updateArticleInput]{
		Slug: "empty",
	}), admin.ErrInvalidSlug)

	res := newMemoryArticlesStore().resource()
	require.NoError(t, admin.Register(site, res))
	require.ErrorIs(t, admin.Register(site, res), admin.ErrDuplicateResource)
}

func TestAdminAPI_MetaFilteredCRUDAndRBAC(t *testing.T) {
	t.Parallel()

	store := newMemoryArticlesStore()
	ta := testkit.NewTestApp(t, testkit.WithApps(
		auth.NewApp(),
		admin.NewApp(admin.WithSiteOptions(admin.WithTitle("Editorial Admin"))),
		&blogRegistrarApp{store: store},
	))

	idStore := app.MustResolve[*identity.Store](ta.Engine())
	permSvc := app.MustResolve[*perm.Service](ta.Engine())
	ctx := t.Context()

	// Create 4 accounts: regular user, inactive staff, read-only staff, and superuser.
	regularUser := &identity.Identity{State: identity.StateActive, Traits: json.RawMessage(`{"email":"user@example.com"}`)}
	require.NoError(t, idStore.Create(ctx, regularUser))

	inactiveStaff := &identity.Identity{State: identity.StateInactive, IsStaff: true, Traits: json.RawMessage(`{"email":"inactive@example.com"}`)}
	require.NoError(t, idStore.Create(ctx, inactiveStaff))

	viewerStaff := &identity.Identity{State: identity.StateActive, IsStaff: true, Traits: json.RawMessage(`{"email":"viewer@example.com"}`)}
	require.NoError(t, idStore.Create(ctx, viewerStaff))

	noPermStaff := &identity.Identity{State: identity.StateActive, IsStaff: true, Traits: json.RawMessage(`{"email":"noperm@example.com"}`)}
	require.NoError(t, idStore.Create(ctx, noPermStaff))

	superuser := &identity.Identity{State: identity.StateActive, IsStaff: true, IsSuperuser: true, Traits: json.RawMessage(`{"email":"root@example.com"}`)}
	require.NoError(t, idStore.Create(ctx, superuser))

	// Grant blog.view (only!) to viewerStaff.
	role, err := permSvc.CreateRole(ctx, "editor-viewer", "Read-only blog admin")
	require.NoError(t, err)
	require.NoError(t, permSvc.GrantPermissionToRole(ctx, role.Name, "blog.view"))
	require.NoError(t, permSvc.AssignRole(ctx, viewerStaff.ID, role.Name))

	t.Run("broken access control enforcement", func(t *testing.T) {
		// Unauthenticated -> 401.
		ta.Client().Get(t, "/admin/meta").RequireStatus(t, http.StatusUnauthorized).Problem(t)
		ta.Client().Get(t, "/admin/articles").RequireStatus(t, http.StatusUnauthorized).Problem(t)

		// Regular non-staff user -> 403.
		userClient := testkit.ForceAuthenticate(ta.Client(), regularUser, nil)
		userClient.Get(t, "/admin/meta").RequireStatus(t, http.StatusForbidden).Problem(t)
		userClient.Get(t, "/admin/articles").RequireStatus(t, http.StatusForbidden).Problem(t)

		// Inactive staff -> 403.
		inactiveClient := testkit.ForceAuthenticate(ta.Client(), inactiveStaff, nil)
		inactiveClient.Get(t, "/admin/meta").RequireStatus(t, http.StatusForbidden).Problem(t)

		// Staff without blog.* permissions -> /admin/meta omits articles, direct calls return 403.
		noPermClient := testkit.ForceAuthenticate(ta.Client(), noPermStaff, nil)
		metaResp, resp := testkit.Get[admin.SiteMeta](t, noPermClient, "/admin/meta")
		resp.RequireStatus(t, http.StatusOK)
		assert.Empty(t, metaResp.Resources)
		noPermClient.Get(t, "/admin/meta/articles").RequireStatus(t, http.StatusForbidden).Problem(t)
		noPermClient.Get(t, "/admin/articles").RequireStatus(t, http.StatusForbidden).Problem(t)
	})

	t.Run("staff with blog.view sees scoped capabilities and enforces BOLA", func(t *testing.T) {
		viewerClient := testkit.ForceAuthenticate(ta.Client(), viewerStaff, nil)

		meta, resp := testkit.Get[admin.SiteMeta](t, viewerClient, "/admin/meta")
		resp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, "Editorial Admin", meta.Title)
		require.Len(t, meta.Resources, 1)

		artMeta := meta.Resources[0]
		assert.Equal(t, "articles", artMeta.Slug)
		assert.Equal(t, "/admin/articles", artMeta.Endpoint)
		assert.True(t, artMeta.Capabilities.List)
		assert.True(t, artMeta.Capabilities.Get)
		assert.False(t, artMeta.Capabilities.Create)
		assert.False(t, artMeta.Capabilities.Update)
		assert.False(t, artMeta.Capabilities.Delete)
		assert.Nil(t, artMeta.CreateSchema, "create_schema omitted when caller cannot create")
		assert.Nil(t, artMeta.UpdateSchema, "update_schema omitted when caller cannot update")

		// Can list and get unlocked article.
		page, listResp := testkit.Get[pagination.OffsetPage[article]](t, viewerClient, "/admin/articles?status=published")
		listResp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, 1, page.Total)
		assert.Equal(t, "Alpha Guide", page.Items[0].Title)

		got, getResp := testkit.Get[article](t, viewerClient, "/admin/articles/1")
		getResp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, "Alpha Guide", got.Title)

		// BOLA check: locked article #3 denied for non-superuser staff.
		viewerClient.Get(t, "/admin/articles/3").RequireStatus(t, http.StatusForbidden).Problem(t)

		// Mutating actions denied with 403.
		viewerClient.Post(t, "/admin/articles", createArticleInput{Title: "Blocked", Status: "draft"}).
			RequireStatus(t, http.StatusForbidden).Problem(t)
		viewerClient.Patch(t, "/admin/articles/1", map[string]any{"title": "Blocked"}).
			RequireStatus(t, http.StatusForbidden).Problem(t)
		viewerClient.Delete(t, "/admin/articles/1").
			RequireStatus(t, http.StatusForbidden).Problem(t)
	})

	t.Run("superuser schema metadata, filtered CRUD, and mass assignment rejection", func(t *testing.T) {
		rootClient := testkit.ForceAuthenticate(ta.Client(), superuser, nil)

		// /admin/meta/{resource} exposes full JSON Schema 2020-12 and create/update schemas.
		artMeta, resp := testkit.Get[admin.ResourceMeta](t, rootClient, "/admin/meta/articles")
		resp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, admin.Capabilities{List: true, Get: true, Create: true, Update: true, Delete: true}, artMeta.Capabilities)
		assert.Equal(t, []string{"id", "title", "status", "created_at"}, artMeta.ListDisplay)
		assert.Equal(t, []string{"title", "body"}, artMeta.SearchFields)
		assert.Equal(t, []string{"title", "created_at"}, artMeta.SortFields)
		assert.Equal(t, "-created_at", artMeta.DefaultSort)
		require.NotNil(t, artMeta.Schema)
		assert.True(t, artMeta.Schema.Properties["id"].ReadOnly)
		assert.Equal(t, "Article Title", artMeta.Schema.Properties["title"].Title)
		assert.Equal(t, "textarea", artMeta.Schema.Properties["body"].Widget)
		assert.NotContains(t, artMeta.Schema.Properties, "secret_tag", "hidden fields must not appear in schema")
		require.NotNil(t, artMeta.CreateSchema)
		assert.Equal(t, false, artMeta.CreateSchema.AdditionalProperties)
		assert.Equal(t, []any{"draft", "published", "archived"}, artMeta.CreateSchema.Properties["status"].Enum)
		require.NotNil(t, artMeta.UpdateSchema)

		// Filtered + searched + sorted list.
		page, listResp := testkit.Get[pagination.OffsetPage[article]](t, rootClient, "/admin/articles?status__in=draft,published&sort=title")
		listResp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, 2, page.Total)
		assert.Equal(t, "Alpha Guide", page.Items[0].Title)
		assert.Equal(t, "Beta Draft", page.Items[1].Title)

		searched, searchResp := testkit.Get[pagination.OffsetPage[article]](t, rootClient, "/admin/articles?q=Beta")
		searchResp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, 1, searched.Total)
		assert.Equal(t, "2", searched.Items[0].ID)

		// Invalid filter / sort field rejected with 422.
		rootClient.Get(t, "/admin/articles?injected_col=1").RequireStatus(t, http.StatusUnprocessableEntity).Problem(t)
		rootClient.Get(t, "/admin/articles?sort=nonexistent").RequireStatus(t, http.StatusUnprocessableEntity).Problem(t)

		// Mass assignment rejection: unknown or readonly fields rejected with 422.
		maProb := rootClient.Post(t, "/admin/articles", map[string]any{
			"title":  "Valid Title",
			"status": "draft",
			"locked": true,
		}).RequireStatus(t, http.StatusUnprocessableEntity).Problem(t)
		assert.Contains(t, maProb.Errors, "locked")

		unknownProb := rootClient.Post(t, "/admin/articles", map[string]any{
			"title":        "Valid Title",
			"status":       "draft",
			"is_superuser": true,
		}).RequireStatus(t, http.StatusUnprocessableEntity).Problem(t)
		assert.Contains(t, unknownProb.Errors, "is_superuser")

		// Full CRUD lifecycle: Create -> Get -> Patch -> Put -> Delete -> 404.
		created, createResp := testkit.Post[article](t, rootClient, "/admin/articles", createArticleInput{
			Title:  "Gamma Launch",
			Body:   "Hello Butterfly",
			Status: "draft",
		})
		createResp.RequireStatus(t, http.StatusCreated)
		assert.NotEmpty(t, created.ID)
		assert.Equal(t, "Gamma Launch", created.Title)

		newStatus := "published"
		updated, patchResp := testkit.Patch[article](t, rootClient, "/admin/articles/"+created.ID, updateArticleInput{
			Status: &newStatus,
		})
		patchResp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, "published", updated.Status)
		assert.Equal(t, "Gamma Launch", updated.Title)

		newTitle := "Gamma Updated"
		replaced, putResp := testkit.Put[article](t, rootClient, "/admin/articles/"+created.ID, updateArticleInput{
			Title: &newTitle,
		})
		putResp.RequireStatus(t, http.StatusOK)
		assert.Equal(t, "Gamma Updated", replaced.Title)

		rootClient.Delete(t, "/admin/articles/"+created.ID).RequireStatus(t, http.StatusNoContent)
		rootClient.Get(t, "/admin/articles/"+created.ID).RequireStatus(t, http.StatusNotFound).Problem(t)

		// Superuser can access locked record #3.
		locked, lockedResp := testkit.Get[article](t, rootClient, "/admin/articles/3")
		lockedResp.RequireStatus(t, http.StatusOK)
		assert.True(t, locked.Locked)
	})

	t.Run("OpenAPI 3.1 documents admin meta and CRUD routes", func(t *testing.T) {
		doc, resp := testkit.Get[openapi.Document](t, ta.Client(), "/openapi.json")
		resp.RequireStatus(t, http.StatusOK)
		assert.Contains(t, doc.Paths, "/admin/meta")
		assert.Contains(t, doc.Paths, "/admin/meta/{resource}")
		assert.Contains(t, doc.Paths, "/admin/articles")
		assert.Contains(t, doc.Paths, "/admin/articles/{id}")
		patchOp := doc.Paths["/admin/articles/{id}"]["patch"]
		require.NotNil(t, patchOp)
		require.Len(t, patchOp.Parameters, 1)
		assert.Equal(t, "id", patchOp.Parameters[0].Name)
		assert.Equal(t, "path", patchOp.Parameters[0].In)
	})
}

func TestAdminAPI_RequireAAL2AndDeployCheck(t *testing.T) {
	t.Parallel()

	store := newMemoryArticlesStore()
	ta := testkit.NewTestApp(t, testkit.WithApps(
		admin.NewApp(
			admin.WithSiteOptions(admin.WithRequireAAL2(true)),
			admin.WithResources(store.resource()),
		),
	))

	root := &identity.Identity{ID: "u-root", State: identity.StateActive, IsStaff: true, IsSuperuser: true}

	// AAL1 session rejected with aal2-required.
	aal1Client := testkit.ForceAuthenticate(ta.Client(), root, nil)
	prob := aal1Client.Get(t, "/admin/meta").RequireStatus(t, http.StatusForbidden).Problem(t)
	assert.Equal(t, "https://butterfly.dev/problems/aal2-required", prob.Type)

	// AAL2 session succeeds.
	aal2Client := testkit.ForceAuthenticateAAL2(ta.Client(), root)
	aal2Client.Get(t, "/admin/meta").RequireStatus(t, http.StatusOK)

	// Deploy check passes cleanly without admin.W001 when RequireAAL2 is enabled.
	reg := app.MustResolve[*checks.Registry](ta.Engine())
	report := reg.Run(t.Context(), ta.Engine(), checks.RunOptions{Deploy: true, Tags: []string{checks.TagAdmin}})
	assert.Empty(t, report.Messages)
}
