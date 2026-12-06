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

package perm_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/perm"
	"butterfly/testkit"
)

type article struct {
	ID      string `json:"id"`
	OwnerID string `json:"owner_id"`
	Title   string `json:"title"`
}

func TestRolesPermissionsMiddlewareAndObjectPolicies(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	ta := testkit.NewTestApp(t, testkit.WithMigrations(
		identity.Migration(),
		perm.Migration(),
	))

	idStore, err := identity.NewStore(ta.DB())
	require.NoError(t, err)
	permSvc, err := perm.NewService(ta.DB())
	require.NoError(t, err)

	// Create three identities: regular reader, editor with role, and superuser.
	reader := &identity.Identity{State: identity.StateActive, Traits: json.RawMessage(`{"email":"reader@example.com"}`)}
	editor := &identity.Identity{State: identity.StateActive, Traits: json.RawMessage(`{"email":"editor@example.com"}`)}
	admin := &identity.Identity{State: identity.StateActive, IsSuperuser: true, IsStaff: true, Traits: json.RawMessage(`{"email":"admin@example.com"}`)}
	require.NoError(t, idStore.Create(ctx, reader))
	require.NoError(t, idStore.Create(ctx, editor))
	require.NoError(t, idStore.Create(ctx, admin))

	// Invalid codenames rejected.
	_, err = permSvc.EnsurePermission(ctx, "no-dot", "")
	assert.ErrorIs(t, err, perm.ErrInvalidCodename)

	// Create editor role and grant posts.write.
	_, err = permSvc.CreateRole(ctx, "editor", "Can create and edit posts")
	require.NoError(t, err)
	require.NoError(t, permSvc.GrantPermissionToRole(ctx, "editor", "posts.write", "posts.read"))
	require.NoError(t, permSvc.AssignRole(ctx, editor.ID, "editor"))

	perms, err := permSvc.PermissionsForIdentity(ctx, editor.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"posts.read", "posts.write"}, perms)

	// Register protected routes: RBAC route, AAL2 route, and BOLA-protected object route.
	articles := map[string]article{
		"a1": {ID: "a1", OwnerID: reader.ID, Title: "Reader's Post"},
		"a2": {ID: "a2", OwnerID: editor.ID, Title: "Editor's Post"},
	}
	ownerPolicy := perm.OwnerPolicy(func(a article) string { return a.OwnerID })

	type okResp struct {
		OK bool `json:"ok"`
	}
	require.NoError(t, api.Post(ta.Router(), "/posts", func(_ context.Context, _ api.Empty) (okResp, error) {
		return okResp{OK: true}, nil
	}, api.WithRouteMiddleware(perm.Require(permSvc, "posts.write"))))

	require.NoError(t, api.Post(ta.Router(), "/vault/transfer", func(_ context.Context, _ api.Empty) (okResp, error) {
		return okResp{OK: true}, nil
	}, api.WithRouteMiddleware(perm.RequireAAL2())))

	type getArticleReq struct {
		ID string `path:"id"`
	}
	require.NoError(t, api.Get(ta.Router(), "/articles/{id}", func(ctx context.Context, req getArticleReq) (article, error) {
		art, ok := articles[req.ID]
		if !ok {
			return article{}, api.NotFound("article not found")
		}
		if err := perm.Authorize(ctx, ownerPolicy, "read", art); err != nil {
			return article{}, err
		}
		return art, nil
	}))

	// 1. Unauthenticated -> RFC 9457 401.
	ta.Client().Post(t, "/posts", nil).RequireStatus(t, http.StatusUnauthorized).Problem(t)
	ta.Client().Post(t, "/vault/transfer", nil).RequireStatus(t, http.StatusUnauthorized).Problem(t)
	ta.Client().Get(t, "/articles/a1").RequireStatus(t, http.StatusUnauthorized).Problem(t)

	// 2. Reader lacks posts.write -> RFC 9457 403.
	readerClient := testkit.ForceAuthenticate(ta.Client(), reader, nil)
	p := readerClient.Post(t, "/posts", nil).RequireStatus(t, http.StatusForbidden).Problem(t)
	assert.Contains(t, p.Detail, "posts.write")

	// 3. Editor role has posts.write -> 200 OK.
	editorClient := testkit.ForceAuthenticate(ta.Client(), editor, nil)
	editorClient.Post(t, "/posts", nil).RequireStatus(t, http.StatusOK)

	// 4. Superuser bypasses explicit role assignment -> 200 OK.
	adminClient := testkit.ForceAuthenticate(ta.Client(), admin, nil)
	adminClient.Post(t, "/posts", nil).RequireStatus(t, http.StatusOK)

	// 5. RequireAAL2 rejects AAL1 with 403 aal2-required, allows AAL2.
	aal1Resp := editorClient.Post(t, "/vault/transfer", nil).RequireStatus(t, http.StatusForbidden)
	assert.Contains(t, aal1Resp.Problem(t).Type, "aal2-required")
	testkit.ForceAuthenticateAAL2(ta.Client(), editor).Post(t, "/vault/transfer", nil).RequireStatus(t, http.StatusOK)

	// 6. Object-level policy (BOLA defense): owner passes, non-owner denied, superuser passes.
	readerClient.Get(t, "/articles/a1").RequireStatus(t, http.StatusOK)
	readerClient.Get(t, "/articles/a2").RequireStatus(t, http.StatusForbidden).Problem(t)
	adminClient.Get(t, "/articles/a2").RequireStatus(t, http.StatusOK)

	// 7. Inactive superuser MUST NOT bypass authorization!
	inactiveAdmin := *admin
	inactiveAdmin.State = identity.StateInactive
	testkit.ForceAuthenticate(ta.Client(), &inactiveAdmin, nil).Post(t, "/posts", nil).RequireStatus(t, http.StatusForbidden)
}
