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

package perm

import (
	"context"
	"fmt"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/session"
)

// Policy evaluates object-level authorization decisions on domain object T,
// preventing Broken Object Level Authorization (BOLA / IDOR).
type Policy[T any] interface {
	Can(ctx context.Context, actor *identity.Identity, action string, resource T) (bool, error)
}

// PolicyFunc adapts a plain function to Policy[T].
type PolicyFunc[T any] func(ctx context.Context, actor *identity.Identity, action string, resource T) (bool, error)

// Can invokes f.
func (f PolicyFunc[T]) Can(ctx context.Context, actor *identity.Identity, action string, resource T) (bool, error) {
	return f(ctx, actor, action, resource)
}

// OwnerPolicy returns a Policy[T] that permits any action when actor.ID matches
// the owner ID extracted from resource.
func OwnerPolicy[T any](ownerID func(T) string) Policy[T] {
	return PolicyFunc[T](func(_ context.Context, actor *identity.Identity, _ string, resource T) (bool, error) {
		if actor == nil || !actor.IsActive() || ownerID == nil {
			return false, nil
		}
		id := ownerID(resource)
		return id != "" && actor.ID == id, nil
	})
}

// Authorize checks whether the authenticated actor in ctx is permitted to perform
// action on resource according to policy. Active superusers automatically bypass
// policy denial. Returns an RFC 9457 *api.Problem (401 or 403) when denied.
func Authorize[T any](ctx context.Context, policy Policy[T], action string, resource T) error {
	actor, ok := session.IdentityFromContext(ctx)
	if !ok {
		return api.Unauthorized("authentication is required").
			WithType("https://butterfly.dev/problems/unauthenticated")
	}
	if !actor.IsActive() {
		return api.Forbidden("account is inactive").
			WithType("https://butterfly.dev/problems/forbidden")
	}
	if actor.IsSuperuser {
		return nil
	}
	if policy == nil {
		return api.Forbidden("access denied").
			WithType("https://butterfly.dev/problems/permission-denied")
	}
	allowed, err := policy.Can(ctx, actor, action, resource)
	if err != nil {
		return err
	}
	if !allowed {
		return api.Forbidden(fmt.Sprintf("not authorized to perform %q on this resource", action)).
			WithType("https://butterfly.dev/problems/permission-denied")
	}
	return nil
}
