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

package testkit

import (
	"context"
	"time"

	"github.com/google/uuid"

	"butterfly/auth/identity"
	"butterfly/auth/session"
)

// ForceAuthenticate returns a cloned APIClient whose outgoing requests carry
// id and sess directly in context.Context without performing a login roundtrip,
// mirroring Django's APIClient.force_authenticate().
//
// If sess is nil, a synthetic active AAL1 session bound to id is created.
func ForceAuthenticate(c *APIClient, id *identity.Identity, sess *session.Session) *APIClient {
	if c == nil {
		return nil
	}
	baseCtx := c.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	if id != nil && id.State == "" {
		cp := *id
		cp.State = identity.StateActive
		id = &cp
	}

	if sess == nil && id != nil {
		now := time.Now().UTC()
		sess = &session.Session{
			ID:              uuid.NewString(),
			IdentityID:      id.ID,
			Active:          true,
			AAL:             session.AAL1,
			AMR:             []session.AuthenticationMethod{{Method: "testkit", AAL: session.AAL1, CompletedAt: now}},
			IssuedAt:        now,
			AuthenticatedAt: now,
			ExpiresAt:       now.Add(time.Hour),
			Identity:        id,
		}
	} else if sess != nil && sess.Identity == nil && id != nil {
		cp := *sess
		cp.Identity = id
		if cp.IdentityID == "" {
			cp.IdentityID = id.ID
		}
		sess = &cp
	}

	ctx := baseCtx
	if sess != nil {
		ctx = session.WithSession(ctx, sess)
	}
	if id != nil {
		ctx = session.WithIdentity(ctx, id)
	}
	return c.WithContext(ctx)
}

// ForceAuthenticateAAL2 is a convenience wrapper around ForceAuthenticate that
// synthesizes an active AAL2 session for id.
func ForceAuthenticateAAL2(c *APIClient, id *identity.Identity) *APIClient {
	now := time.Now().UTC()
	var idStr string
	if id != nil {
		idStr = id.ID
	}
	sess := &session.Session{
		ID:              uuid.NewString(),
		IdentityID:      idStr,
		Active:          true,
		AAL:             session.AAL2,
		AMR:             []session.AuthenticationMethod{{Method: "password", AAL: session.AAL1, CompletedAt: now}, {Method: "totp", AAL: session.AAL2, CompletedAt: now}},
		IssuedAt:        now,
		AuthenticatedAt: now,
		ExpiresAt:       now.Add(time.Hour),
		Identity:        id,
	}
	return ForceAuthenticate(c, id, sess)
}
