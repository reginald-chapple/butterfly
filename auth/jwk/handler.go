// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra
// (https://github.com/ory/hydra/jwk), Copyright © Ory Corp.
// Modifications: Adapted to Butterfly's typed api.Router and OpenAPI 3.1 metadata.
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

package jwk

import (
	"context"
	"net/http"

	"butterfly/api"
)

// WellKnownJWKSPath is the standard RFC 7517 / OIDC public JWKS discovery path.
const WellKnownJWKSPath = "/.well-known/jwks.json"

// RegisterRoutes mounts GET /.well-known/jwks.json on r, serving the public
// signing keyset for setName with cache-friendly headers and OpenAPI metadata.
func RegisterRoutes(r *api.Router, store *Store, setName string) error {
	setName = normalizeSetName(setName)
	cacheHeaderMW := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=300")
			next.ServeHTTP(w, req)
		})
	}
	return api.Get(r, WellKnownJWKSPath, func(ctx context.Context, _ api.Empty) (PublicJWKS, error) {
		return store.PublicJWKS(ctx, setName)
	},
		api.WithName("auth.jwks"),
		api.WithSummary("Get public JSON Web Key Set (JWKS)"),
		api.WithDescription("Returns active and recently rotated public signing keys for verifying Butterfly JWTs."),
		api.WithTags("auth"),
		api.WithRouteMiddleware(cacheHeaderMW),
	)
}
