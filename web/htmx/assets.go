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

package htmx

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"butterfly/api"
)

//go:embed static/*
var embeddedStatic embed.FS

// StaticFS returns the read-only filesystem containing Butterfly's vendored
// HTMX runtime (htmx.min.js), butterfly-htmx.js helper, and butterfly.css.
func StaticFS() fs.FS {
	sub, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		// embedded "static" directory is validated at compile time via //go:embed.
		panic(err)
	}
	return sub
}

// MountStatic serves Butterfly's embedded HTMX and CSS static assets under
// prefix (default "/static") on r, automatically excluded from OpenAPI 3.1
// generation and guarded with HTML-safe security headers.
func MountStatic(r *api.Router, prefix string) error {
	cleanPrefix := strings.TrimRight(strings.TrimSpace(prefix), "/")
	if cleanPrefix == "" {
		cleanPrefix = "/static"
	}
	if !strings.HasPrefix(cleanPrefix, "/") {
		cleanPrefix = "/" + cleanPrefix
	}

	fileServer := http.StripPrefix(cleanPrefix+"/", http.FileServerFS(StaticFS()))
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(w, req)
	})

	group := r.Group("", SecurityHeaders()).ExcludeOpenAPI()
	if err := group.HandleRaw(http.MethodGet, cleanPrefix+"/{path...}", handler, api.WithName("htmx.static.get")); err != nil {
		return err
	}
	return group.HandleRaw(http.MethodHead, cleanPrefix+"/{path...}", handler, api.WithName("htmx.static.head"))
}
