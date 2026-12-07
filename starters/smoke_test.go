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

package starters_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/starters"
)

func butterflyRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok)
	return filepath.Clean(filepath.Join(filepath.Dir(file), ".."))
}

func runGoCmd(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go %s failed:\n%s", strings.Join(args, " "), string(out))
	return string(out)
}

// TestScaffoldSmokeGate verifies every built-in (starter, template) pair
// end-to-end by scaffolding a standalone Go module into a temp directory and
// running go test -race, migrate, seed (twice for idempotency), check,
// openapi export (verifying zero HTML route leakage), and startapp.
func TestScaffoldSmokeGate(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping end-to-end scaffold smoke gate in -short mode")
	}

	repoRoot := butterflyRepoRoot(t)
	rootGoSum, err := os.ReadFile(filepath.Join(repoRoot, "go.sum"))
	require.NoError(t, err)

	for _, st := range starters.List() {
		for _, tmpl := range st.Templates {
			name := st.Name + "/" + tmpl
			t.Run(name, func(t *testing.T) {
				projDir := filepath.Join(t.TempDir(), "smoke-"+st.Name+"-"+tmpl)
				_, err := starters.Scaffold(starters.Options{
					ProjectName:      "smoke-demo",
					ModulePath:       "example.com/smoke-demo",
					Starter:          st.Name,
					Template:         tmpl,
					OutputDir:        projDir,
					ButterflyReplace: repoRoot,
				})
				require.NoError(t, err)

				// Seed go.sum from repo root so `go mod tidy` resolves offline from local module cache.
				require.NoError(t, os.WriteFile(filepath.Join(projDir, "go.sum"), rootGoSum, 0o600))
				runGoCmd(t, projDir, nil, "mod", "tidy")

				// 1. Generated project's own unit/integration test suite passes with -race.
				runGoCmd(t, projDir, nil, "test", "-race", "./...")

				// 2. Build the generated single binary once and run CLI lifecycle commands.
				binPath := filepath.Join(projDir, "smoke-demo")
				if runtime.GOOS == "windows" {
					binPath += ".exe"
				}
				runGoCmd(t, projDir, nil, "build", "-o", binPath, ".")

				dbPath := filepath.Join(projDir, "smoke.db")
				env := append(os.Environ(),
					"BUTTERFLY_DATABASE_DRIVER=sqlite",
					"BUTTERFLY_DATABASE_DSN="+dbPath,
				)
				runBin := func(args ...string) string {
					cmd := exec.CommandContext(t.Context(), binPath, args...)
					cmd.Dir = projDir
					cmd.Env = env
					var stdout, stderr bytes.Buffer
					cmd.Stdout = &stdout
					cmd.Stderr = &stderr
					cmdErr := cmd.Run()
					require.NoError(t, cmdErr, "%s %s failed:\nstdout:\n%s\nstderr:\n%s", binPath, strings.Join(args, " "), stdout.String(), stderr.String())
					return stdout.String()
				}

				migrateOut := runBin("migrate")
				assert.Contains(t, migrateOut, "Applied")

				seedOut1 := runBin("seed")
				assert.Contains(t, seedOut1, "Seed complete")
				seedOut2 := runBin("seed")
				assert.Contains(t, seedOut2, "Seed complete")

				checkOut := runBin("check")
				assert.NotContains(t, checkOut, "[ERROR]")
				assert.NotContains(t, checkOut, "[CRITICAL]")

				// 3. Export OpenAPI 3.1 JSON and assert pure headless API contract.
				oaRaw := runBin("openapi", "export")
				var doc struct {
					OpenAPI string                    `json:"openapi"`
					Paths   map[string]map[string]any `json:"paths"`
				}
				require.NoError(t, json.Unmarshal([]byte(oaRaw), &doc))
				assert.Equal(t, "3.1.0", doc.OpenAPI)
				assert.Contains(t, doc.Paths, "/healthz")
				assert.Contains(t, doc.Paths, "/auth/register")
				assert.Contains(t, doc.Paths, "/auth/login")

				switch st.Name {
				case "minimal":
					assert.Contains(t, doc.Paths, "/api/v1/notes")
				case "dtc":
					for _, required := range []string{
						"/api/v1/products",
						"/api/v1/products/{slug}",
						"/api/v1/cart",
						"/api/v1/cart/items",
						"/api/v1/cart/promo",
						"/api/v1/checkout",
						"/api/v1/payments/webhook/{provider}",
						"/api/v1/orders",
						"/api/v1/orders/{id}",
					} {
						assert.Contains(t, doc.Paths, required, "missing expected DTC OpenAPI path %q", required)
					}
				case "service":
					for _, required := range []string{
						"/api/v1/services",
						"/api/v1/services/{slug}",
						"/api/v1/providers",
						"/api/v1/slots",
						"/api/v1/slots/hold",
						"/api/v1/bookings",
						"/api/v1/bookings/{id}",
						"/api/v1/bookings/{id}/reschedule",
						"/api/v1/bookings/{id}/cancel",
						"/api/v1/packages",
						"/api/v1/packages/{slug}/purchase",
						"/api/v1/credits",
						"/api/v1/payments/webhook/{provider}",
						"/api/v1/staff/bookings",
						"/api/v1/staff/bookings/{id}/status",
						"/api/v1/staff/providers/{id}/availability",
						"/api/v1/staff/providers/{id}/overrides",
					} {
						assert.Contains(t, doc.Paths, required, "missing expected service OpenAPI path %q", required)
					}
				case "food-delivery":
					for _, required := range []string{
						"/realtime/events",
						"/api/v1/menu",
						"/api/v1/zones/check",
						"/api/v1/cart",
						"/api/v1/cart/items",
						"/api/v1/cart/mode",
						"/api/v1/cart/items/{id}",
						"/api/v1/checkout",
						"/api/v1/payments/webhook/{provider}",
						"/api/v1/orders",
						"/api/v1/orders/{id}",
						"/api/v1/kitchen/tickets",
						"/api/v1/kitchen/tickets/{id}/advance",
						"/api/v1/kitchen/throttle",
					} {
						assert.Contains(t, doc.Paths, required, "missing expected food-delivery OpenAPI path %q", required)
					}
				}

				// HTML/HTMX/static routes must NEVER leak into OpenAPI.
				for _, forbidden := range []string{
					"/",
					"/login",
					"/register",
					"/logout",
					"/notes",
					"/cart",
					"/cart/badge",
					"/checkout",
					"/orders",
					"/orders/{id}",
					"/orders/{id}/tracker",
					"/menu/{id}/customize",
					"/menu/{id}/price",
					"/menu/mode-bar",
					"/mode",
					"/kitchen",
					"/kitchen/board",
					"/kitchen/tickets/{id}/advance",
					"/kitchen/throttle",
					"/products/{slug}",
					"/products/{slug}/variant",
					"/services/{slug}",
					"/services/{slug}/slots",
					"/book",
					"/bookings",
					"/bookings/{id}",
					"/staff/schedule",
					"/static/{path...}",
				} {
					assert.NotContains(t, doc.Paths, forbidden, "HTML/static route %q leaked into OpenAPI", forbidden)
				}

				// 4. Scaffold a new pluggable app inside the generated project and verify its tests pass.
				_, err = starters.ScaffoldApp(starters.AppOptions{
					AppName:   "billing",
					OutputDir: filepath.Join(projDir, "internal", "billing"),
					Template:  tmpl,
				})
				require.NoError(t, err)
				runGoCmd(t, projDir, nil, "test", "-race", "./internal/billing/...")
			})
		}
	}
}
