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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/starters"
)

func TestRegistryListAndGet(t *testing.T) {
	t.Parallel()

	list := starters.List()
	require.GreaterOrEqual(t, len(list), 4)
	assert.Equal(t, "minimal", list[0].Name)
	assert.Equal(t, 0, list[0].Level)
	assert.Equal(t, "dtc", list[1].Name)
	assert.Equal(t, 1, list[1].Level)
	assert.Equal(t, "service", list[2].Name)
	assert.Equal(t, 2, list[2].Level)
	assert.Equal(t, "food-delivery", list[3].Name)
	assert.Equal(t, 3, list[3].Level)

	got, err := starters.Get("MINIMAL")
	require.NoError(t, err)
	assert.Equal(t, "minimal", got.Name)
	assert.True(t, got.SupportsTemplate(starters.TemplateHTMX))
	assert.True(t, got.SupportsTemplate(starters.TemplateHeadless))
	assert.False(t, got.SupportsTemplate("nonexistent"))

	gotDTC, err := starters.Get("DTC")
	require.NoError(t, err)
	assert.Equal(t, "dtc", gotDTC.Name)
	assert.Equal(t, 1, gotDTC.Level)
	assert.True(t, gotDTC.SupportsTemplate(starters.TemplateHTMX))
	assert.True(t, gotDTC.SupportsTemplate(starters.TemplateHeadless))

	gotService, err := starters.Get("SERVICE")
	require.NoError(t, err)
	assert.Equal(t, "service", gotService.Name)
	assert.Equal(t, 2, gotService.Level)
	assert.True(t, gotService.SupportsTemplate(starters.TemplateHTMX))
	assert.True(t, gotService.SupportsTemplate(starters.TemplateHeadless))

	gotFood, err := starters.Get("FOOD-DELIVERY")
	require.NoError(t, err)
	assert.Equal(t, "food-delivery", gotFood.Name)
	assert.Equal(t, 3, gotFood.Level)
	assert.True(t, gotFood.SupportsTemplate(starters.TemplateHTMX))
	assert.True(t, gotFood.SupportsTemplate(starters.TemplateHeadless))

	_, err = starters.Get("does-not-exist")
	assert.ErrorIs(t, err, starters.ErrUnknownStarter)
}

func TestScaffoldValidationAndGuards(t *testing.T) {
	t.Parallel()

	base := t.TempDir()

	// Invalid project names (including path traversal attempts).
	for _, badName := range []string{"", "../escape", "123bad", "has spaces", "a/b"} {
		_, err := starters.Scaffold(starters.Options{
			ProjectName: badName,
			OutputDir:   filepath.Join(base, "out"),
		})
		assert.ErrorIs(t, err, starters.ErrInvalidName, "name %q should be rejected", badName)
	}

	// Invalid module path.
	_, err := starters.Scaffold(starters.Options{
		ProjectName: "demo",
		ModulePath:  "github.com/../evil",
		OutputDir:   filepath.Join(base, "badmod"),
	})
	assert.ErrorIs(t, err, starters.ErrInvalidModulePath)

	// Unsupported template flavor.
	_, err = starters.Scaffold(starters.Options{
		ProjectName: "demo",
		Starter:     "minimal",
		Template:    "react",
		OutputDir:   filepath.Join(base, "badtmpl"),
	})
	assert.ErrorIs(t, err, starters.ErrUnsupportedFlavor)

	// Non-empty directory refused unless Force is true.
	occupied := filepath.Join(base, "occupied")
	require.NoError(t, os.MkdirAll(occupied, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(occupied, "existing.txt"), []byte("keep"), 0o600))

	_, err = starters.Scaffold(starters.Options{
		ProjectName: "demo",
		Starter:     "minimal",
		Template:    starters.TemplateHeadless,
		OutputDir:   occupied,
	})
	assert.ErrorIs(t, err, starters.ErrDirNotEmpty)

	res, err := starters.Scaffold(starters.Options{
		ProjectName: "demo",
		Starter:     "minimal",
		Template:    starters.TemplateHeadless,
		OutputDir:   occupied,
		Force:       true,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, res.Files)
}

func TestScaffoldMinimalHTMXAndHeadlessDelimiterSafety(t *testing.T) {
	t.Parallel()

	// 1. HTMX scaffold preserves Go html/template {{ ... }} while substituting [[ ... ]].
	htmxDir := filepath.Join(t.TempDir(), "my-shop")
	resHTMX, err := starters.Scaffold(starters.Options{
		ProjectName:      "my-shop",
		ModulePath:       "example.com/my-shop",
		Starter:          "minimal",
		Template:         starters.TemplateHTMX,
		OutputDir:        htmxDir,
		ButterflyReplace: "/local/butterfly",
	})
	require.NoError(t, err)
	assert.Contains(t, resHTMX.Files, ".gitignore")
	assert.Contains(t, resHTMX.Files, "web.go")
	assert.Contains(t, resHTMX.Files, "templates/layouts/base.html")
	assert.NotContains(t, resHTMX.Files, "web_stub.go")

	for _, f := range resHTMX.Files {
		assert.NotContains(t, f, ".tmpl", "rendered file %q should not retain .tmpl suffix", f)
	}

	baseHTML, err := os.ReadFile(filepath.Join(htmxDir, "templates/layouts/base.html"))
	require.NoError(t, err)
	assert.Contains(t, string(baseHTML), "My Shop")
	assert.Contains(t, string(baseHTML), "{{ if .Title }}")
	assert.Contains(t, string(baseHTML), "{{ csrfField .CSRFToken }}")
	assert.NotContains(t, string(baseHTML), "[[")

	goMod, err := os.ReadFile(filepath.Join(htmxDir, "go.mod"))
	require.NoError(t, err)
	assert.Contains(t, string(goMod), "module example.com/my-shop")
	assert.Contains(t, string(goMod), "replace butterfly => /local/butterfly")

	// 2. Headless scaffold includes web_stub.go and excludes HTMX templates.
	headlessDir := filepath.Join(t.TempDir(), "my-api")
	resHeadless, err := starters.Scaffold(starters.Options{
		ProjectName: "my-api",
		Starter:     "minimal",
		Template:    starters.TemplateHeadless,
		OutputDir:   headlessDir,
	})
	require.NoError(t, err)
	assert.Contains(t, resHeadless.Files, "web_stub.go")
	assert.NotContains(t, resHeadless.Files, "web.go")
	assert.NotContains(t, resHeadless.Files, "templates/layouts/base.html")
}

func TestScaffoldAppInfersImportPath(t *testing.T) {
	t.Parallel()

	projDir := filepath.Join(t.TempDir(), "store")
	_, err := starters.Scaffold(starters.Options{
		ProjectName: "store",
		ModulePath:  "example.com/store",
		Starter:     "minimal",
		Template:    starters.TemplateHTMX,
		OutputDir:   projDir,
	})
	require.NoError(t, err)

	appDir := filepath.Join(projDir, "internal", "billing")
	res, err := starters.ScaffoldApp(starters.AppOptions{
		AppName:   "billing",
		OutputDir: appDir,
		Template:  starters.TemplateHTMX,
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"app.go", "migrations.go", "app_test.go", "web.go"}, res.Files)

	testSrc, err := os.ReadFile(filepath.Join(appDir, "app_test.go"))
	require.NoError(t, err)
	assert.Contains(t, string(testSrc), `billing "example.com/store/internal/billing"`)
}
