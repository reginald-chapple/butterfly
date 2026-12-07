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

package main

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCLIStartersStartProjectAndStartApp(t *testing.T) {
	t.Parallel()

	// 1. `butterfly starters` prints graded catalog.
	var listOut bytes.Buffer
	root := NewRootCommand("0.1.0-test")
	root.SetOut(&listOut)
	root.SetErr(&listOut)
	root.SetArgs([]string{"starters"})
	require.NoError(t, root.Execute())
	assert.Contains(t, listOut.String(), "LEVEL")
	assert.Contains(t, listOut.String(), "minimal")
	assert.Contains(t, listOut.String(), "dtc")
	assert.Contains(t, listOut.String(), "service")
	assert.Contains(t, listOut.String(), "food-delivery")
	assert.Contains(t, listOut.String(), "htmx, headless")

	// 2. `butterfly startproject` creates a project and prints Next steps.
	projDir := filepath.Join(t.TempDir(), "myshop")
	var projOut bytes.Buffer
	root = NewRootCommand("0.1.0-test")
	root.SetOut(&projOut)
	root.SetErr(&projOut)
	root.SetArgs([]string{
		"startproject", "myshop",
		"--starter", "minimal",
		"--template", "htmx",
		"--module", "example.com/myshop",
		"--dir", projDir,
	})
	require.NoError(t, root.Execute())
	assert.Contains(t, projOut.String(), "go run . migrate")
	assert.Contains(t, projOut.String(), "go run . seed")
	assert.Contains(t, projOut.String(), "go run . serve")

	// 3. `butterfly startapp` scaffolds an app inside the project.
	appDir := filepath.Join(projDir, "internal", "billing")
	var appOut bytes.Buffer
	root = NewRootCommand("0.1.0-test")
	root.SetOut(&appOut)
	root.SetErr(&appOut)
	root.SetArgs([]string{
		"startapp", "billing",
		"--dir", appDir,
		"--template", "htmx",
	})
	require.NoError(t, root.Execute())
	assert.Contains(t, appOut.String(), "billing.New()")

	// 4. Unknown starter exits with an error.
	var errOut bytes.Buffer
	root = NewRootCommand("0.1.0-test")
	root.SetOut(&errOut)
	root.SetErr(&errOut)
	root.SetArgs([]string{"startproject", "bad", "--starter", "unknown", "--dir", filepath.Join(t.TempDir(), "bad")})
	require.Error(t, root.Execute())
}
