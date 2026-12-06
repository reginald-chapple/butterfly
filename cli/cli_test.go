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

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/app"
	"butterfly/checks"
	"butterfly/cli"
	"butterfly/config"
	"butterfly/db/migrate"
	"butterfly/openapi"
)

type blogApp struct{}

func (blogApp) Name() string { return "blog" }

func (blogApp) RegisterRoutes(r *api.Router) error {
	return api.Get(r.Group("/api/v1"), "/posts/{id}",
		func(_ context.Context, req struct {
			ID string `path:"id" validate:"required"`
		}) (struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		}, error) {
			return struct {
				ID    string `json:"id"`
				Title string `json:"title"`
			}{ID: req.ID, Title: "Hello"}, nil
		},
		api.WithName("posts.get"),
		api.WithSummary("Get a blog post"),
		api.WithTags("posts"),
	)
}

func (blogApp) RegisterCommands(root *cobra.Command, _ *cli.Runtime) error {
	root.AddCommand(&cobra.Command{
		Use:   "seed",
		Short: "Seed sample blog posts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "seeded blog posts")
			return err
		},
	})
	return nil
}

func newTestCLI() *cobra.Command {
	return cli.New(cli.Options{
		Name:    "butterfly-test",
		Version: "0.1.0",
		Apps:    []app.App{blogApp{}},
		OpenAPI: openapi.Config{
			Title:   "Blog API",
			Version: "1.0.0",
		},
	})
}

func TestCLI_RoutesCommand(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	root := newTestCLI()

	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetArgs([]string{"routes"})

	require.NoError(t, root.Execute())
	output := out.String()
	assert.Contains(t, output, "METHOD")
	assert.Contains(t, output, "GET")
	assert.Contains(t, output, "/api/v1/posts/{id}")
	assert.Contains(t, output, "posts.get")
	assert.Contains(t, output, "Get a blog post")
}

func TestCLI_OpenAPIExportStdoutAndFile(t *testing.T) {
	t.Setenv("DATABASE_URL", "")

	t.Run("export to stdout", func(t *testing.T) {
		root := newTestCLI()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"openapi", "export"})

		require.NoError(t, root.Execute())

		var doc openapi.Document
		require.NoError(t, json.Unmarshal(out.Bytes(), &doc))
		assert.Equal(t, "3.1.0", doc.OpenAPI)
		assert.Equal(t, "Blog API", doc.Info.Title)
		require.Contains(t, doc.Paths, "/api/v1/posts/{id}")
		assert.Equal(t, "posts.get", doc.Paths["/api/v1/posts/{id}"]["get"].OperationID)
	})

	t.Run("export to file", func(t *testing.T) {
		outFile := filepath.Join(t.TempDir(), "openapi.json")
		root := newTestCLI()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"openapi", "export", "--output", outFile})

		require.NoError(t, root.Execute())
		assert.Empty(t, out.String())

		raw, err := os.ReadFile(outFile)
		require.NoError(t, err)
		var doc openapi.Document
		require.NoError(t, json.Unmarshal(raw, &doc))
		assert.Equal(t, "3.1.0", doc.OpenAPI)
		assert.Contains(t, doc.Paths, "/api/v1/posts/{id}")
	})
}

func TestCLI_CheckCommand(t *testing.T) {
	t.Setenv("DATABASE_URL", "")

	t.Run("default dev config passes non-deploy check", func(t *testing.T) {
		root := newTestCLI()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"check"})

		require.NoError(t, root.Execute())
		assert.Contains(t, out.String(), "no issues")
	})

	t.Run("default dev config fails --deploy check", func(t *testing.T) {
		root := newTestCLI()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs([]string{"check", "--deploy"})

		err := root.Execute()
		require.ErrorIs(t, err, checks.ErrSystemCheckFailed)
		assert.Contains(t, out.String(), "security.E003")
		assert.Contains(t, out.String(), "security.E004")
	})
}

func TestCLI_CustomAppCommandRegistrar(t *testing.T) {
	root := newTestCLI()
	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetArgs([]string{"seed"})

	require.NoError(t, root.Execute())
	assert.Equal(t, "seeded blog posts\n", out.String())
}

func TestCLI_ServeCommandStartsAndCancelsCleanly(t *testing.T) {
	t.Setenv("DATABASE_URL", "")

	// Grab a free ephemeral port for serve --port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	root := newTestCLI()
	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	root.SetArgs([]string{"serve", "--host", "127.0.0.1", "--port", fmt.Sprintf("%d", port)})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	require.NoError(t, root.ExecuteContext(ctx))
	assert.Contains(t, errBuf.String(), "http server listening")
}

type migratableApp struct{}

func (migratableApp) Name() string { return "notes" }

func (migratableApp) RegisterMigrations(r *migrate.Registry) error {
	return r.Register(
		migrate.Migration{
			App:         "notes",
			ID:          "0001_create_notes",
			Description: "Create notes table",
			UpSQL:       migrate.SQL{Shared: `CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);`},
			DownSQL:     migrate.SQL{Shared: `DROP TABLE notes;`},
		},
		migrate.Migration{
			App:          "notes",
			ID:           "0002_add_title",
			Description:  "Add title column",
			Dependencies: []migrate.Key{{App: "notes", ID: "0001_create_notes"}},
			UpSQL:        migrate.SQL{Shared: `ALTER TABLE notes ADD COLUMN title TEXT NOT NULL DEFAULT '';`},
			DownSQL:      migrate.SQL{Shared: `ALTER TABLE notes DROP COLUMN title;`},
		},
	)
}

func TestCLI_MigrateCommandsAndCheckIntegration(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	dbPath := filepath.Join(t.TempDir(), "cli_migrate.db")

	newMigCLI := func() *cobra.Command {
		return cli.New(cli.Options{
			Name: "butterfly-test",
			Apps: []app.App{migratableApp{}},
			ConfigOptions: []config.Option{
				config.WithOverrides(map[string]any{
					"database.driver": "sqlite",
					"database.dsn":    dbPath,
				}),
			},
		})
	}

	run := func(args ...string) (string, error) {
		root := newMigCLI()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), err
	}

	// 1. Status before applying shows both pending.
	out, err := run("migrate", "--status")
	require.NoError(t, err)
	assert.Contains(t, out, "[ ]")
	assert.Contains(t, out, "notes.0001_create_notes")
	assert.Contains(t, out, "notes.0002_add_title")

	// 2. Check fails with database.E001 while migrations are pending.
	out, err = run("check")
	require.ErrorIs(t, err, checks.ErrSystemCheckFailed)
	assert.Contains(t, out, migrate.CheckIDPendingMigrations)

	// 3. Apply all migrations.
	out, err = run("migrate")
	require.NoError(t, err)
	assert.Contains(t, out, "Applied notes.0001_create_notes")
	assert.Contains(t, out, "Applied notes.0002_add_title")

	// 4. Check now passes with zero issues.
	out, err = run("check")
	require.NoError(t, err)
	assert.Contains(t, out, "no issues")

	// 5. Status shows [X] applied.
	out, err = run("migrate", "--status")
	require.NoError(t, err)
	assert.Contains(t, out, "[X]")
	assert.NotContains(t, out, "[ ]")

	// 6. Roll back 1 step.
	out, err = run("migrate", "--rollback", "1")
	require.NoError(t, err)
	assert.Contains(t, out, "Rolled back notes.0002_add_title")
	assert.NotContains(t, out, "notes.0001_create_notes")

	// 7. Conflicting flags fail cleanly.
	_, err = run("migrate", "--status", "--rollback", "1")
	require.Error(t, err)
}
