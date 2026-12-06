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
	"fmt"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"butterfly/starters"
)

// NewRootCommand constructs the standalone `butterfly` project scaffolder CLI.
func NewRootCommand(ver string) *cobra.Command {
	if strings.TrimSpace(ver) == "" {
		ver = "dev"
	}

	root := &cobra.Command{
		Use:           "butterfly",
		Short:         "Butterfly framework project scaffolder and starter generator",
		Long:          "Butterfly generates single-binary Go applications combining Ory-inspired auth, SQLite/Postgres parity, OpenAPI 3.1, and optional zero-build HTMX UIs.",
		Version:       ver,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(
		newStartersCommand(),
		newStartProjectCommand(),
		newStartAppCommand(),
	)
	return root
}

func newStartersCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "starters",
		Short: "List available graded project starters",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			if _, err := fmt.Fprintln(tw, "LEVEL\tNAME\tTEMPLATES\tDESCRIPTION"); err != nil {
				return err
			}
			for _, st := range starters.List() {
				if _, err := fmt.Fprintf(
					tw,
					"%d\t%s\t%s\t%s\n",
					st.Level,
					st.Name,
					strings.Join(st.Templates, ", "),
					st.Summary,
				); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}
}

func newStartProjectCommand() *cobra.Command {
	var (
		starterName      string
		templateFlavor   string
		modulePath       string
		outputDir        string
		butterflyModule  string
		butterflyReplace string
		force            bool
	)

	cmd := &cobra.Command{
		Use:   "startproject <project-name>",
		Short: "Scaffold a new Butterfly project from a starter template",
		Example: "  butterfly startproject myshop --starter minimal --template htmx\n" +
			"  butterfly startproject myapi --starter minimal --template headless --module github.com/acme/myapi",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			projectName := strings.TrimSpace(args[0])
			outDir := strings.TrimSpace(outputDir)
			if outDir == "" {
				outDir = projectName
			}

			res, err := starters.Scaffold(starters.Options{
				ProjectName:      projectName,
				ModulePath:       modulePath,
				Starter:          starterName,
				Template:         templateFlavor,
				OutputDir:        outDir,
				ButterflyModule:  butterflyModule,
				ButterflyReplace: butterflyReplace,
				Force:            force,
			})
			if err != nil {
				return err
			}

			displayDir := outDir
			if rel, relErr := filepath.Rel(".", res.OutputDir); relErr == nil && !strings.HasPrefix(rel, "..") {
				displayDir = rel
			}

			out := cmd.OutOrStdout()
			_, err = fmt.Fprintf(out,
				"Created %s (%d files) using starter %q (%s)\n\nNext steps:\n  cd %s\n  go mod tidy\n  go run . migrate\n  go run . seed\n  go run . serve\n",
				res.OutputDir,
				len(res.Files),
				starterName,
				templateFlavor,
				displayDir,
			)
			return err
		},
	}

	cmd.Flags().StringVar(&starterName, "starter", "minimal", "starter blueprint to scaffold (run `butterfly starters` to list)")
	cmd.Flags().StringVar(&templateFlavor, "template", starters.TemplateHTMX, "UI/API flavor (htmx or headless)")
	cmd.Flags().StringVar(&modulePath, "module", "", "Go module path for the generated go.mod (defaults to lowercase project name)")
	cmd.Flags().StringVar(&outputDir, "dir", "", "target output directory (defaults to ./<project-name>)")
	cmd.Flags().StringVar(&butterflyModule, "butterfly-module", starters.DefaultButterflyModule, "Butterfly Go module import path")
	cmd.Flags().StringVar(&butterflyReplace, "butterfly-replace", "", "optional local filesystem path for a go.mod replace directive")
	cmd.Flags().BoolVar(&force, "force", false, "allow scaffolding into a non-empty directory")
	return cmd
}

func newStartAppCommand() *cobra.Command {
	var (
		outputDir       string
		templateFlavor  string
		importPath      string
		butterflyModule string
		force           bool
	)

	cmd := &cobra.Command{
		Use:     "startapp <app-name>",
		Short:   "Scaffold a new pluggable Butterfly app.App module inside an existing project",
		Example: "  butterfly startapp billing --template htmx",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			appName := strings.TrimSpace(args[0])

			res, err := starters.ScaffoldApp(starters.AppOptions{
				AppName:         appName,
				OutputDir:       outputDir,
				ImportPath:      importPath,
				Template:        templateFlavor,
				ButterflyModule: butterflyModule,
				Force:           force,
			})
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			_, err = fmt.Fprintf(out,
				"Created Butterfly app %q at %s (%d files)\n\nWire it in app.go:\n  %s.New(),\n",
				appName,
				res.OutputDir,
				len(res.Files),
				strings.ToLower(strings.ReplaceAll(appName, "-", "")),
			)
			return err
		},
	}

	cmd.Flags().StringVar(&outputDir, "dir", "", "target directory (defaults to ./internal/<app-name>)")
	cmd.Flags().StringVar(&templateFlavor, "template", starters.TemplateHTMX, "UI/API flavor (htmx or headless)")
	cmd.Flags().StringVar(&importPath, "import-path", "", "explicit Go import path for generated tests (auto-detected from go.mod when omitted)")
	cmd.Flags().StringVar(&butterflyModule, "butterfly-module", starters.DefaultButterflyModule, "Butterfly Go module import path")
	cmd.Flags().BoolVar(&force, "force", false, "allow scaffolding into a non-empty directory")
	return cmd
}
