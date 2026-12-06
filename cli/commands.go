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

package cli

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"butterfly/api"
	"butterfly/app"
	"butterfly/checks"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/openapi"
)

func newServeCommand(rt *Runtime) *cobra.Command {
	var (
		host       string
		port       int
		skipChecks bool
		noWorker   bool
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the HTTP API server (and in-process task worker pool)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			overrides := map[string]any{}
			if noWorker {
				overrides["tasks.run_workers"] = false
			}
			e, err := rt.BuildEngine(BuildOptions{
				Listen:        true,
				SkipChecks:    skipChecks,
				HostOverride:  host,
				PortOverride:  port,
				LogWriter:     cmd.ErrOrStderr(),
				FlagOverrides: overrides,
			})
			if err != nil {
				return err
			}
			return e.Run(cmd.Context())
		},
	}

	cmd.Flags().StringVar(&host, "host", "", "override server bind host")
	cmd.Flags().IntVar(&port, "port", 0, "override server bind port")
	cmd.Flags().BoolVar(&skipChecks, "skip-checks", false, "skip startup system checks")
	cmd.Flags().BoolVar(&noWorker, "no-worker", false, "disable the in-process background task worker pool")
	return cmd
}

func newCheckCommand(rt *Runtime) *cobra.Command {
	var (
		deploy      bool
		tags        []string
		silencedIDs []string
		failLevel   string
	)

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Run system checks across all installed apps",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			level, err := parseFailLevel(failLevel)
			if err != nil {
				return err
			}

			e, cleanup, err := rt.StartAndDefer(cmd.Context(), BuildOptions{
				Listen:        false,
				SkipChecks:    true,
				LogWriter:     cmd.ErrOrStderr(),
				FlagOverrides: map[string]any{"tasks.run_workers": false},
			})
			if err != nil {
				return err
			}
			defer cleanup()

			reg, ok := app.Resolve[*checks.Registry](e)
			if !ok {
				return fmt.Errorf("checks registry not available on engine")
			}

			report := reg.Run(cmd.Context(), e, checks.RunOptions{
				Deploy:      deploy,
				Tags:        tags,
				SilencedIDs: silencedIDs,
				FailLevel:   level,
			})

			if _, err := fmt.Fprintln(cmd.OutOrStdout(), report.Format()); err != nil {
				return err
			}
			return report.Err()
		},
	}

	cmd.Flags().BoolVar(&deploy, "deploy", false, "include deployment-only security checks")
	cmd.Flags().StringSliceVar(&tags, "tag", nil, "limit checks to specific tag(s) (repeatable)")
	cmd.Flags().StringSliceVar(&silencedIDs, "silence", nil, "silence specific check ID(s) (repeatable)")
	cmd.Flags().StringVar(&failLevel, "fail-level", "error", "minimum severity that exits non-zero (info, warning, error, critical)")
	return cmd
}

func newRoutesCommand(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "routes",
		Short: "Print all registered HTTP API routes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, cleanup, err := rt.StartAndDefer(cmd.Context(), BuildOptions{
				Listen:     false,
				SkipChecks: true,
				LogWriter:  cmd.ErrOrStderr(),
				FlagOverrides: map[string]any{
					"database.driver":   "sqlite",
					"database.dsn":      ":memory:",
					"tasks.run_workers": false,
				},
			})
			if err != nil {
				return err
			}
			defer cleanup()

			router, ok := app.Resolve[*api.Router](e)
			if !ok {
				return fmt.Errorf("api router not available on engine")
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			if _, err := fmt.Fprintln(tw, "METHOD\tPATTERN\tNAME\tSUMMARY"); err != nil {
				return err
			}
			for _, route := range router.Routes() {
				name := route.Name
				if name == "" {
					name = "-"
				}
				if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", route.Method, route.Pattern, name, route.Summary); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}
}

func newOpenAPICommand(rt *Runtime) *cobra.Command {
	parent := &cobra.Command{
		Use:   "openapi",
		Short: "Inspect and export the OpenAPI 3.1 specification",
	}

	var outputPath string
	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export the OpenAPI 3.1 JSON specification to stdout or a file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, cleanup, err := rt.StartAndDefer(cmd.Context(), BuildOptions{
				Listen:     false,
				SkipChecks: true,
				LogWriter:  cmd.ErrOrStderr(),
				FlagOverrides: map[string]any{
					"database.driver":   "sqlite",
					"database.dsn":      ":memory:",
					"tasks.run_workers": false,
				},
			})
			if err != nil {
				return err
			}
			defer cleanup()

			router, ok := app.Resolve[*api.Router](e)
			if !ok {
				return fmt.Errorf("api router not available on engine")
			}

			oaCfg, ok := app.Resolve[openapi.Config](e)
			if !ok {
				oaCfg = openapi.DefaultConfig()
			}

			doc := openapi.Generate(router.Routes(), oaCfg)
			data, err := openapi.MarshalJSONIndent(doc)
			if err != nil {
				return fmt.Errorf("marshaling openapi spec: %w", err)
			}
			data = append(data, '\n')

			if strings.TrimSpace(outputPath) != "" {
				if err := os.WriteFile(outputPath, data, 0o600); err != nil {
					return fmt.Errorf("writing openapi spec to %q: %w", outputPath, err)
				}
				return nil
			}
			_, err = cmd.OutOrStdout().Write(data)
			return err
		},
	}

	exportCmd.Flags().StringVarP(&outputPath, "output", "o", "", "write OpenAPI 3.1 JSON to file instead of stdout")
	parent.AddCommand(exportCmd)
	return parent
}

func newMigrateCommand(rt *Runtime) *cobra.Command {
	var (
		statusOnly bool
		rollbackN  int
	)

	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Apply, inspect, or roll back database migrations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rollbackSet := cmd.Flags().Changed("rollback")
			if statusOnly && rollbackSet {
				return fmt.Errorf("--status and --rollback cannot be used together")
			}
			if rollbackSet && rollbackN < 1 {
				return fmt.Errorf("--rollback must be >= 1 (got %d)", rollbackN)
			}

			e, cleanup, err := rt.StartAndDefer(cmd.Context(), BuildOptions{
				Listen:        false,
				SkipChecks:    true,
				EnableDB:      true,
				LogWriter:     cmd.ErrOrStderr(),
				FlagOverrides: map[string]any{"tasks.run_workers": false},
			})
			if err != nil {
				return err
			}
			defer cleanup()

			database, ok := app.Resolve[*db.DB](e)
			if !ok {
				return fmt.Errorf("database handle not available on engine")
			}
			reg, ok := app.Resolve[*migrate.Registry](e)
			if !ok {
				return fmt.Errorf("migration registry not available on engine")
			}

			runner := migrate.NewRunner(database, reg)
			out := cmd.OutOrStdout()

			if statusOnly {
				entries, err := runner.Status(cmd.Context())
				if err != nil {
					return err
				}
				if len(entries) == 0 {
					_, err := fmt.Fprintln(out, "No migrations registered.")
					return err
				}
				tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
				if _, err := fmt.Fprintln(tw, "STATE\tMIGRATION\tAPPLIED AT\tDESCRIPTION"); err != nil {
					return err
				}
				for _, entry := range entries {
					state := "[ ]"
					appliedAt := "-"
					if entry.Orphaned {
						state = "[!]"
					} else if entry.Applied {
						state = "[X]"
					}
					if !entry.AppliedAt.IsZero() {
						appliedAt = entry.AppliedAt.UTC().Format("2006-01-02T15:04:05Z")
					}
					if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", state, entry.Key.String(), appliedAt, entry.Description); err != nil {
						return err
					}
				}
				return tw.Flush()
			}

			if rollbackSet {
				reverted, err := runner.Rollback(cmd.Context(), rollbackN)
				if err != nil {
					return err
				}
				if len(reverted) == 0 {
					_, err := fmt.Fprintln(out, "No applied migrations to roll back.")
					return err
				}
				for _, k := range reverted {
					if _, err := fmt.Fprintf(out, "Rolled back %s\n", k.String()); err != nil {
						return err
					}
				}
				return nil
			}

			applied, err := runner.Up(cmd.Context())
			if err != nil {
				return err
			}
			if len(applied) == 0 {
				_, err := fmt.Fprintln(out, "No pending migrations.")
				return err
			}
			for _, k := range applied {
				if _, err := fmt.Fprintf(out, "Applied %s\n", k.String()); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&statusOnly, "status", false, "display applied and pending migration status")
	cmd.Flags().IntVar(&rollbackN, "rollback", 0, "roll back the last N applied migrations")
	return cmd
}

func parseFailLevel(raw string) (checks.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "info":
		return checks.SeverityInfo, nil
	case "warn", "warning":
		return checks.SeverityWarning, nil
	case "", "error":
		return checks.SeverityError, nil
	case "critical":
		return checks.SeverityCritical, nil
	default:
		return checks.SeverityError, fmt.Errorf("invalid --fail-level %q (expected info, warning, error, or critical)", raw)
	}
}
