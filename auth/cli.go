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

package auth

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"butterfly/app"
	"butterfly/auth/flow"
	"butterfly/cli"
)

// RegisterCommands contributes the `createsuperuser` management command to the
// Butterfly CLI, inspired by Django's `manage.py createsuperuser`.
func (a *App) RegisterCommands(root *cobra.Command, rt *cli.Runtime) error {
	root.AddCommand(newCreateSuperuserCommand(rt))
	return nil
}

func newCreateSuperuserCommand(rt *cli.Runtime) *cobra.Command {
	var (
		email    string
		password string
		name     string
	)

	cmd := &cobra.Command{
		Use:   "createsuperuser",
		Short: "Create an active, email-verified superuser identity",
		Long:  "Creates a superuser account with full administrative and permission bypass privileges.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			reader := bufio.NewReader(cmd.InOrStdin())

			if strings.TrimSpace(email) == "" {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), "Email: ")
				line, err := reader.ReadString('\n')
				if err != nil && err != io.EOF {
					return fmt.Errorf("reading email: %w", err)
				}
				email = strings.TrimSpace(line)
			}
			if strings.TrimSpace(password) == "" {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), "Password: ")
				line, err := reader.ReadString('\n')
				if err != nil && err != io.EOF {
					return fmt.Errorf("reading password: %w", err)
				}
				password = strings.TrimSpace(line)
			}

			if strings.TrimSpace(email) == "" {
				return fmt.Errorf("email is required")
			}
			if strings.TrimSpace(password) == "" {
				return fmt.Errorf("password is required")
			}

			engine, cleanup, err := rt.StartAndDefer(cmd.Context(), cli.BuildOptions{
				EnableDB:      true,
				SkipChecks:    true,
				LogWriter:     io.Discard,
				FlagOverrides: map[string]any{"tasks.run_workers": false},
			})
			if err != nil {
				return err
			}
			defer cleanup()

			svc, ok := app.Resolve[*flow.Service](engine)
			if !ok {
				return fmt.Errorf("auth flow service is not registered on the engine")
			}

			user, err := svc.CreateSuperuser(cmd.Context(), email, password, name)
			if err != nil {
				return fmt.Errorf("creating superuser: %w", err)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Superuser created successfully: %s (id: %s)\n", user.PrimaryEmail(), user.ID)
			return nil
		},
	}

	cmd.Flags().StringVar(&email, "email", "", "superuser email address")
	cmd.Flags().StringVar(&password, "password", "", "superuser password (minimum 8 characters)")
	cmd.Flags().StringVar(&name, "name", "", "optional display name stored in identity traits")
	return cmd
}
