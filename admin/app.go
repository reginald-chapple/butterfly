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

package admin

import (
	"context"
	"fmt"

	"butterfly/api"
	"butterfly/app"
	"butterfly/auth/perm"
	"butterfly/checks"
)

// AppName is the canonical registry name for Butterfly's built-in headless admin app.
const AppName = "admin"

// Canonical system check IDs for the admin subsystem.
const (
	CheckIDRequireAAL2Deploy = "admin.W001"
)

// Registrar is an optional interface that any Butterfly app may implement to
// register headless admin resources on *admin.Site automatically.
type Registrar interface {
	RegisterAdmin(site *Site) error
}

// AppOption customizes admin.App.
type AppOption func(*App)

// WithSite injects an explicit *Site instead of creating a new one.
func WithSite(site *Site) AppOption {
	return func(a *App) {
		if site != nil {
			a.site = site
		}
	}
}

// WithSiteOptions passes SiteOption values to the default Site constructed by NewApp.
func WithSiteOptions(opts ...SiteOption) AppOption {
	return func(a *App) {
		a.siteOpts = append(a.siteOpts, opts...)
	}
}

// WithResources registers one or more resources directly on the admin App.
func WithResources(resources ...Resource) AppOption {
	return func(a *App) {
		a.resources = append(a.resources, resources...)
	}
}

// App integrates Butterfly's headless admin Site, resource discovery, RBAC
// wiring, HTTP route mounting, and system checks into app.Engine.
type App struct {
	site       *Site
	siteOpts   []SiteOption
	resources  []Resource
	engine     *app.Engine
	discovered bool
}

var (
	_ app.App            = (*App)(nil)
	_ app.Initializer    = (*App)(nil)
	_ api.RouteRegistrar = (*App)(nil)
	_ checks.Registrar   = (*App)(nil)
)

// NewApp constructs a pluggable admin.App ready to register on *app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	if a.site == nil {
		a.site = NewSite(a.siteOpts...)
	}
	return a
}

// Name returns "admin".
func (a *App) Name() string { return AppName }

// Site returns the underlying *Site.
func (a *App) Site() *Site { return a.site }

// Init registers pre-configured resources and provides *admin.Site into Engine.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	a.engine = e
	if len(a.resources) > 0 {
		if err := a.site.Register(a.resources...); err != nil {
			return fmt.Errorf("registering admin resources: %w", err)
		}
	}
	if err := app.Provide(e, a.site); err != nil {
		return fmt.Errorf("providing admin site: %w", err)
	}
	return nil
}

// RegisterRoutes resolves *perm.Service (if available on Engine), discovers
// resources from all apps implementing admin.Registrar, and mounts /admin/meta
// and /admin/<resource> CRUD routes onto r.
func (a *App) RegisterRoutes(r *api.Router) error {
	if a.engine != nil {
		if a.site.checker == nil {
			if permSvc, ok := app.Resolve[*perm.Service](a.engine); ok {
				a.site.SetPermissionChecker(permSvc)
			}
		}
		if !a.discovered {
			for _, installed := range a.engine.Apps() {
				if reg, ok := installed.(Registrar); ok {
					if err := reg.RegisterAdmin(a.site); err != nil {
						return fmt.Errorf("app %q failed to register admin resources: %w", installed.Name(), err)
					}
				}
			}
			a.discovered = true
		}
	}
	return a.site.RegisterRoutes(r)
}

// RegisterChecks registers deployment advisory checks for the admin API.
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(
		checks.Check{
			Name:       "admin.deploy_mfa",
			Tags:       []string{checks.TagAdmin, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkDeployMFA,
		},
	)
}

func (a *App) checkDeployMFA(_ context.Context, _ *app.Engine) []checks.Message {
	if a.site != nil && !a.site.RequireAAL2() {
		return []checks.Message{
			checks.Warning(
				CheckIDRequireAAL2Deploy,
				"admin API does not require MFA (AAL2) for staff/superuser sessions in deployment.",
				"Consider enabling admin.WithRequireAAL2(true) for production admin endpoints.",
			).WithObject("admin.site").WithTag(checks.TagAdmin),
		}
	}
	return nil
}
