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

// Package starters manages Butterfly's graded project starter catalog and
// embedded template scaffolding engine (`butterfly startproject` and `startapp`).
package starters

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"butterfly/starters/dtc"
	fooddelivery "butterfly/starters/food-delivery"
	"butterfly/starters/minimal"
	"butterfly/starters/service"
)

// Supported UI/API template flavors for Butterfly starters.
const (
	TemplateHTMX     = "htmx"
	TemplateHeadless = "headless"
)

// Sentinel errors returned by starter lookup and scaffolding validation.
var (
	ErrUnknownStarter    = errors.New("unknown starter")
	ErrUnsupportedFlavor = errors.New("unsupported template flavor")
	ErrInvalidName       = errors.New("invalid project or app name")
	ErrInvalidModulePath = errors.New("invalid Go module path")
	ErrDirNotEmpty       = errors.New("output directory already exists and is not empty")
	ErrPathTraversal     = errors.New("template path escapes output directory")
)

// Starter describes a graded Butterfly project starter and its embedded template tree.
type Starter struct {
	Name      string
	Level     int
	Title     string
	Summary   string
	Templates []string
	FS        fs.FS
}

// SupportsTemplate reports whether s supports the given template flavor (e.g. "htmx" or "headless").
func (s Starter) SupportsTemplate(tmpl string) bool {
	return slices.Contains(s.Templates, strings.ToLower(strings.TrimSpace(tmpl)))
}

var builtinStarters = []Starter{
	{
		Name:      "minimal",
		Level:     0,
		Title:     "Minimal Workspace",
		Summary:   "Level 0 starter: Notes domain, Ory-inspired auth, tasks, storage, admin, OpenAPI 3.1, and optional HTMX UI.",
		Templates: []string{TemplateHTMX, TemplateHeadless},
		FS:        minimal.FS,
	},
	{
		Name:      "dtc",
		Level:     1,
		Title:     "Branded DTC Storefront",
		Summary:   "Level 1 starter: Catalog & variants, signed guest-to-user cart, promo codes, atomic TTL inventory holds, DevGateway/Stripe checkout, admin, OpenAPI 3.1, and optional HTMX storefront.",
		Templates: []string{TemplateHTMX, TemplateHeadless},
		FS:        dtc.FS,
	},
	{
		Name:      "service",
		Level:     2,
		Title:     "Service Booking & Scheduling",
		Summary:   "Level 2 starter: Services & add-ons, DST-safe slot generation with buffers, atomic slot holds & conflict exclusion, deposits & prepaid packages, reminder tasks, auth/perm staff portal, OpenAPI 3.1, and optional HTMX slot picker.",
		Templates: []string{TemplateHTMX, TemplateHeadless},
		FS:        service.FS,
	},
	{
		Name:      "food-delivery",
		Level:     3,
		Title:     "Food & Local Delivery (Live KDS)",
		Summary:   "Level 3 starter: Menu dayparts & modifier pricing, geofenced delivery zones, kitchen load throttling, atomic pacing holds, auth-aware realtime SSE order tracker & Kitchen Display System (KDS), OpenAPI 3.1, and optional HTMX storefront.",
		Templates: []string{TemplateHTMX, TemplateHeadless},
		FS:        fooddelivery.FS,
	},
}

// List returns all built-in starters sorted by graded Level and Name.
func List() []Starter {
	out := make([]Starter, len(builtinStarters))
	for i, s := range builtinStarters {
		s.Templates = slices.Clone(s.Templates)
		out[i] = s
	}
	slices.SortFunc(out, func(a, b Starter) int {
		if c := cmp.Compare(a.Level, b.Level); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

// Get returns the named built-in starter (case-insensitive).
func Get(name string) (Starter, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	for _, s := range builtinStarters {
		if s.Name == key {
			s.Templates = slices.Clone(s.Templates)
			return s, nil
		}
	}
	return Starter{}, fmt.Errorf("%w: %q", ErrUnknownStarter, name)
}
