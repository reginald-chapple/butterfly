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

package checks

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"butterfly/app"
)

// CheckFunc executes a system check against the Engine and returns any findings.
type CheckFunc func(ctx context.Context, e *app.Engine) []Message

// Check defines a named, tagged system check function.
type Check struct {
	Name       string
	Tags       []string
	DeployOnly bool
	Fn         CheckFunc
}

// RunOptions controls which checks execute and what severity fails the run.
type RunOptions struct {
	// Deploy includes DeployOnly checks (equivalent to Django's --deploy).
	Deploy bool
	// Tags restricts execution to checks carrying at least one matching tag.
	// When empty, all applicable checks run.
	Tags []string
	// SilencedIDs suppresses messages whose ID appears in this list.
	SilencedIDs []string
	// FailLevel sets the minimum severity that causes Report.HasErrors() to be true.
	// Defaults to SeverityError when zero.
	FailLevel Severity
}

// Report contains the results of a Registry.Run invocation.
type Report struct {
	Messages  []Message
	Silenced  []Message
	FailLevel Severity
}

// HasErrors reports whether any non-silenced message meets or exceeds FailLevel.
func (r Report) HasErrors() bool {
	level := r.effectiveFailLevel()
	for _, m := range r.Messages {
		if m.IsSerious(level) {
			return true
		}
	}
	return false
}

// Failures returns all non-silenced messages meeting or exceeding FailLevel.
func (r Report) Failures() []Message {
	level := r.effectiveFailLevel()
	var out []Message
	for _, m := range r.Messages {
		if m.IsSerious(level) {
			out = append(out, m)
		}
	}
	return out
}

// BySeverity returns all non-silenced messages with the exact severity sev.
func (r Report) BySeverity(sev Severity) []Message {
	var out []Message
	for _, m := range r.Messages {
		if m.Severity == sev {
			out = append(out, m)
		}
	}
	return out
}

// Err returns nil if HasErrors() is false, or an error wrapping ErrSystemCheckFailed
// summarizing all failing messages.
func (r Report) Err() error {
	failures := r.Failures()
	if len(failures) == 0 {
		return nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%d issue(s) at severity >= %s:", len(failures), r.effectiveFailLevel().String())
	for _, m := range failures {
		b.WriteByte('\n')
		b.WriteString(m.String())
	}
	return fmt.Errorf("%w: %s", ErrSystemCheckFailed, b.String())
}

// Format renders a human-readable summary suitable for CLI output.
func (r Report) Format() string {
	if len(r.Messages) == 0 {
		if len(r.Silenced) > 0 {
			return fmt.Sprintf("System check identified no issues (%d silenced).", len(r.Silenced))
		}
		return "System check identified no issues (0 silenced)."
	}

	var b strings.Builder
	fmt.Fprintf(&b, "System check identified %d issue(s) (%d silenced):", len(r.Messages), len(r.Silenced))
	for _, m := range r.Messages {
		b.WriteByte('\n')
		b.WriteString(m.String())
	}
	return b.String()
}

func (r Report) effectiveFailLevel() Severity {
	if r.FailLevel == 0 {
		return SeverityError
	}
	return r.FailLevel
}

// Registry stores system checks in deterministic registration order.
// It is safe for concurrent use.
type Registry struct {
	mu     sync.RWMutex
	checks []Check
	names  map[string]struct{}
}

// NewRegistry returns an empty system check Registry.
func NewRegistry() *Registry {
	return &Registry{
		names: make(map[string]struct{}),
	}
}

// Register adds one or more checks atomically.
// It fails if any check has an empty Name, nil Fn, or duplicate Name.
func (r *Registry) Register(checks ...Check) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.names == nil {
		r.names = make(map[string]struct{})
	}

	seen := make(map[string]struct{}, len(checks))
	for _, c := range checks {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			return fmt.Errorf("%w: check name must not be empty", ErrInvalidCheck)
		}
		if c.Fn == nil {
			return fmt.Errorf("%w: check %q has nil Fn", ErrInvalidCheck, name)
		}
		if _, exists := r.names[name]; exists {
			return fmt.Errorf("%w: %q", ErrDuplicateCheck, name)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("%w: %q", ErrDuplicateCheck, name)
		}
		seen[name] = struct{}{}
	}

	for _, c := range checks {
		copied := Check{
			Name:       strings.TrimSpace(c.Name),
			Tags:       slices.Clone(c.Tags),
			DeployOnly: c.DeployOnly,
			Fn:         c.Fn,
		}
		r.names[copied.Name] = struct{}{}
		r.checks = append(r.checks, copied)
	}
	return nil
}

// Tags returns a sorted list of distinct tags across registered checks.
func (r *Registry) Tags(includeDeploy bool) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	set := make(map[string]struct{})
	for _, c := range r.checks {
		if c.DeployOnly && !includeDeploy {
			continue
		}
		for _, t := range c.Tags {
			if t != "" {
				set[t] = struct{}{}
			}
		}
	}

	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// HasTag reports whether any applicable check carries tag.
func (r *Registry) HasTag(tag string, includeDeploy bool) bool {
	return slices.Contains(r.Tags(includeDeploy), tag)
}

// Len returns the total number of registered checks (including deploy-only checks).
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.checks)
}

// Run executes matching checks in registration order and returns a Report.
func (r *Registry) Run(ctx context.Context, e *app.Engine, opts RunOptions) Report {
	failLevel := opts.FailLevel
	if failLevel == 0 {
		failLevel = SeverityError
	}

	tagFilter := make(map[string]struct{}, len(opts.Tags))
	for _, t := range opts.Tags {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			tagFilter[trimmed] = struct{}{}
		}
	}

	silencedSet := make(map[string]struct{}, len(opts.SilencedIDs))
	for _, id := range opts.SilencedIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			silencedSet[trimmed] = struct{}{}
		}
	}

	r.mu.RLock()
	snapshot := slices.Clone(r.checks)
	r.mu.RUnlock()

	report := Report{
		FailLevel: failLevel,
	}

	for _, c := range snapshot {
		if ctx != nil && ctx.Err() != nil {
			report.Messages = append(report.Messages, Error(
				"checks.E001",
				fmt.Sprintf("system check run canceled before %q: %v", c.Name, ctx.Err()),
			).WithObject("checks"))
			break
		}

		if c.DeployOnly && !opts.Deploy {
			continue
		}
		if len(tagFilter) > 0 && !matchesAnyTag(c.Tags, tagFilter) {
			continue
		}

		msgs := c.Fn(ctx, e)
		primaryTag := ""
		if len(c.Tags) > 0 {
			primaryTag = c.Tags[0]
		}

		for _, m := range msgs {
			if m.Tag == "" && primaryTag != "" {
				m.Tag = primaryTag
			}
			if _, silenced := silencedSet[m.ID]; silenced && m.ID != "" {
				report.Silenced = append(report.Silenced, m)
				continue
			}
			report.Messages = append(report.Messages, m)
		}
	}

	return report
}

func matchesAnyTag(checkTags []string, filter map[string]struct{}) bool {
	for _, t := range checkTags {
		if _, ok := filter[t]; ok {
			return true
		}
	}
	return false
}
