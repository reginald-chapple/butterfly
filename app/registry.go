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

package app

import (
	"fmt"
	"slices"
	"sync"
)

// Registry stores installed App instances in deterministic registration order.
// It is safe for concurrent reads and writes.
type Registry struct {
	mu     sync.RWMutex
	frozen bool
	order  []string
	byName map[string]App
}

// NewRegistry returns an empty, unfrozen Registry.
func NewRegistry() *Registry {
	return &Registry{
		byName: make(map[string]App),
	}
}

// Register adds one or more apps to the registry in order.
// It fails if the registry is frozen, any app is nil, any name is invalid,
// or any name duplicates an existing or earlier app in the same call.
func (r *Registry) Register(apps ...App) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.frozen {
		return ErrRegistryFrozen
	}
	if r.byName == nil {
		r.byName = make(map[string]App)
	}

	// Validate the whole batch before mutating so registration is atomic.
	seen := make(map[string]struct{}, len(apps))
	for _, a := range apps {
		if a == nil {
			return ErrNilApp
		}
		name := a.Name()
		if !isValidAppName(name) {
			return fmt.Errorf("%w: %q (must match [a-z][a-z0-9_-]*)", ErrInvalidAppName, name)
		}
		if _, exists := r.byName[name]; exists {
			return fmt.Errorf("%w: %q", ErrDuplicateApp, name)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("%w: %q", ErrDuplicateApp, name)
		}
		seen[name] = struct{}{}
	}

	for _, a := range apps {
		name := a.Name()
		r.byName[name] = a
		r.order = append(r.order, name)
	}
	return nil
}

// Freeze prevents further calls to Register.
func (r *Registry) Freeze() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frozen = true
}

// Frozen reports whether the registry has been frozen.
func (r *Registry) Frozen() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.frozen
}

// Get returns the registered app with the given name.
func (r *Registry) Get(name string) (App, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.byName[name]
	return a, ok
}

// Has reports whether an app with the given name is registered.
func (r *Registry) Has(name string) bool {
	_, ok := r.Get(name)
	return ok
}

// Apps returns a snapshot slice of all registered apps in registration order.
func (r *Registry) Apps() []App {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]App, 0, len(r.order))
	for _, name := range r.order {
		out = append(out, r.byName[name])
	}
	return out
}

// Names returns a snapshot slice of all registered app names in registration order.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.order)
}

// Len returns the number of registered apps.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.order)
}

func isValidAppName(name string) bool {
	if len(name) == 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isSep := c == '_' || c == '-'
		if i == 0 && !isLower {
			return false
		}
		if !isLower && !isDigit && !isSep {
			return false
		}
	}
	return true
}
