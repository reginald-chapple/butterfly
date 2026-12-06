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

// Package app provides Butterfly's pluggable application registry, typed
// dependency container, and deterministic startup/shutdown lifecycle,
// inspired by Django's django.apps registry.
package app

import (
	"context"
	"errors"
)

// Sentinel errors returned by the app registry and engine lifecycle.
var (
	ErrNilApp           = errors.New("app must not be nil")
	ErrInvalidAppName   = errors.New("invalid app name")
	ErrDuplicateApp     = errors.New("duplicate app name")
	ErrRegistryFrozen   = errors.New("app registry is frozen after startup")
	ErrAlreadyStarted   = errors.New("engine already started")
	ErrDuplicateService = errors.New("service type already provided")
)

// App is the minimal contract every pluggable Butterfly app implements.
// Apps opt into lifecycle phases by implementing Initializer, Readier,
// and/or Shutdowner, and opt into framework capabilities (routes, checks,
// migrations, CLI commands) by implementing consumer-defined interfaces.
type App interface {
	// Name returns the unique, lowercase identifier for this app (e.g. "auth", "posts").
	Name() string
}

// Initializer is an optional lifecycle hook invoked in registration order during
// Phase 1 of Engine.Start. Apps typically wire dependencies and register routes,
// checks, migrations, or commands here.
type Initializer interface {
	Init(ctx context.Context, e *Engine) error
}

// Readier is an optional lifecycle hook invoked in registration order during
// Phase 2 of Engine.Start, after every app's Init has completed.
// Inspired by Django's AppConfig.ready().
type Readier interface {
	Ready(ctx context.Context) error
}

// Shutdowner is an optional lifecycle hook invoked in reverse registration order
// (LIFO) during Engine.Shutdown or when startup fails partway through.
type Shutdowner interface {
	Shutdown(ctx context.Context) error
}
