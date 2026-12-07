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

// Package service embeds the Level 2 "service" (Service Booking & Scheduling)
// Butterfly project starter supporting both --template headless and --template htmx.
package service

import "embed"

// FS contains the embedded common/, headless/, and htmx/ template trees.
//
//go:embed common headless htmx
var FS embed.FS
