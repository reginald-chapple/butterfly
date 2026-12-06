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

package migrate

import (
	"fmt"
	"slices"
	"strings"
)

// resolveGraph performs a deterministic topological sort (Kahn's algorithm
// with lexicographical tie-breaking by Key) over all migrations.
// It returns ErrMissingDependency if any dependency is unregistered, or
// ErrCyclicDependency if a cycle exists.
func resolveGraph(nodes map[Key]Migration) ([]Migration, error) {
	if len(nodes) == 0 {
		return nil, nil
	}

	keys := make([]Key, 0, len(nodes))
	for k := range nodes {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, Key.Compare)

	inDegree := make(map[Key]int, len(nodes))
	dependents := make(map[Key][]Key, len(nodes))

	for _, k := range keys {
		m := nodes[k]
		seenDep := make(map[Key]struct{}, len(m.Dependencies))
		for _, dep := range m.Dependencies {
			if _, exists := nodes[dep]; !exists {
				return nil, fmt.Errorf("%w: %s depends on %s", ErrMissingDependency, k, dep)
			}
			if _, dup := seenDep[dep]; dup {
				continue
			}
			seenDep[dep] = struct{}{}
			dependents[dep] = append(dependents[dep], k)
			inDegree[k]++
		}
	}

	ready := make([]Key, 0, len(nodes))
	for _, k := range keys {
		if inDegree[k] == 0 {
			ready = append(ready, k)
		}
	}

	ordered := make([]Migration, 0, len(nodes))
	for len(ready) > 0 {
		// Ready is kept sorted by Key.Compare so ordering is 100% deterministic.
		curr := ready[0]
		ready = ready[1:]
		ordered = append(ordered, nodes[curr])

		for _, next := range dependents[curr] {
			inDegree[next]--
			if inDegree[next] == 0 {
				ready = insertSortedKey(ready, next)
			}
		}
	}

	if len(ordered) != len(nodes) {
		var stuck []string
		for _, k := range keys {
			if inDegree[k] > 0 {
				stuck = append(stuck, k.String())
			}
		}
		return nil, fmt.Errorf("%w: involving %s", ErrCyclicDependency, strings.Join(stuck, ", "))
	}

	return ordered, nil
}

func insertSortedKey(sorted []Key, k Key) []Key {
	idx, _ := slices.BinarySearchFunc(sorted, k, Key.Compare)
	return slices.Insert(sorted, idx, k)
}
