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

// Package pagination provides standardized offset and cursor pagination
// envelopes plus SQL-injection-safe allowlist sorting and filtering helpers
// designed for Flutter (infinite scroll) and Angular (paginated tables).
package pagination

import (
	"fmt"

	"butterfly/api"
)

const (
	// DefaultPageSize is used when a client omits page_size or limit.
	DefaultPageSize = 20
	// DefaultMaxPageSize caps page_size/limit to prevent unbounded query loads.
	DefaultMaxPageSize = 100
)

// OffsetParams can be embedded directly in typed api request structs to decode
// standard ?page=1&page_size=20 query parameters.
type OffsetParams struct {
	Page     int `query:"page"`
	PageSize int `query:"page_size"`
}

// Resolve validates and normalizes OffsetParams, returning 1-based page,
// bounded pageSize, and 0-based SQL OFFSET. Negative values return *api.FieldErrors.
func (p OffsetParams) Resolve(defaultSize, maxSize int) (page, pageSize, offset int, err error) {
	if defaultSize <= 0 {
		defaultSize = DefaultPageSize
	}
	if maxSize <= 0 {
		maxSize = DefaultMaxPageSize
	}
	if defaultSize > maxSize {
		defaultSize = maxSize
	}

	fe := api.NewFieldErrors()
	if p.Page < 0 {
		fe.Add("page", "must be greater than or equal to 1")
	}
	if p.PageSize < 0 {
		fe.Add("page_size", "must be greater than or equal to 1")
	}
	if fe.HasErrors() {
		return 0, 0, 0, fe
	}

	page = p.Page
	if page == 0 {
		page = 1
	}

	pageSize = p.PageSize
	if pageSize == 0 {
		pageSize = defaultSize
	} else if pageSize > maxSize {
		pageSize = maxSize
	}

	offset = (page - 1) * pageSize
	return page, pageSize, offset, nil
}

// StrictValidate validates OffsetParams without silent clamping, rejecting
// page_size values exceeding maxSize with *api.FieldErrors.
func (p OffsetParams) StrictValidate(maxSize int) error {
	if maxSize <= 0 {
		maxSize = DefaultMaxPageSize
	}
	fe := api.NewFieldErrors()
	if p.Page < 0 {
		fe.Add("page", "must be greater than or equal to 1")
	}
	if p.PageSize < 0 {
		fe.Add("page_size", "must be greater than or equal to 1")
	} else if p.PageSize > maxSize {
		fe.Add("page_size", fmt.Sprintf("must not exceed %d", maxSize))
	}
	return fe.Err()
}

// OffsetPage is Butterfly's standardized JSON envelope for offset-paginated
// collections (ideal for Angular tables and admin grids).
type OffsetPage[T any] struct {
	Items      []T  `json:"items"`
	Total      int  `json:"total"`
	Page       int  `json:"page"`
	PageSize   int  `json:"page_size"`
	TotalPages int  `json:"total_pages"`
	HasNext    bool `json:"has_next"`
	HasPrev    bool `json:"has_prev"`
}

// NewOffsetPage constructs an OffsetPage envelope, guaranteeing a non-nil Items
// slice so JSON always serializes [] instead of null.
func NewOffsetPage[T any](items []T, total, page, pageSize int) OffsetPage[T] {
	if items == nil {
		items = []T{}
	}
	if total < 0 {
		total = 0
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = DefaultPageSize
	}

	totalPages := 0
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}

	return OffsetPage[T]{
		Items:      items,
		Total:      total,
		Page:       page,
		PageSize:   pageSize,
		TotalPages: totalPages,
		HasNext:    page < totalPages,
		HasPrev:    page > 1 && totalPages > 0,
	}
}

// SliceOffset paginates an in-memory slice using 1-based page and pageSize.
func SliceOffset[T any](all []T, page, pageSize int) OffsetPage[T] {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = DefaultPageSize
	}
	total := len(all)
	start := (page - 1) * pageSize
	if start >= total {
		return NewOffsetPage([]T{}, total, page, pageSize)
	}
	end := min(start+pageSize, total)
	return NewOffsetPage(all[start:end], total, page, pageSize)
}
