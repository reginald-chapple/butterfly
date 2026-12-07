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

package dispatch

import (
	"errors"
	"fmt"
	"strings"

	"butterfly/commerce/money"
)

// Sentinel errors returned by modifier validation and line-item pricing.
var (
	// ErrInvalidModifierGroup indicates a ModifierGroup or ModifierOption
	// definition itself is malformed (missing ID, duplicate ID, or invalid bounds).
	ErrInvalidModifierGroup = errors.New("dispatch: invalid modifier group")

	// ErrModifierValidation indicates one or more customer modifier selections
	// violated group bounds, availability, uniqueness, or option existence rules.
	ErrModifierValidation = errors.New("dispatch: modifier validation failed")
)

// ModifierViolationCode classifies a structured modifier validation violation.
type ModifierViolationCode string

const (
	// ViolationUnknownOption indicates a selected option ID does not exist in any group.
	ViolationUnknownOption ModifierViolationCode = "unknown_option"

	// ViolationUnavailableOption indicates a selected option is marked unavailable.
	ViolationUnavailableOption ModifierViolationCode = "unavailable_option"

	// ViolationDuplicateOption indicates the same option ID was submitted more than once.
	ViolationDuplicateOption ModifierViolationCode = "duplicate_option"

	// ViolationMinSelect indicates fewer than MinSelect valid options were selected.
	ViolationMinSelect ModifierViolationCode = "min_select"

	// ViolationMaxSelect indicates more than MaxSelect valid options were selected.
	ViolationMaxSelect ModifierViolationCode = "max_select"
)

// ModifierViolation describes a single structured modifier selection failure.
type ModifierViolation struct {
	Code      ModifierViolationCode `json:"code"`
	GroupID   string                `json:"group_id,omitempty"`
	GroupName string                `json:"group_name,omitempty"`
	OptionID  string                `json:"option_id,omitempty"`
	Message   string                `json:"message"`
}

// ModifierValidationError aggregates all modifier selection violations detected
// by PriceLineItem so API and HTMX handlers can report every issue in a single
// 422 response. It unwraps to ErrModifierValidation for errors.Is checks.
type ModifierValidationError struct {
	Violations []ModifierViolation `json:"violations"`
}

var _ error = (*ModifierValidationError)(nil)

// Error implements the error interface.
func (e *ModifierValidationError) Error() string {
	if e == nil || len(e.Violations) == 0 {
		return ErrModifierValidation.Error()
	}
	msgs := make([]string, len(e.Violations))
	for i, v := range e.Violations {
		msgs[i] = v.Message
	}
	return fmt.Sprintf("%s: %s", ErrModifierValidation.Error(), strings.Join(msgs, "; "))
}

// Unwrap returns ErrModifierValidation so errors.Is(err, ErrModifierValidation) matches.
func (e *ModifierValidationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrModifierValidation
}

// FieldErrors formats violations into a field-keyed map compatible with
// Butterfly's RFC 9457 api.Problem.Errors payload.
func (e *ModifierValidationError) FieldErrors() map[string][]string {
	if e == nil || len(e.Violations) == 0 {
		return nil
	}
	out := make(map[string][]string, len(e.Violations))
	for _, v := range e.Violations {
		key := "modifiers"
		if v.GroupID != "" {
			key = "modifiers." + v.GroupID
		}
		out[key] = append(out[key], v.Message)
	}
	return out
}

// ModifierOption represents a single selectable customization option within a
// ModifierGroup (e.g., "Extra Cheese", "Oat Milk", "No Onions").
type ModifierOption struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	PriceDelta money.Money `json:"price_delta"`
	Available  bool        `json:"available"`
}

// ModifierGroup defines a group of customizable options for a menu item with
// server-enforced selection cardinality bounds [MinSelect, MaxSelect].
//
// When MaxSelect is 0, no upper bound is enforced beyond the number of distinct
// options in the group.
type ModifierGroup struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	MinSelect int              `json:"min_select"`
	MaxSelect int              `json:"max_select"`
	Options   []ModifierOption `json:"options"`
}

// Validate checks that g has a non-empty ID, valid selection bounds, and
// uniquely identified options.
func (g ModifierGroup) Validate() error {
	groupID := strings.TrimSpace(g.ID)
	if groupID == "" {
		return fmt.Errorf("%w: group id is required", ErrInvalidModifierGroup)
	}
	if g.MinSelect < 0 {
		return fmt.Errorf("%w: group %q min_select %d must be non-negative", ErrInvalidModifierGroup, groupID, g.MinSelect)
	}
	if g.MaxSelect < 0 {
		return fmt.Errorf("%w: group %q max_select %d must be non-negative", ErrInvalidModifierGroup, groupID, g.MaxSelect)
	}
	if g.MaxSelect > 0 && g.MaxSelect < g.MinSelect {
		return fmt.Errorf(
			"%w: group %q max_select %d cannot be less than min_select %d",
			ErrInvalidModifierGroup,
			groupID,
			g.MaxSelect,
			g.MinSelect,
		)
	}
	if g.MinSelect > len(g.Options) {
		return fmt.Errorf(
			"%w: group %q min_select %d exceeds option count %d",
			ErrInvalidModifierGroup,
			groupID,
			g.MinSelect,
			len(g.Options),
		)
	}
	seenOpts := make(map[string]struct{}, len(g.Options))
	for _, opt := range g.Options {
		optID := strings.TrimSpace(opt.ID)
		if optID == "" {
			return fmt.Errorf("%w: group %q contains an option with empty id", ErrInvalidModifierGroup, groupID)
		}
		if _, dup := seenOpts[optID]; dup {
			return fmt.Errorf("%w: group %q has duplicate option id %q", ErrInvalidModifierGroup, groupID, optID)
		}
		seenOpts[optID] = struct{}{}
	}
	return nil
}

// SelectedModifier is an immutable pricing snapshot of a validated modifier
// option chosen for a line item.
type SelectedModifier struct {
	GroupID    string      `json:"group_id"`
	GroupName  string      `json:"group_name"`
	OptionID   string      `json:"option_id"`
	OptionName string      `json:"option_name"`
	PriceDelta money.Money `json:"price_delta"`
}

// PricedLineItem is the server-authoritative pricing breakdown produced by
// PriceLineItem using exact commerce/money arithmetic.
type PricedLineItem struct {
	BasePrice      money.Money        `json:"base_price"`
	ModifiersTotal money.Money        `json:"modifiers_total"`
	UnitTotal      money.Money        `json:"unit_total"`
	Quantity       int64              `json:"quantity"`
	LineTotal      money.Money        `json:"line_total"`
	Selected       []SelectedModifier `json:"selected"`
}

// PriceLineItem validates selectedOptionIDs against groups and computes exact
// minor-unit totals:
//
//	UnitTotal = base + SUM(selected option PriceDeltas)
//	LineTotal = UnitTotal * qty
//
// Rejects invalid base money or non-positive quantities with ErrInvalidInput,
// malformed modifier group definitions with ErrInvalidModifierGroup, selection
// violations (unknown, unavailable, duplicate, MinSelect, MaxSelect) with a
// structured *ModifierValidationError (wrapping ErrModifierValidation), and
// cross-currency or overflow errors from commerce/money.
func PriceLineItem(
	base money.Money,
	qty int64,
	groups []ModifierGroup,
	selectedOptionIDs []string,
) (PricedLineItem, error) {
	if !base.Currency.IsValid() {
		return PricedLineItem{}, fmt.Errorf("%w: %w", ErrInvalidInput, money.ErrInvalidCurrency)
	}
	if base.IsNegative() {
		return PricedLineItem{}, fmt.Errorf("%w: base price must be non-negative", ErrInvalidInput)
	}
	if qty <= 0 {
		return PricedLineItem{}, fmt.Errorf("%w: quantity %d must be positive", ErrInvalidInput, qty)
	}

	type optionRef struct {
		groupIdx int
		optIdx   int
		group    ModifierGroup
		opt      ModifierOption
	}

	seenGroups := make(map[string]struct{}, len(groups))
	optionIndex := make(map[string]optionRef)
	for gi, g := range groups {
		if err := g.Validate(); err != nil {
			return PricedLineItem{}, err
		}
		gid := strings.TrimSpace(g.ID)
		if _, dup := seenGroups[gid]; dup {
			return PricedLineItem{}, fmt.Errorf("%w: duplicate group id %q", ErrInvalidModifierGroup, gid)
		}
		seenGroups[gid] = struct{}{}

		for oi, opt := range g.Options {
			oid := strings.TrimSpace(opt.ID)
			if _, dup := optionIndex[oid]; dup {
				return PricedLineItem{}, fmt.Errorf("%w: duplicate option id %q across modifier groups", ErrInvalidModifierGroup, oid)
			}
			optionIndex[oid] = optionRef{
				groupIdx: gi,
				optIdx:   oi,
				group:    g,
				opt:      opt,
			}
		}
	}

	var violations []ModifierViolation
	seenSelected := make(map[string]struct{}, len(selectedOptionIDs))
	selectedFlags := make([][]bool, len(groups))
	groupCounts := make([]int, len(groups))
	for i, g := range groups {
		selectedFlags[i] = make([]bool, len(g.Options))
	}

	for _, rawID := range selectedOptionIDs {
		optID := strings.TrimSpace(rawID)
		ref, ok := optionIndex[optID]
		if !ok {
			violations = append(violations, ModifierViolation{
				Code:     ViolationUnknownOption,
				OptionID: optID,
				Message:  fmt.Sprintf("unknown modifier option %q", optID),
			})
			continue
		}
		if _, dup := seenSelected[optID]; dup {
			violations = append(violations, ModifierViolation{
				Code:      ViolationDuplicateOption,
				GroupID:   ref.group.ID,
				GroupName: ref.group.Name,
				OptionID:  optID,
				Message:   fmt.Sprintf("duplicate modifier option %q", optID),
			})
			continue
		}
		seenSelected[optID] = struct{}{}

		if !ref.opt.Available {
			violations = append(violations, ModifierViolation{
				Code:      ViolationUnavailableOption,
				GroupID:   ref.group.ID,
				GroupName: ref.group.Name,
				OptionID:  optID,
				Message:   fmt.Sprintf("modifier option %q is currently unavailable", optionDisplayName(ref.opt)),
			})
			continue
		}

		selectedFlags[ref.groupIdx][ref.optIdx] = true
		groupCounts[ref.groupIdx]++
	}

	for gi, g := range groups {
		count := groupCounts[gi]
		label := groupDisplayName(g)
		if count < g.MinSelect {
			violations = append(violations, ModifierViolation{
				Code:      ViolationMinSelect,
				GroupID:   g.ID,
				GroupName: g.Name,
				Message:   fmt.Sprintf("%s requires at least %d selection(s), got %d", label, g.MinSelect, count),
			})
		}
		if g.MaxSelect > 0 && count > g.MaxSelect {
			violations = append(violations, ModifierViolation{
				Code:      ViolationMaxSelect,
				GroupID:   g.ID,
				GroupName: g.Name,
				Message:   fmt.Sprintf("%s allows at most %d selection(s), got %d", label, g.MaxSelect, count),
			})
		}
	}

	if len(violations) > 0 {
		return PricedLineItem{}, &ModifierValidationError{Violations: violations}
	}

	modifiersTotal, err := money.Zero(base.Currency)
	if err != nil {
		return PricedLineItem{}, err
	}
	unitTotal := base
	selected := make([]SelectedModifier, 0, len(selectedOptionIDs))

	// Emit selected modifiers in deterministic group -> option order so
	// cart deduplication and immutable order snapshots stay canonical.
	for gi, g := range groups {
		for oi, opt := range g.Options {
			if !selectedFlags[gi][oi] {
				continue
			}
			delta := opt.PriceDelta
			if delta == (money.Money{}) {
				delta = money.Money{Amount: 0, Currency: base.Currency}
			}
			modifiersTotal, err = modifiersTotal.Add(delta)
			if err != nil {
				return PricedLineItem{}, fmt.Errorf("dispatch: modifier %q price delta: %w", opt.ID, err)
			}
			unitTotal, err = unitTotal.Add(delta)
			if err != nil {
				return PricedLineItem{}, fmt.Errorf("dispatch: adding modifier %q to unit total: %w", opt.ID, err)
			}
			selected = append(selected, SelectedModifier{
				GroupID:    g.ID,
				GroupName:  g.Name,
				OptionID:   opt.ID,
				OptionName: opt.Name,
				PriceDelta: delta,
			})
		}
	}

	if unitTotal.IsNegative() {
		return PricedLineItem{}, fmt.Errorf("%w: computed unit total %s cannot be negative", ErrInvalidInput, unitTotal.String())
	}

	lineTotal, err := unitTotal.Mul(qty)
	if err != nil {
		return PricedLineItem{}, fmt.Errorf("dispatch: computing line total: %w", err)
	}

	return PricedLineItem{
		BasePrice:      base,
		ModifiersTotal: modifiersTotal,
		UnitTotal:      unitTotal,
		Quantity:       qty,
		LineTotal:      lineTotal,
		Selected:       selected,
	}, nil
}

func groupDisplayName(g ModifierGroup) string {
	if name := strings.TrimSpace(g.Name); name != "" {
		return name
	}
	return g.ID
}

func optionDisplayName(opt ModifierOption) string {
	if name := strings.TrimSpace(opt.Name); name != "" {
		return name
	}
	return opt.ID
}
