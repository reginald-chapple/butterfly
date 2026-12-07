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

package dispatch_test

import (
	"errors"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/dispatch"
	"butterfly/commerce/money"
)

func sampleBurgerGroups() []dispatch.ModifierGroup {
	return []dispatch.ModifierGroup{
		{
			ID:        "temp",
			Name:      "Cook Temperature",
			MinSelect: 1,
			MaxSelect: 1,
			Options: []dispatch.ModifierOption{
				{ID: "med-rare", Name: "Medium Rare", PriceDelta: money.MustNew(0, money.USD), Available: true},
				{ID: "medium", Name: "Medium", PriceDelta: money.MustNew(0, money.USD), Available: true},
				{ID: "well", Name: "Well Done", Available: true}, // zero-value free delta
			},
		},
		{
			ID:        "toppings",
			Name:      "Extra Toppings",
			MinSelect: 0,
			MaxSelect: 2,
			Options: []dispatch.ModifierOption{
				{ID: "bacon", Name: "Smoked Bacon", PriceDelta: money.MustNew(250, money.USD), Available: true},
				{ID: "avocado", Name: "Sliced Avocado", PriceDelta: money.MustNew(175, money.USD), Available: true},
				{ID: "truffle", Name: "Truffle Aioli", PriceDelta: money.MustNew(300, money.USD), Available: false},
				{ID: "no-cheese", Name: "No Cheese", PriceDelta: money.MustNew(-100, money.USD), Available: true},
			},
		},
		{
			ID:        "utensils",
			Name:      "Utensils & Sauces",
			MinSelect: 0,
			MaxSelect: 0, // optional unbounded
			Options: []dispatch.ModifierOption{
				{ID: "ketchup", Name: "Ketchup", PriceDelta: money.MustNew(0, money.USD), Available: true},
				{ID: "hot-sauce", Name: "House Hot Sauce", PriceDelta: money.MustNew(50, money.USD), Available: true},
				{ID: "napkins", Name: "Extra Napkins", Available: true},
			},
		},
	}
}

func TestModifierGroup_Validate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		group   dispatch.ModifierGroup
		wantErr error
	}{
		{
			name: "valid required single-choice",
			group: dispatch.ModifierGroup{
				ID:        "size",
				Name:      "Size",
				MinSelect: 1,
				MaxSelect: 1,
				Options:   []dispatch.ModifierOption{{ID: "reg", Name: "Regular", Available: true}},
			},
		},
		{
			name: "missing group id",
			group: dispatch.ModifierGroup{
				ID:        "   ",
				MinSelect: 0,
				MaxSelect: 1,
			},
			wantErr: dispatch.ErrInvalidModifierGroup,
		},
		{
			name: "negative min_select",
			group: dispatch.ModifierGroup{
				ID:        "g1",
				MinSelect: -1,
			},
			wantErr: dispatch.ErrInvalidModifierGroup,
		},
		{
			name: "negative max_select",
			group: dispatch.ModifierGroup{
				ID:        "g1",
				MaxSelect: -1,
			},
			wantErr: dispatch.ErrInvalidModifierGroup,
		},
		{
			name: "max_select less than min_select",
			group: dispatch.ModifierGroup{
				ID:        "g1",
				MinSelect: 2,
				MaxSelect: 1,
				Options: []dispatch.ModifierOption{
					{ID: "o1", Available: true},
					{ID: "o2", Available: true},
				},
			},
			wantErr: dispatch.ErrInvalidModifierGroup,
		},
		{
			name: "min_select exceeds option count",
			group: dispatch.ModifierGroup{
				ID:        "g1",
				MinSelect: 2,
				MaxSelect: 2,
				Options:   []dispatch.ModifierOption{{ID: "o1", Available: true}},
			},
			wantErr: dispatch.ErrInvalidModifierGroup,
		},
		{
			name: "empty option id",
			group: dispatch.ModifierGroup{
				ID:      "g1",
				Options: []dispatch.ModifierOption{{ID: "", Name: "Broken"}},
			},
			wantErr: dispatch.ErrInvalidModifierGroup,
		},
		{
			name: "duplicate option id inside group",
			group: dispatch.ModifierGroup{
				ID: "g1",
				Options: []dispatch.ModifierOption{
					{ID: "opt-a", Name: "A", Available: true},
					{ID: "opt-a", Name: "A copy", Available: true},
				},
			},
			wantErr: dispatch.ErrInvalidModifierGroup,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.group.Validate()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestPriceLineItem_Success(t *testing.T) {
	t.Parallel()

	base := money.MustNew(1450, money.USD) // $14.50
	groups := sampleBurgerGroups()

	tests := []struct {
		name           string
		base           money.Money
		qty            int64
		groups         []dispatch.ModifierGroup
		selectedIDs    []string
		wantModTotal   int64
		wantUnitTotal  int64
		wantLineTotal  int64
		wantOptionIDs  []string
	}{
		{
			name:          "no modifier groups on simple menu item",
			base:          money.MustNew(495, money.USD),
			qty:           3,
			groups:        nil,
			selectedIDs:   nil,
			wantModTotal:  0,
			wantUnitTotal: 495,
			wantLineTotal: 1485,
			wantOptionIDs: []string{},
		},
		{
			name:          "required single-choice with zero-value free option",
			base:          base,
			qty:           1,
			groups:        groups,
			selectedIDs:   []string{"well"},
			wantModTotal:  0,
			wantUnitTotal: 1450,
			wantLineTotal: 1450,
			wantOptionIDs: []string{"well"},
		},
		{
			name:          "required + bounded toppings + unbounded sauces canonical order",
			base:          base,
			qty:           2,
			groups:        groups,
			// Intentionally submitted out of group order to verify canonical snapshot ordering.
			selectedIDs:   []string{"hot-sauce", "avocado", "medium", "bacon", "napkins"},
			wantModTotal:  250 + 175 + 50,            // $4.75
			wantUnitTotal: 1450 + 250 + 175 + 50,     // $19.25
			wantLineTotal: (1450 + 475) * 2,          // $38.50
			wantOptionIDs: []string{"medium", "bacon", "avocado", "hot-sauce", "napkins"},
		},
		{
			name:          "negative price delta reduces unit total safely",
			base:          base,
			qty:           3,
			groups:        groups,
			selectedIDs:   []string{"med-rare", "no-cheese", "bacon"},
			wantModTotal:  150,          // +250 - 100
			wantUnitTotal: 1600,         // 1450 + 150
			wantLineTotal: 4800,         // 1600 * 3
			wantOptionIDs: []string{"med-rare", "bacon", "no-cheese"},
		},
		{
			name:          "zero-decimal currency JPY exact minor-unit math",
			base:          money.MustNew(1200, money.JPY),
			qty:           4,
			groups: []dispatch.ModifierGroup{
				{
					ID:        "broth",
					Name:      "Broth",
					MinSelect: 1,
					MaxSelect: 1,
					Options: []dispatch.ModifierOption{
						{ID: "rich", Name: "Rich Tonkotsu", PriceDelta: money.MustNew(150, money.JPY), Available: true},
					},
				},
			},
			selectedIDs:   []string{"rich"},
			wantModTotal:  150,
			wantUnitTotal: 1350,
			wantLineTotal: 5400,
			wantOptionIDs: []string{"rich"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := dispatch.PriceLineItem(tt.base, tt.qty, tt.groups, tt.selectedIDs)
			require.NoError(t, err)

			assert.Equal(t, tt.base, got.BasePrice)
			assert.Equal(t, tt.qty, got.Quantity)
			assert.Equal(t, tt.wantModTotal, got.ModifiersTotal.Amount)
			assert.Equal(t, tt.base.Currency, got.ModifiersTotal.Currency)
			assert.Equal(t, tt.wantUnitTotal, got.UnitTotal.Amount)
			assert.Equal(t, tt.base.Currency, got.UnitTotal.Currency)
			assert.Equal(t, tt.wantLineTotal, got.LineTotal.Amount)
			assert.Equal(t, tt.base.Currency, got.LineTotal.Currency)

			gotIDs := make([]string, len(got.Selected))
			for i, s := range got.Selected {
				gotIDs[i] = s.OptionID
			}
			assert.Equal(t, tt.wantOptionIDs, gotIDs)
		})
	}
}

func TestPriceLineItem_ValidationErrors(t *testing.T) {
	t.Parallel()

	base := money.MustNew(1450, money.USD)
	groups := sampleBurgerGroups()

	tests := []struct {
		name          string
		selectedIDs   []string
		wantCodes     []dispatch.ModifierViolationCode
		wantFieldKeys []string
	}{
		{
			name:          "missing required min_select",
			selectedIDs:   []string{"bacon"},
			wantCodes:     []dispatch.ModifierViolationCode{dispatch.ViolationMinSelect},
			wantFieldKeys: []string{"modifiers.temp"},
		},
		{
			name:          "exceeds max_select on single-choice group",
			selectedIDs:   []string{"med-rare", "medium"},
			wantCodes:     []dispatch.ModifierViolationCode{dispatch.ViolationMaxSelect},
			wantFieldKeys: []string{"modifiers.temp"},
		},
		{
			name:          "exceeds max_select on bounded multi-select group",
			selectedIDs:   []string{"medium", "bacon", "avocado", "no-cheese"},
			wantCodes:     []dispatch.ModifierViolationCode{dispatch.ViolationMaxSelect},
			wantFieldKeys: []string{"modifiers.toppings"},
		},
		{
			name:          "unknown modifier option rejected",
			selectedIDs:   []string{"medium", "gold-leaf"},
			wantCodes:     []dispatch.ModifierViolationCode{dispatch.ViolationUnknownOption},
			wantFieldKeys: []string{"modifiers"},
		},
		{
			name:          "unavailable modifier option rejected",
			selectedIDs:   []string{"medium", "truffle"},
			wantCodes:     []dispatch.ModifierViolationCode{dispatch.ViolationUnavailableOption},
			wantFieldKeys: []string{"modifiers.toppings"},
		},
		{
			name:          "duplicate option selection rejected",
			selectedIDs:   []string{"medium", "bacon", "bacon"},
			wantCodes:     []dispatch.ModifierViolationCode{dispatch.ViolationDuplicateOption},
			wantFieldKeys: []string{"modifiers.toppings"},
		},
		{
			name:        "aggregates multiple violations across groups in one error",
			selectedIDs: []string{"unknown-id", "truffle", "bacon", "bacon"},
			wantCodes: []dispatch.ModifierViolationCode{
				dispatch.ViolationUnknownOption,
				dispatch.ViolationUnavailableOption,
				dispatch.ViolationDuplicateOption,
				dispatch.ViolationMinSelect,
			},
			wantFieldKeys: []string{"modifiers", "modifiers.toppings", "modifiers.temp"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := dispatch.PriceLineItem(base, 1, groups, tt.selectedIDs)
			require.ErrorIs(t, err, dispatch.ErrModifierValidation)

			verr, ok := errors.AsType[*dispatch.ModifierValidationError](err)
			require.True(t, ok, "expected *dispatch.ModifierValidationError")

			gotCodes := make([]dispatch.ModifierViolationCode, len(verr.Violations))
			for i, v := range verr.Violations {
				gotCodes[i] = v.Code
				assert.NotEmpty(t, v.Message)
			}
			assert.Equal(t, tt.wantCodes, gotCodes)

			fieldErrs := verr.FieldErrors()
			for _, key := range tt.wantFieldKeys {
				assert.NotEmpty(t, fieldErrs[key], "expected field error for key %q", key)
			}
		})
	}
}

func TestPriceLineItem_InputCurrencyAndSafetyGuards(t *testing.T) {
	t.Parallel()

	t.Run("rejects mismatched currency on modifier delta", func(t *testing.T) {
		t.Parallel()
		groups := []dispatch.ModifierGroup{
			{
				ID:        "extras",
				Name:      "Extras",
				MinSelect: 0,
				MaxSelect: 1,
				Options: []dispatch.ModifierOption{
					{ID: "euro-cheese", Name: "Euro Cheese", PriceDelta: money.MustNew(200, money.EUR), Available: true},
				},
			},
		}
		_, err := dispatch.PriceLineItem(money.MustNew(1000, money.USD), 1, groups, []string{"euro-cheese"})
		require.ErrorIs(t, err, money.ErrCurrencyMismatch)
	})

	t.Run("rejects negative computed unit total from negative delta", func(t *testing.T) {
		t.Parallel()
		groups := []dispatch.ModifierGroup{
			{
				ID:        "adj",
				Name:      "Adjustments",
				MinSelect: 0,
				MaxSelect: 1,
				Options: []dispatch.ModifierOption{
					{ID: "huge-discount", Name: "Huge Discount", PriceDelta: money.MustNew(-500, money.USD), Available: true},
				},
			},
		}
		_, err := dispatch.PriceLineItem(money.MustNew(300, money.USD), 1, groups, []string{"huge-discount"})
		require.ErrorIs(t, err, dispatch.ErrInvalidInput)
	})

	t.Run("rejects invalid base currency, negative base, and non-positive quantity", func(t *testing.T) {
		t.Parallel()
		_, err := dispatch.PriceLineItem(money.Money{Amount: 500}, 1, nil, nil)
		require.ErrorIs(t, err, dispatch.ErrInvalidInput)
		require.ErrorIs(t, err, money.ErrInvalidCurrency)

		_, err = dispatch.PriceLineItem(money.MustNew(-100, money.USD), 1, nil, nil)
		require.ErrorIs(t, err, dispatch.ErrInvalidInput)

		_, err = dispatch.PriceLineItem(money.MustNew(500, money.USD), 0, nil, nil)
		require.ErrorIs(t, err, dispatch.ErrInvalidInput)

		_, err = dispatch.PriceLineItem(money.MustNew(500, money.USD), -2, nil, nil)
		require.ErrorIs(t, err, dispatch.ErrInvalidInput)
	})

	t.Run("rejects duplicate group or option ids across groups", func(t *testing.T) {
		t.Parallel()
		dupGroups := []dispatch.ModifierGroup{
			{ID: "g1", Options: []dispatch.ModifierOption{{ID: "o1", Available: true}}},
			{ID: "g1", Options: []dispatch.ModifierOption{{ID: "o2", Available: true}}},
		}
		_, err := dispatch.PriceLineItem(money.MustNew(500, money.USD), 1, dupGroups, nil)
		require.ErrorIs(t, err, dispatch.ErrInvalidModifierGroup)

		dupOptsAcrossGroups := []dispatch.ModifierGroup{
			{ID: "g1", Options: []dispatch.ModifierOption{{ID: "shared", Available: true}}},
			{ID: "g2", Options: []dispatch.ModifierOption{{ID: "shared", Available: true}}},
		}
		_, err = dispatch.PriceLineItem(money.MustNew(500, money.USD), 1, dupOptsAcrossGroups, nil)
		require.ErrorIs(t, err, dispatch.ErrInvalidModifierGroup)
	})

	t.Run("rejects line total overflow", func(t *testing.T) {
		t.Parallel()
		_, err := dispatch.PriceLineItem(money.MustNew(math.MaxInt64/2, money.USD), 3, nil, nil)
		require.ErrorIs(t, err, money.ErrOverflow)
	})
}
