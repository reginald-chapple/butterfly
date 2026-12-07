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

	"butterfly/commerce/money"
)

// ErrInvalidTip indicates a tip specification is negative or ambiguous
// (e.g., negative basis points, negative fixed tip, or supplying both tipBps
// and fixedTip simultaneously).
var ErrInvalidTip = errors.New("dispatch: invalid tip")

// ComputeTip calculates an exact minor-unit tip amount from either a
// percentage of subtotal in basis points (tipBps, where 1500 = 15%, 2000 = 20%)
// or an explicit fixedTip amount.
//
// Business-logic and safety invariants:
//   - subtotal must have a valid currency and be non-negative.
//   - tipBps must be non-negative.
//   - fixedTip, when non-nil, must be non-negative and match subtotal.Currency.
//   - Specifying both a non-zero tipBps and a non-nil fixedTip is rejected with
//     ErrInvalidTip to prevent parameter-smuggling ambiguity.
//   - Percentage tips use commerce/money.Money.ApplyBasisPoints for exact
//     128-bit integer arithmetic with deterministic half-up rounding.
func ComputeTip(subtotal money.Money, tipBps int64, fixedTip *money.Money) (money.Money, error) {
	if !subtotal.Currency.IsValid() {
		return money.Money{}, fmt.Errorf("%w: %w", ErrInvalidInput, money.ErrInvalidCurrency)
	}
	if subtotal.IsNegative() {
		return money.Money{}, fmt.Errorf("%w: subtotal must be non-negative", ErrInvalidInput)
	}
	if tipBps < 0 {
		return money.Money{}, fmt.Errorf("%w: tip_bps %d must be non-negative", ErrInvalidTip, tipBps)
	}

	if fixedTip != nil {
		if tipBps > 0 {
			return money.Money{}, fmt.Errorf("%w: cannot specify both tip_bps (%d) and fixed_tip", ErrInvalidTip, tipBps)
		}
		if !fixedTip.Currency.IsValid() {
			return money.Money{}, fmt.Errorf("%w: fixed tip currency: %w", ErrInvalidTip, money.ErrInvalidCurrency)
		}
		if _, err := subtotal.Compare(*fixedTip); err != nil {
			return money.Money{}, fmt.Errorf("dispatch: fixed tip currency mismatch: %w", err)
		}
		if fixedTip.IsNegative() {
			return money.Money{}, fmt.Errorf("%w: fixed tip %s must be non-negative", ErrInvalidTip, fixedTip.String())
		}
		return *fixedTip, nil
	}

	if tipBps == 0 {
		return money.Zero(subtotal.Currency)
	}

	tip, err := subtotal.ApplyBasisPoints(tipBps)
	if err != nil {
		return money.Money{}, fmt.Errorf("dispatch: computing percentage tip: %w", err)
	}
	return tip, nil
}
