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

package scheduling

import (
	"fmt"
	"time"

	"butterfly/commerce/money"
)

// CancellationPolicy codifies free-cancellation windows, late-cancellation fee
// percentages (in basis points, 0..10_000), and reschedule cutoff deadlines.
type CancellationPolicy struct {
	// FreeCancelBefore is the minimum notice before appointment start required
	// for a full refund with zero fee (e.g., 24 * time.Hour).
	FreeCancelBefore time.Duration `json:"free_cancel_before"`

	// LateFeeBps is the percentage of the paid amount retained as a late
	// cancellation fee when canceling inside FreeCancelBefore, expressed in
	// basis points (e.g., 5000 = 50%, 10000 = 100%).
	LateFeeBps int64 `json:"late_fee_bps"`

	// AllowRescheduleBefore is the minimum notice before appointment start
	// required to reschedule without staff intervention (e.g., 12 * time.Hour).
	AllowRescheduleBefore time.Duration `json:"allow_reschedule_before"`
}

// CancellationQuote is the deterministic fee-and-refund breakdown produced by
// CancellationPolicy.EvaluateCancellation using exact commerce/money math.
type CancellationQuote struct {
	PaidAmount money.Money `json:"paid_amount"`
	Fee        money.Money `json:"fee"`
	Refund     money.Money `json:"refund"`
	IsLate     bool        `json:"is_late"`
}

// Validate checks that policy durations are non-negative and LateFeeBps is in
// [0, money.BasisPointsDenominator].
func (p CancellationPolicy) Validate() error {
	if p.FreeCancelBefore < 0 {
		return fmt.Errorf("%w: free_cancel_before must be non-negative", ErrInvalidPolicy)
	}
	if p.AllowRescheduleBefore < 0 {
		return fmt.Errorf("%w: allow_reschedule_before must be non-negative", ErrInvalidPolicy)
	}
	if p.LateFeeBps < 0 || p.LateFeeBps > money.BasisPointsDenominator {
		return fmt.Errorf(
			"%w: late_fee_bps %d must be between 0 and %d",
			ErrInvalidPolicy,
			p.LateFeeBps,
			money.BasisPointsDenominator,
		)
	}
	return nil
}

// EvaluateCancellation computes the exact late-cancellation fee and customer
// refund split for paidAmount when canceling an appointment starting at
// appointmentStart at time cancelAt.
//
// Invariant: quote.Fee + quote.Refund == paidAmount with zero rounding drift.
func (p CancellationPolicy) EvaluateCancellation(
	paidAmount money.Money,
	appointmentStart time.Time,
	cancelAt time.Time,
) (CancellationQuote, error) {
	if err := p.Validate(); err != nil {
		return CancellationQuote{}, err
	}
	if !paidAmount.Currency.IsValid() {
		return CancellationQuote{}, fmt.Errorf("%w: %w", ErrInvalidInput, money.ErrInvalidCurrency)
	}
	if paidAmount.IsNegative() {
		return CancellationQuote{}, fmt.Errorf("%w: paid amount must be non-negative", ErrInvalidInput)
	}
	if appointmentStart.IsZero() || cancelAt.IsZero() {
		return CancellationQuote{}, fmt.Errorf("%w: appointment_start and cancel_at are required", ErrInvalidInput)
	}

	notice := appointmentStart.UTC().Sub(cancelAt.UTC())
	if notice >= p.FreeCancelBefore {
		zero, err := money.Zero(paidAmount.Currency)
		if err != nil {
			return CancellationQuote{}, err
		}
		return CancellationQuote{
			PaidAmount: paidAmount,
			Fee:        zero,
			Refund:     paidAmount,
			IsLate:     false,
		}, nil
	}

	fee, err := paidAmount.ApplyBasisPoints(p.LateFeeBps)
	if err != nil {
		return CancellationQuote{}, fmt.Errorf("scheduling: computing late fee: %w", err)
	}
	refund, err := paidAmount.Sub(fee)
	if err != nil {
		return CancellationQuote{}, fmt.Errorf("scheduling: computing refund: %w", err)
	}

	return CancellationQuote{
		PaidAmount: paidAmount,
		Fee:        fee,
		Refund:     refund,
		IsLate:     true,
	}, nil
}

// CanReschedule reports whether an appointment starting at appointmentStart may
// still be rescheduled at rescheduleAt under p.AllowRescheduleBefore.
func (p CancellationPolicy) CanReschedule(appointmentStart, rescheduleAt time.Time) bool {
	if p.AllowRescheduleBefore < 0 || appointmentStart.IsZero() || rescheduleAt.IsZero() {
		return false
	}
	return appointmentStart.UTC().Sub(rescheduleAt.UTC()) >= p.AllowRescheduleBefore
}
