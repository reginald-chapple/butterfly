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
	"math"
	"time"
)

// Sentinel errors returned by kitchen load-throttling and ETA quoting.
var (
	// ErrInvalidThrottlePolicy indicates a ThrottlePolicy contains negative or contradictory values.
	ErrInvalidThrottlePolicy = errors.New("dispatch: invalid throttle policy")

	// ErrKitchenPaused indicates the kitchen has reached or exceeded
	// PauseAtActiveTickets and is temporarily not accepting new orders.
	ErrKitchenPaused = errors.New("dispatch: kitchen is paused due to high load")
)

// ThrottlePolicy controls how quoted kitchen preparation time scales with
// active ticket load and when the kitchen automatically pauses new orders.
type ThrottlePolicy struct {
	// BasePrepMinutes is the baseline kitchen prep time under normal load (> 0).
	BasePrepMinutes int `json:"base_prep_minutes"`

	// ActiveThreshold is the maximum number of active tickets handled at
	// BasePrepMinutes before load penalties begin (>= 0).
	ActiveThreshold int `json:"active_threshold"`

	// StepTickets is the ticket tier size above ActiveThreshold per
	// PenaltyMinutes increment. Required (> 0) whenever PenaltyMinutes > 0.
	StepTickets int `json:"step_tickets"`

	// PenaltyMinutes is the extra prep minutes added for each tier of
	// StepTickets (or partial tier) above ActiveThreshold (>= 0).
	PenaltyMinutes int `json:"penalty_minutes"`

	// MaxPrepMinutes caps total quoted prep time (BasePrepMinutes +
	// ThrottleMinutes). Zero disables the cap; positive values must be
	// >= BasePrepMinutes.
	MaxPrepMinutes int `json:"max_prep_minutes"`

	// PauseAtActiveTickets pauses new orders (returning ErrKitchenPaused) when
	// PauseAtActiveTickets > 0 && activeTickets >= PauseAtActiveTickets.
	PauseAtActiveTickets int `json:"pause_at_active_tickets"`
}

// Validate checks that p has consistent, non-negative pacing bounds.
func (p ThrottlePolicy) Validate() error {
	if p.BasePrepMinutes <= 0 {
		return fmt.Errorf("%w: base_prep_minutes %d must be positive", ErrInvalidThrottlePolicy, p.BasePrepMinutes)
	}
	if p.ActiveThreshold < 0 {
		return fmt.Errorf("%w: active_threshold %d must be non-negative", ErrInvalidThrottlePolicy, p.ActiveThreshold)
	}
	if p.StepTickets < 0 {
		return fmt.Errorf("%w: step_tickets %d must be non-negative", ErrInvalidThrottlePolicy, p.StepTickets)
	}
	if p.PenaltyMinutes < 0 {
		return fmt.Errorf("%w: penalty_minutes %d must be non-negative", ErrInvalidThrottlePolicy, p.PenaltyMinutes)
	}
	if p.PenaltyMinutes > 0 && p.StepTickets == 0 {
		return fmt.Errorf("%w: step_tickets must be positive when penalty_minutes > 0", ErrInvalidThrottlePolicy)
	}
	if p.MaxPrepMinutes < 0 {
		return fmt.Errorf("%w: max_prep_minutes %d must be non-negative", ErrInvalidThrottlePolicy, p.MaxPrepMinutes)
	}
	if p.MaxPrepMinutes > 0 && p.MaxPrepMinutes < p.BasePrepMinutes {
		return fmt.Errorf(
			"%w: max_prep_minutes %d cannot be less than base_prep_minutes %d",
			ErrInvalidThrottlePolicy,
			p.MaxPrepMinutes,
			p.BasePrepMinutes,
		)
	}
	if p.PauseAtActiveTickets < 0 {
		return fmt.Errorf("%w: pause_at_active_tickets %d must be non-negative", ErrInvalidThrottlePolicy, p.PauseAtActiveTickets)
	}
	return nil
}

// ETAQuote is the deterministic preparation and delivery time quote produced
// by QuoteETA for a given order mode and kitchen load snapshot.
type ETAQuote struct {
	Mode                 OrderMode     `json:"mode"`
	ActiveTickets        int           `json:"active_tickets"`
	BasePrepMinutes      int           `json:"base_prep_minutes"`
	ThrottleMinutes      int           `json:"throttle_minutes"`
	PrepMinutes          int           `json:"prep_minutes"`
	DeliveryExtraMinutes int           `json:"delivery_extra_minutes"`
	TotalMinutes         int           `json:"total_minutes"`
	EstimatedDuration    time.Duration `json:"estimated_duration"`
	Throttled            bool          `json:"throttled"`
}

// QuoteETA computes a load-adjusted ETA quote for mode given the current
// activeTickets count, delivery zoneExtraMinutes, and policy.
//
// Scaling curve:
//   - If policy.PauseAtActiveTickets > 0 && activeTickets >= policy.PauseAtActiveTickets,
//     returns ErrKitchenPaused.
//   - When activeTickets <= policy.ActiveThreshold, ThrottleMinutes is 0.
//   - When activeTickets > policy.ActiveThreshold and policy.PenaltyMinutes > 0,
//     steps = ceil((activeTickets - ActiveThreshold) / StepTickets) and
//     ThrottleMinutes = steps * PenaltyMinutes, capped so PrepMinutes <= MaxPrepMinutes
//     when MaxPrepMinutes > 0.
//   - zoneExtraMinutes is added to TotalMinutes only for ModeDelivery (ignored
//     for ModePickup and ModeDineIn, while still validated as non-negative).
func QuoteETA(
	mode OrderMode,
	activeTickets int,
	zoneExtraMinutes int,
	policy ThrottlePolicy,
) (ETAQuote, error) {
	if !mode.IsValid() {
		return ETAQuote{}, fmt.Errorf("%w: %q", ErrInvalidOrderMode, mode)
	}
	if activeTickets < 0 {
		return ETAQuote{}, fmt.Errorf("%w: active_tickets %d must be non-negative", ErrInvalidInput, activeTickets)
	}
	if zoneExtraMinutes < 0 {
		return ETAQuote{}, fmt.Errorf("%w: zone_extra_minutes %d must be non-negative", ErrInvalidInput, zoneExtraMinutes)
	}
	if err := policy.Validate(); err != nil {
		return ETAQuote{}, err
	}

	if policy.PauseAtActiveTickets > 0 && activeTickets >= policy.PauseAtActiveTickets {
		return ETAQuote{}, fmt.Errorf(
			"%w: active tickets %d reached pause limit %d",
			ErrKitchenPaused,
			activeTickets,
			policy.PauseAtActiveTickets,
		)
	}

	throttleMinutes := 0
	if activeTickets > policy.ActiveThreshold && policy.PenaltyMinutes > 0 {
		excess := activeTickets - policy.ActiveThreshold
		// 1 + (excess-1)/StepTickets computes ceil(excess / StepTickets) without
		// risking signed addition overflow.
		steps := 1 + (excess-1)/policy.StepTickets

		maxAddable := math.MaxInt - policy.BasePrepMinutes
		if policy.MaxPrepMinutes > 0 {
			maxAddable = policy.MaxPrepMinutes - policy.BasePrepMinutes
		}

		if steps > maxAddable/policy.PenaltyMinutes {
			if policy.MaxPrepMinutes > 0 {
				throttleMinutes = maxAddable
			} else {
				return ETAQuote{}, fmt.Errorf("%w: throttled prep minutes overflow", ErrInvalidInput)
			}
		} else {
			throttleMinutes = steps * policy.PenaltyMinutes
		}
	}

	prepMinutes := policy.BasePrepMinutes + throttleMinutes
	deliveryExtra := 0
	if mode == ModeDelivery {
		deliveryExtra = zoneExtraMinutes
	}

	if deliveryExtra > math.MaxInt-prepMinutes {
		return ETAQuote{}, fmt.Errorf("%w: total eta minutes overflow", ErrInvalidInput)
	}
	totalMinutes := prepMinutes + deliveryExtra

	const maxDurationMinutes = int64(math.MaxInt64 / int64(time.Minute))
	if int64(totalMinutes) > maxDurationMinutes {
		return ETAQuote{}, fmt.Errorf("%w: estimated duration overflow", ErrInvalidInput)
	}

	return ETAQuote{
		Mode:                 mode,
		ActiveTickets:        activeTickets,
		BasePrepMinutes:      policy.BasePrepMinutes,
		ThrottleMinutes:      throttleMinutes,
		PrepMinutes:          prepMinutes,
		DeliveryExtraMinutes: deliveryExtra,
		TotalMinutes:         totalMinutes,
		EstimatedDuration:    time.Duration(totalMinutes) * time.Minute,
		Throttled:            throttleMinutes > 0,
	}, nil
}
