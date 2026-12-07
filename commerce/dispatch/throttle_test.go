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
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/dispatch"
)

func TestThrottlePolicy_Validate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		policy  dispatch.ThrottlePolicy
		wantErr error
	}{
		{
			name: "valid standard policy",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes:      15,
				ActiveThreshold:      5,
				StepTickets:          3,
				PenaltyMinutes:       5,
				MaxPrepMinutes:       45,
				PauseAtActiveTickets: 25,
			},
		},
		{
			name: "valid fixed-prep policy without penalties",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 12,
			},
		},
		{
			name: "non-positive base prep rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 0,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
		{
			name: "negative active threshold rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 15,
				ActiveThreshold: -1,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
		{
			name: "negative step tickets rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 15,
				StepTickets:     -2,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
		{
			name: "negative penalty minutes rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 15,
				PenaltyMinutes:  -5,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
		{
			name: "positive penalty with zero step tickets rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 15,
				StepTickets:     0,
				PenaltyMinutes:  5,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
		{
			name: "max prep below base prep rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 20,
				MaxPrepMinutes:  15,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
		{
			name: "negative max prep rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 15,
				MaxPrepMinutes:  -1,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
		{
			name: "negative pause threshold rejected",
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes:      15,
				PauseAtActiveTickets: -1,
			},
			wantErr: dispatch.ErrInvalidThrottlePolicy,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.policy.Validate()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestQuoteETA_ScalingCurveAndPause(t *testing.T) {
	t.Parallel()

	policy := dispatch.ThrottlePolicy{
		BasePrepMinutes:      15,
		ActiveThreshold:      5,
		StepTickets:          3,
		PenaltyMinutes:       5,
		MaxPrepMinutes:       30,
		PauseAtActiveTickets: 20,
	}

	tests := []struct {
		name              string
		mode              dispatch.OrderMode
		activeTickets     int
		zoneExtraMinutes  int
		policy            dispatch.ThrottlePolicy
		wantThrottleMin   int
		wantPrepMin       int
		wantDeliveryExtra int
		wantTotalMin      int
		wantThrottled     bool
		wantErr           error
	}{
		{
			name:              "idle kitchen delivery",
			mode:              dispatch.ModeDelivery,
			activeTickets:     0,
			zoneExtraMinutes:  12,
			policy:            policy,
			wantThrottleMin:   0,
			wantPrepMin:       15,
			wantDeliveryExtra: 12,
			wantTotalMin:      27,
			wantThrottled:     false,
		},
		{
			name:              "at exact ActiveThreshold has zero penalty",
			mode:              dispatch.ModeDelivery,
			activeTickets:     5,
			zoneExtraMinutes:  10,
			policy:            policy,
			wantThrottleMin:   0,
			wantPrepMin:       15,
			wantDeliveryExtra: 10,
			wantTotalMin:      25,
			wantThrottled:     false,
		},
		{
			name:              "first ticket above threshold triggers step 1 (+5m)",
			mode:              dispatch.ModeDelivery,
			activeTickets:     6,
			zoneExtraMinutes:  10,
			policy:            policy,
			wantThrottleMin:   5,
			wantPrepMin:       20,
			wantDeliveryExtra: 10,
			wantTotalMin:      30,
			wantThrottled:     true,
		},
		{
			name:              "top of step 1 (excess 3) stays at +5m",
			mode:              dispatch.ModeDelivery,
			activeTickets:     8,
			zoneExtraMinutes:  10,
			policy:            policy,
			wantThrottleMin:   5,
			wantPrepMin:       20,
			wantDeliveryExtra: 10,
			wantTotalMin:      30,
			wantThrottled:     true,
		},
		{
			name:              "step 2 (excess 4) adds +10m",
			mode:              dispatch.ModeDelivery,
			activeTickets:     9,
			zoneExtraMinutes:  10,
			policy:            policy,
			wantThrottleMin:   10,
			wantPrepMin:       25,
			wantDeliveryExtra: 10,
			wantTotalMin:      35,
			wantThrottled:     true,
		},
		{
			name:              "step 3 (excess 7) hits MaxPrepMinutes cap (30m)",
			mode:              dispatch.ModeDelivery,
			activeTickets:     12,
			zoneExtraMinutes:  10,
			policy:            policy,
			wantThrottleMin:   15,
			wantPrepMin:       30,
			wantDeliveryExtra: 10,
			wantTotalMin:      40,
			wantThrottled:     true,
		},
		{
			name:              "high load below pause limit stays capped at MaxPrepMinutes (30m)",
			mode:              dispatch.ModeDelivery,
			activeTickets:     19,
			zoneExtraMinutes:  10,
			policy:            policy,
			wantThrottleMin:   15,
			wantPrepMin:       30,
			wantDeliveryExtra: 10,
			wantTotalMin:      40,
			wantThrottled:     true,
		},
		{
			name:             "exact PauseAtActiveTickets triggers ErrKitchenPaused",
			mode:             dispatch.ModeDelivery,
			activeTickets:    20,
			zoneExtraMinutes: 10,
			policy:           policy,
			wantErr:          dispatch.ErrKitchenPaused,
		},
		{
			name:             "above PauseAtActiveTickets triggers ErrKitchenPaused",
			mode:             dispatch.ModePickup,
			activeTickets:    35,
			zoneExtraMinutes: 0,
			policy:           policy,
			wantErr:          dispatch.ErrKitchenPaused,
		},
		{
			name:              "pickup ignores zoneExtraMinutes while applying throttle",
			mode:              dispatch.ModePickup,
			activeTickets:     9,
			zoneExtraMinutes:  15,
			policy:            policy,
			wantThrottleMin:   10,
			wantPrepMin:       25,
			wantDeliveryExtra: 0,
			wantTotalMin:      25,
			wantThrottled:     true,
		},
		{
			name:              "dine_in ignores zoneExtraMinutes while applying throttle",
			mode:              dispatch.ModeDineIn,
			activeTickets:     6,
			zoneExtraMinutes:  20,
			policy:            policy,
			wantThrottleMin:   5,
			wantPrepMin:       20,
			wantDeliveryExtra: 0,
			wantTotalMin:      20,
			wantThrottled:     true,
		},
		{
			name:             "uncapped policy with pause disabled scales linearly",
			mode:             dispatch.ModePickup,
			activeTickets:    10,
			zoneExtraMinutes: 0,
			policy: dispatch.ThrottlePolicy{
				BasePrepMinutes: 10,
				ActiveThreshold: 2,
				StepTickets:     2,
				PenaltyMinutes:  4,
			},
			wantThrottleMin:   16, // excess 8 -> 4 steps * 4m
			wantPrepMin:       26,
			wantDeliveryExtra: 0,
			wantTotalMin:      26,
			wantThrottled:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			q, err := dispatch.QuoteETA(tt.mode, tt.activeTickets, tt.zoneExtraMinutes, tt.policy)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.mode, q.Mode)
			assert.Equal(t, tt.activeTickets, q.ActiveTickets)
			assert.Equal(t, tt.policy.BasePrepMinutes, q.BasePrepMinutes)
			assert.Equal(t, tt.wantThrottleMin, q.ThrottleMinutes)
			assert.Equal(t, tt.wantPrepMin, q.PrepMinutes)
			assert.Equal(t, tt.wantDeliveryExtra, q.DeliveryExtraMinutes)
			assert.Equal(t, tt.wantTotalMin, q.TotalMinutes)
			assert.Equal(t, time.Duration(tt.wantTotalMin)*time.Minute, q.EstimatedDuration)
			assert.Equal(t, tt.wantThrottled, q.Throttled)
		})
	}
}

func TestQuoteETA_InputValidationAndOverflowGuards(t *testing.T) {
	t.Parallel()

	validPolicy := dispatch.ThrottlePolicy{
		BasePrepMinutes: 15,
		ActiveThreshold: 5,
		StepTickets:     2,
		PenaltyMinutes:  5,
	}

	_, err := dispatch.QuoteETA(dispatch.OrderMode("bogus"), 0, 0, validPolicy)
	require.ErrorIs(t, err, dispatch.ErrInvalidOrderMode)

	_, err = dispatch.QuoteETA(dispatch.ModeDelivery, -1, 0, validPolicy)
	require.ErrorIs(t, err, dispatch.ErrInvalidInput)

	_, err = dispatch.QuoteETA(dispatch.ModeDelivery, 0, -5, validPolicy)
	require.ErrorIs(t, err, dispatch.ErrInvalidInput)

	_, err = dispatch.QuoteETA(dispatch.ModeDelivery, 0, 0, dispatch.ThrottlePolicy{})
	require.ErrorIs(t, err, dispatch.ErrInvalidThrottlePolicy)

	// Uncapped huge penalty overflow rejected safely instead of wrapping.
	_, err = dispatch.QuoteETA(dispatch.ModePickup, math.MaxInt, 0, dispatch.ThrottlePolicy{
		BasePrepMinutes: 15,
		ActiveThreshold: 0,
		StepTickets:     1,
		PenaltyMinutes:  10,
	})
	require.ErrorIs(t, err, dispatch.ErrInvalidInput)
}
