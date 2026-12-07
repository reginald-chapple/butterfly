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
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/dispatch"
)

func TestOrderMode_AndTicketStatusHelpers(t *testing.T) {
	t.Parallel()

	assert.True(t, dispatch.ModeDelivery.IsValid())
	assert.True(t, dispatch.ModePickup.IsValid())
	assert.True(t, dispatch.ModeDineIn.IsValid())
	assert.False(t, dispatch.OrderMode("drone").IsValid())
	assert.False(t, dispatch.OrderMode("").IsValid())

	activeStatuses := []dispatch.TicketStatus{
		dispatch.StatusReceived,
		dispatch.StatusPrepping,
		dispatch.StatusReady,
		dispatch.StatusOutForDelivery,
	}
	for _, s := range activeStatuses {
		assert.True(t, s.IsValid())
		assert.True(t, s.IsActive())
		assert.False(t, s.IsTerminal())
	}

	terminalStatuses := []dispatch.TicketStatus{
		dispatch.StatusCompleted,
		dispatch.StatusCanceled,
	}
	for _, s := range terminalStatuses {
		assert.True(t, s.IsValid())
		assert.False(t, s.IsActive())
		assert.True(t, s.IsTerminal())
	}

	assert.False(t, dispatch.TicketStatus("unknown").IsValid())
	assert.False(t, dispatch.TicketStatus("unknown").IsActive())
	assert.False(t, dispatch.TicketStatus("unknown").IsTerminal())
}

func TestStagesForMode(t *testing.T) {
	t.Parallel()

	deliveryStages, err := dispatch.StagesForMode(dispatch.ModeDelivery)
	require.NoError(t, err)
	assert.Equal(t, []dispatch.TicketStatus{
		dispatch.StatusReceived,
		dispatch.StatusPrepping,
		dispatch.StatusReady,
		dispatch.StatusOutForDelivery,
		dispatch.StatusCompleted,
	}, deliveryStages)

	for _, mode := range []dispatch.OrderMode{dispatch.ModePickup, dispatch.ModeDineIn} {
		stages, err := dispatch.StagesForMode(mode)
		require.NoError(t, err)
		assert.Equal(t, []dispatch.TicketStatus{
			dispatch.StatusReceived,
			dispatch.StatusPrepping,
			dispatch.StatusReady,
			dispatch.StatusCompleted,
		}, stages)
	}

	_, err = dispatch.StagesForMode(dispatch.OrderMode("curbside"))
	require.ErrorIs(t, err, dispatch.ErrInvalidOrderMode)
}

func TestNextStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		mode     dispatch.OrderMode
		current  dispatch.TicketStatus
		wantNext dispatch.TicketStatus
		wantOK   bool
	}{
		// Delivery progression
		{name: "delivery received -> prepping", mode: dispatch.ModeDelivery, current: dispatch.StatusReceived, wantNext: dispatch.StatusPrepping, wantOK: true},
		{name: "delivery prepping -> ready", mode: dispatch.ModeDelivery, current: dispatch.StatusPrepping, wantNext: dispatch.StatusReady, wantOK: true},
		{name: "delivery ready -> out_for_delivery", mode: dispatch.ModeDelivery, current: dispatch.StatusReady, wantNext: dispatch.StatusOutForDelivery, wantOK: true},
		{name: "delivery out_for_delivery -> completed", mode: dispatch.ModeDelivery, current: dispatch.StatusOutForDelivery, wantNext: dispatch.StatusCompleted, wantOK: true},
		{name: "delivery completed terminal", mode: dispatch.ModeDelivery, current: dispatch.StatusCompleted, wantOK: false},
		{name: "delivery canceled terminal", mode: dispatch.ModeDelivery, current: dispatch.StatusCanceled, wantOK: false},

		// Pickup progression
		{name: "pickup received -> prepping", mode: dispatch.ModePickup, current: dispatch.StatusReceived, wantNext: dispatch.StatusPrepping, wantOK: true},
		{name: "pickup prepping -> ready", mode: dispatch.ModePickup, current: dispatch.StatusPrepping, wantNext: dispatch.StatusReady, wantOK: true},
		{name: "pickup ready -> completed", mode: dispatch.ModePickup, current: dispatch.StatusReady, wantNext: dispatch.StatusCompleted, wantOK: true},
		{name: "pickup out_for_delivery unsupported", mode: dispatch.ModePickup, current: dispatch.StatusOutForDelivery, wantOK: false},
		{name: "pickup completed terminal", mode: dispatch.ModePickup, current: dispatch.StatusCompleted, wantOK: false},
		{name: "pickup canceled terminal", mode: dispatch.ModePickup, current: dispatch.StatusCanceled, wantOK: false},

		// Dine-in progression
		{name: "dine_in received -> prepping", mode: dispatch.ModeDineIn, current: dispatch.StatusReceived, wantNext: dispatch.StatusPrepping, wantOK: true},
		{name: "dine_in prepping -> ready", mode: dispatch.ModeDineIn, current: dispatch.StatusPrepping, wantNext: dispatch.StatusReady, wantOK: true},
		{name: "dine_in ready -> completed", mode: dispatch.ModeDineIn, current: dispatch.StatusReady, wantNext: dispatch.StatusCompleted, wantOK: true},
		{name: "dine_in out_for_delivery unsupported", mode: dispatch.ModeDineIn, current: dispatch.StatusOutForDelivery, wantOK: false},
		{name: "dine_in completed terminal", mode: dispatch.ModeDineIn, current: dispatch.StatusCompleted, wantOK: false},
		{name: "dine_in canceled terminal", mode: dispatch.ModeDineIn, current: dispatch.StatusCanceled, wantOK: false},

		// Invalid inputs
		{name: "invalid mode", mode: dispatch.OrderMode("unknown"), current: dispatch.StatusReceived, wantOK: false},
		{name: "invalid status", mode: dispatch.ModeDelivery, current: dispatch.TicketStatus("plated"), wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := dispatch.NextStatus(tt.mode, tt.current)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantNext, got)
		})
	}
}

func TestValidateTransition_ExhaustiveMatrix(t *testing.T) {
	t.Parallel()

	allStatuses := []dispatch.TicketStatus{
		dispatch.StatusReceived,
		dispatch.StatusPrepping,
		dispatch.StatusReady,
		dispatch.StatusOutForDelivery,
		dispatch.StatusCompleted,
		dispatch.StatusCanceled,
	}

	type edge struct {
		from dispatch.TicketStatus
		to   dispatch.TicketStatus
	}

	allowedByMode := map[dispatch.OrderMode]map[edge]bool{
		dispatch.ModeDelivery: {
			{dispatch.StatusReceived, dispatch.StatusPrepping}:          true,
			{dispatch.StatusPrepping, dispatch.StatusReady}:             true,
			{dispatch.StatusReady, dispatch.StatusOutForDelivery}:       true,
			{dispatch.StatusOutForDelivery, dispatch.StatusCompleted}:   true,
			{dispatch.StatusReceived, dispatch.StatusCanceled}:          true,
			{dispatch.StatusPrepping, dispatch.StatusCanceled}:          true,
			{dispatch.StatusReady, dispatch.StatusCanceled}:             true,
		},
		dispatch.ModePickup: {
			{dispatch.StatusReceived, dispatch.StatusPrepping}:  true,
			{dispatch.StatusPrepping, dispatch.StatusReady}:     true,
			{dispatch.StatusReady, dispatch.StatusCompleted}:    true,
			{dispatch.StatusReceived, dispatch.StatusCanceled}:  true,
			{dispatch.StatusPrepping, dispatch.StatusCanceled}:  true,
			{dispatch.StatusReady, dispatch.StatusCanceled}:     true,
		},
		dispatch.ModeDineIn: {
			{dispatch.StatusReceived, dispatch.StatusPrepping}:  true,
			{dispatch.StatusPrepping, dispatch.StatusReady}:     true,
			{dispatch.StatusReady, dispatch.StatusCompleted}:    true,
			{dispatch.StatusReceived, dispatch.StatusCanceled}:  true,
			{dispatch.StatusPrepping, dispatch.StatusCanceled}:  true,
			{dispatch.StatusReady, dispatch.StatusCanceled}:     true,
		},
	}

	for _, mode := range []dispatch.OrderMode{dispatch.ModeDelivery, dispatch.ModePickup, dispatch.ModeDineIn} {
		allowed := allowedByMode[mode]
		for _, from := range allStatuses {
			for _, to := range allStatuses {
				name := fmt.Sprintf("%s/%s_to_%s", mode, from, to)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					err := dispatch.ValidateTransition(mode, from, to)
					if allowed[edge{from: from, to: to}] {
						require.NoError(t, err)
						return
					}
					require.ErrorIs(t, err, dispatch.ErrInvalidTransition)
				})
			}
		}
	}
}

func TestValidateTransition_InvalidInputs(t *testing.T) {
	t.Parallel()

	err := dispatch.ValidateTransition(dispatch.OrderMode("invalid"), dispatch.StatusReceived, dispatch.StatusPrepping)
	require.ErrorIs(t, err, dispatch.ErrInvalidOrderMode)

	err = dispatch.ValidateTransition(dispatch.ModeDelivery, dispatch.TicketStatus("bogus"), dispatch.StatusPrepping)
	require.ErrorIs(t, err, dispatch.ErrInvalidTicketStatus)

	err = dispatch.ValidateTransition(dispatch.ModeDelivery, dispatch.StatusReceived, dispatch.TicketStatus("bogus"))
	require.ErrorIs(t, err, dispatch.ErrInvalidTicketStatus)
}

func TestValidateForceCancel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mode    dispatch.OrderMode
		from    dispatch.TicketStatus
		wantErr error
	}{
		{name: "delivery received force-cancel allowed", mode: dispatch.ModeDelivery, from: dispatch.StatusReceived},
		{name: "delivery out_for_delivery force-cancel allowed", mode: dispatch.ModeDelivery, from: dispatch.StatusOutForDelivery},
		{name: "delivery completed force-cancel allowed", mode: dispatch.ModeDelivery, from: dispatch.StatusCompleted},
		{name: "pickup completed force-cancel allowed", mode: dispatch.ModePickup, from: dispatch.StatusCompleted},
		{name: "dine_in ready force-cancel allowed", mode: dispatch.ModeDineIn, from: dispatch.StatusReady},
		{name: "already canceled rejected", mode: dispatch.ModeDelivery, from: dispatch.StatusCanceled, wantErr: dispatch.ErrInvalidTransition},
		{name: "pickup out_for_delivery rejected", mode: dispatch.ModePickup, from: dispatch.StatusOutForDelivery, wantErr: dispatch.ErrInvalidTransition},
		{name: "invalid mode rejected", mode: dispatch.OrderMode("nope"), from: dispatch.StatusReceived, wantErr: dispatch.ErrInvalidOrderMode},
		{name: "invalid status rejected", mode: dispatch.ModeDelivery, from: dispatch.TicketStatus("nope"), wantErr: dispatch.ErrInvalidTicketStatus},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := dispatch.ValidateForceCancel(tt.mode, tt.from)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}
