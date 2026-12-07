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
)

// Sentinel errors returned by KDS ticket state-machine operations.
var (
	// ErrInvalidOrderMode indicates an unrecognized OrderMode value.
	ErrInvalidOrderMode = errors.New("dispatch: invalid order mode")

	// ErrInvalidTicketStatus indicates an unrecognized TicketStatus value.
	ErrInvalidTicketStatus = errors.New("dispatch: invalid ticket status")

	// ErrInvalidTransition indicates a requested KDS status change is illegal
	// for the ticket's OrderMode and current TicketStatus.
	ErrInvalidTransition = errors.New("dispatch: invalid ticket transition")
)

// OrderMode identifies how a restaurant order is fulfilled.
type OrderMode string

const (
	// ModeDelivery fulfills the order via local delivery courier.
	ModeDelivery OrderMode = "delivery"

	// ModePickup fulfills the order at the restaurant pickup counter.
	ModePickup OrderMode = "pickup"

	// ModeDineIn fulfills the order for on-premise table service.
	ModeDineIn OrderMode = "dine_in"
)

// IsValid reports whether m is one of the supported OrderMode values.
func (m OrderMode) IsValid() bool {
	switch m {
	case ModeDelivery, ModePickup, ModeDineIn:
		return true
	default:
		return false
	}
}

// TicketStatus represents the lifecycle state of a Kitchen Display System (KDS)
// order ticket.
type TicketStatus string

const (
	// StatusReceived indicates the order has been accepted and queued for the kitchen.
	StatusReceived TicketStatus = "received"

	// StatusPrepping indicates kitchen staff are actively preparing the order.
	StatusPrepping TicketStatus = "prepping"

	// StatusReady indicates the order is plated/packed and ready for handoff or dispatch.
	StatusReady TicketStatus = "ready"

	// StatusOutForDelivery indicates a delivery order has left the kitchen with a courier.
	StatusOutForDelivery TicketStatus = "out_for_delivery"

	// StatusCompleted indicates the order has been delivered or handed off to the diner.
	StatusCompleted TicketStatus = "completed"

	// StatusCanceled indicates the order was canceled and will not be fulfilled.
	StatusCanceled TicketStatus = "canceled"
)

// IsValid reports whether s is one of the defined TicketStatus values.
func (s TicketStatus) IsValid() bool {
	switch s {
	case StatusReceived,
		StatusPrepping,
		StatusReady,
		StatusOutForDelivery,
		StatusCompleted,
		StatusCanceled:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether s is a final state with no further normal transitions.
func (s TicketStatus) IsTerminal() bool {
	return s == StatusCompleted || s == StatusCanceled
}

// IsActive reports whether s represents an open in-flight kitchen/dispatch ticket.
func (s TicketStatus) IsActive() bool {
	switch s {
	case StatusReceived, StatusPrepping, StatusReady, StatusOutForDelivery:
		return true
	default:
		return false
	}
}

// StagesForMode returns the ordered happy-path progression of TicketStatus
// stages for mode, suitable for rendering live customer order trackers.
func StagesForMode(mode OrderMode) ([]TicketStatus, error) {
	switch mode {
	case ModeDelivery:
		return []TicketStatus{
			StatusReceived,
			StatusPrepping,
			StatusReady,
			StatusOutForDelivery,
			StatusCompleted,
		}, nil
	case ModePickup, ModeDineIn:
		return []TicketStatus{
			StatusReceived,
			StatusPrepping,
			StatusReady,
			StatusCompleted,
		}, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidOrderMode, mode)
	}
}

// NextStatus returns the next happy-path TicketStatus for a KDS bump action
// given mode and current status, or ("", false) when current is terminal or
// not valid for mode.
//
// Progressions:
//   - delivery:          received -> prepping -> ready -> out_for_delivery -> completed
//   - pickup / dine_in:  received -> prepping -> ready -> completed
func NextStatus(mode OrderMode, current TicketStatus) (TicketStatus, bool) {
	if !mode.IsValid() || !current.IsValid() {
		return "", false
	}

	switch current {
	case StatusReceived:
		return StatusPrepping, true
	case StatusPrepping:
		return StatusReady, true
	case StatusReady:
		if mode == ModeDelivery {
			return StatusOutForDelivery, true
		}
		return StatusCompleted, true
	case StatusOutForDelivery:
		if mode == ModeDelivery {
			return StatusCompleted, true
		}
		return "", false
	default:
		return "", false
	}
}

// ValidateTransition verifies whether moving a ticket in mode from state `from`
// to state `to` is permitted under normal KDS workflow rules.
//
// Permitted transitions:
//   - The single next forward stage returned by NextStatus(mode, from).
//   - Transitioning to StatusCanceled strictly before StatusOutForDelivery and
//     StatusCompleted (i.e., from received, prepping, or ready).
//
// Self-transitions, skipping stages, moving backwards, using
// StatusOutForDelivery for pickup/dine_in, and leaving terminal states are
// rejected with ErrInvalidTransition. For staff-initiated refund cancellations
// after dispatch or completion, use ValidateForceCancel.
func ValidateTransition(mode OrderMode, from, to TicketStatus) error {
	if !mode.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidOrderMode, mode)
	}
	if !from.IsValid() {
		return fmt.Errorf("%w: from status %q", ErrInvalidTicketStatus, from)
	}
	if !to.IsValid() {
		return fmt.Errorf("%w: to status %q", ErrInvalidTicketStatus, to)
	}

	if mode != ModeDelivery && (from == StatusOutForDelivery || to == StatusOutForDelivery) {
		return fmt.Errorf(
			"%w: status %q is only valid for %q orders (got mode %q)",
			ErrInvalidTransition,
			StatusOutForDelivery,
			ModeDelivery,
			mode,
		)
	}

	if next, ok := NextStatus(mode, from); ok && next == to {
		return nil
	}

	if to == StatusCanceled {
		switch from {
		case StatusReceived, StatusPrepping, StatusReady:
			return nil
		}
	}

	return fmt.Errorf("%w: mode %q cannot transition from %q to %q", ErrInvalidTransition, mode, from, to)
}

// ValidateForceCancel verifies whether a staff refund workflow may force-cancel
// a ticket currently in state `from` for mode. Unlike ValidateTransition, this
// permits canceling tickets that are already out_for_delivery or completed,
// while still rejecting invalid modes/statuses, mode-incompatible states, and
// already-canceled tickets.
func ValidateForceCancel(mode OrderMode, from TicketStatus) error {
	if !mode.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidOrderMode, mode)
	}
	if !from.IsValid() {
		return fmt.Errorf("%w: from status %q", ErrInvalidTicketStatus, from)
	}
	if mode != ModeDelivery && from == StatusOutForDelivery {
		return fmt.Errorf(
			"%w: status %q is only valid for %q orders (got mode %q)",
			ErrInvalidTransition,
			StatusOutForDelivery,
			ModeDelivery,
			mode,
		)
	}
	if from == StatusCanceled {
		return fmt.Errorf("%w: ticket is already %q", ErrInvalidTransition, StatusCanceled)
	}
	return nil
}
