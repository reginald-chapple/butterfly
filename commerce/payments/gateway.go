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

// Package payments provides a provider-agnostic payment gateway abstraction,
// a zero-config local DevGateway with a production deploy check (commerce.E001),
// a stdlib-based StripeGateway with constant-time webhook verification, and a
// dialect-safe EventStore for idempotent webhook processing.
package payments

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"time"

	"butterfly/commerce/money"
)

const (
	// DefaultWebhookTolerance is the maximum allowed clock skew / replay window
	// when verifying signed webhook timestamps.
	DefaultWebhookTolerance = 5 * time.Minute

	maxWebhookBodyBytes = 1 << 20 // 1 MiB cap to mitigate body-exhaustion DoS
)

// Sentinel errors returned by payment gateways and the webhook EventStore.
var (
	// ErrInvalidInput indicates a required payment, refund, or event parameter is
	// missing, malformed, or violates domain constraints (e.g., non-positive amount).
	ErrInvalidInput = errors.New("payments: invalid input")

	// ErrIntentNotFound indicates no payment intent exists with the given ID.
	ErrIntentNotFound = errors.New("payments: payment intent not found")

	// ErrInvalidState indicates the requested transition is not permitted from
	// the payment intent's current status.
	ErrInvalidState = errors.New("payments: invalid payment intent state")

	// ErrPaymentDeclined indicates the payment method was declined by the provider.
	ErrPaymentDeclined = errors.New("payments: payment declined")

	// ErrRefundExceedsAmount indicates the requested refund exceeds the remaining
	// refundable balance of the payment intent.
	ErrRefundExceedsAmount = errors.New("payments: refund exceeds refundable amount")

	// ErrIdempotencyConflict indicates an idempotency key was reused with
	// different request parameters.
	ErrIdempotencyConflict = errors.New("payments: idempotency key conflict")

	// ErrInvalidWebhookSignature indicates a webhook signature header is missing,
	// malformed, or failed cryptographic verification.
	ErrInvalidWebhookSignature = errors.New("payments: invalid webhook signature")

	// ErrWebhookExpired indicates a webhook timestamp falls outside the permitted
	// replay tolerance window. Errors wrapping ErrWebhookExpired also match
	// ErrInvalidWebhookSignature.
	ErrWebhookExpired = errors.New("payments: webhook timestamp expired")

	// ErrProviderError indicates an unexpected upstream HTTP or API error from a
	// payment provider.
	ErrProviderError = errors.New("payments: provider request failed")
)

// IntentStatus represents the normalized lifecycle state of a PaymentIntent.
type IntentStatus string

const (
	StatusRequiresPayment IntentStatus = "requires_payment"
	StatusProcessing      IntentStatus = "processing"
	StatusSucceeded       IntentStatus = "succeeded"
	StatusCanceled        IntentStatus = "canceled"
	StatusFailed          IntentStatus = "failed"
)

// RefundStatus represents the normalized lifecycle state of a Refund.
type RefundStatus string

const (
	RefundPending   RefundStatus = "pending"
	RefundSucceeded RefundStatus = "succeeded"
	RefundFailed    RefundStatus = "failed"
)

// Canonical webhook event types normalized across providers.
const (
	EventPaymentSucceeded = "payment_intent.succeeded"
	EventPaymentFailed    = "payment_intent.payment_failed"
	EventPaymentCanceled  = "payment_intent.canceled"
	EventChargeRefunded   = "charge.refunded"
)

// PaymentIntent represents a provider-agnostic payment intent.
type PaymentIntent struct {
	ID            string            `json:"id"`
	Provider      string            `json:"provider"`
	OrderID       string            `json:"order_id"`
	Amount        money.Money       `json:"amount"`
	Status        IntentStatus      `json:"status"`
	ClientSecret  string            `json:"client_secret,omitempty"`
	FailureReason string            `json:"failure_reason,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// CreateIntentInput specifies parameters for creating a PaymentIntent.
type CreateIntentInput struct {
	IdempotencyKey string            `json:"idempotency_key"`
	OrderID        string            `json:"order_id"`
	Amount         money.Money       `json:"amount"`
	PaymentMethod  string            `json:"payment_method,omitempty"`
	CaptureManual  bool              `json:"capture_manual,omitempty"`
	Description    string            `json:"description,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// RefundInput specifies parameters for refunding a succeeded PaymentIntent.
// When Amount is nil, the full remaining refundable balance is refunded.
type RefundInput struct {
	IdempotencyKey string            `json:"idempotency_key"`
	IntentID       string            `json:"intent_id"`
	Amount         *money.Money      `json:"amount,omitempty"`
	Reason         string            `json:"reason,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// Refund represents a provider-agnostic refund record.
type Refund struct {
	ID        string            `json:"id"`
	Provider  string            `json:"provider"`
	IntentID  string            `json:"intent_id"`
	Amount    money.Money       `json:"amount"`
	Status    RefundStatus      `json:"status"`
	Reason    string            `json:"reason,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// WebhookEvent represents a verified, provider-normalized payment webhook event.
type WebhookEvent struct {
	ID         string            `json:"id"`
	Provider   string            `json:"provider"`
	Type       string            `json:"type"`
	IntentID   string            `json:"intent_id,omitempty"`
	OrderID    string            `json:"order_id,omitempty"`
	Status     IntentStatus      `json:"status,omitempty"`
	Amount     *money.Money      `json:"amount,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	OccurredAt time.Time         `json:"occurred_at"`
	RawPayload []byte            `json:"-"`
}

// Gateway defines the provider-agnostic contract implemented by DevGateway,
// StripeGateway, and custom payment adapters.
type Gateway interface {
	Name() string
	CreateIntent(ctx context.Context, in CreateIntentInput) (PaymentIntent, error)
	GetIntent(ctx context.Context, intentID string) (PaymentIntent, error)
	ConfirmIntent(ctx context.Context, intentID string, paymentMethod string) (PaymentIntent, error)
	Capture(ctx context.Context, intentID string, amount *money.Money) (PaymentIntent, error)
	Cancel(ctx context.Context, intentID string) (PaymentIntent, error)
	Refund(ctx context.Context, in RefundInput) (Refund, error)
	ParseWebhook(r *http.Request) (WebhookEvent, error)
}

func validateCreateIntentInput(in CreateIntentInput) error {
	if strings.TrimSpace(in.IdempotencyKey) == "" {
		return fmt.Errorf("%w: idempotency_key is required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.OrderID) == "" {
		return fmt.Errorf("%w: order_id is required", ErrInvalidInput)
	}
	if !in.Amount.Currency.IsValid() {
		return fmt.Errorf("%w: %w", ErrInvalidInput, money.ErrInvalidCurrency)
	}
	if !in.Amount.IsPositive() {
		return fmt.Errorf("%w: amount must be positive", ErrInvalidInput)
	}
	return nil
}

func validateRefundInput(in RefundInput) error {
	if strings.TrimSpace(in.IdempotencyKey) == "" {
		return fmt.Errorf("%w: idempotency_key is required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.IntentID) == "" {
		return fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}
	if in.Amount != nil {
		if !in.Amount.Currency.IsValid() {
			return fmt.Errorf("%w: %w", ErrInvalidInput, money.ErrInvalidCurrency)
		}
		if !in.Amount.IsPositive() {
			return fmt.Errorf("%w: refund amount must be positive", ErrInvalidInput)
		}
	}
	return nil
}

func readBoundedBody(r *http.Request, limit int64) ([]byte, error) {
	if r == nil || r.Body == nil {
		return nil, fmt.Errorf("%w: empty webhook request body", ErrInvalidWebhookSignature)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: reading webhook body: %v", ErrInvalidWebhookSignature, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: webhook body exceeds %d bytes", ErrInvalidWebhookSignature, limit)
	}
	return body, nil
}

func cloneMetadata(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	return maps.Clone(src)
}

func cloneIntent(in PaymentIntent) PaymentIntent {
	in.Metadata = cloneMetadata(in.Metadata)
	return in
}

func cloneRefund(in Refund) Refund {
	in.Metadata = cloneMetadata(in.Metadata)
	return in
}
