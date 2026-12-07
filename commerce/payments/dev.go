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

package payments

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"butterfly/app"
	"butterfly/checks"
	"butterfly/commerce/money"
	"butterfly/signing"
)

const (
	// DevProviderName is the provider name reported by DevGateway.
	DevProviderName = "dev"

	// DevWebhookSignatureHeader is the HTTP header carrying the HMAC-signed
	// timestamped payload digest produced by DevGateway.SignWebhook.
	DevWebhookSignatureHeader = "X-Butterfly-Dev-Signature"

	// Deterministic test payment method tokens supported by DevGateway.
	DevTokenOK      = "tok_ok"
	DevTokenDecline = "tok_decline"
	DevTokenPending = "tok_pending"

	devWebhookSalt = "butterfly.commerce.payments.dev.webhook"
)

type devConfig struct {
	webhookSecret    []byte
	webhookTolerance time.Duration
	clock            func() time.Time
}

// DevOption configures DevGateway.
type DevOption func(*devConfig)

// WithDevWebhookSecret configures the HMAC secret key used to sign and verify
// DevGateway webhooks. If omitted, an ephemeral 32-byte random key is generated.
func WithDevWebhookSecret(secret string) DevOption {
	return func(c *devConfig) {
		if secret != "" {
			c.webhookSecret = []byte(secret)
		}
	}
}

// WithDevWebhookTolerance overrides the replay tolerance window for
// DevGateway.ParseWebhook (defaults to DefaultWebhookTolerance).
func WithDevWebhookTolerance(d time.Duration) DevOption {
	return func(c *devConfig) {
		if d > 0 {
			c.webhookTolerance = d
		}
	}
}

// WithDevClock overrides the clock used by DevGateway and its webhook signer
// (useful for deterministic unit tests).
func WithDevClock(fn func() time.Time) DevOption {
	return func(c *devConfig) {
		if fn != nil {
			c.clock = fn
		}
	}
}

type devIntentRecord struct {
	intent        PaymentIntent
	captureManual bool
	refunded      int64
}

type devRefundRecord struct {
	refund   Refund
	intentID string
	amount   *money.Money
}

// DevGateway is a pure-Go, zero-key simulated payment gateway intended for
// local development, demos, and automated testing.
//
// Always register DevCheck(gw) with Butterfly's checks registry so
// `butterfly check --deploy` blocks deploying DevGateway to production.
//
// DevGateway is safe for concurrent use.
type DevGateway struct {
	mu               sync.RWMutex
	intents          map[string]*devIntentRecord
	intentByIdemKey  map[string]string
	refunds          map[string]*devRefundRecord
	refundByIdemKey  map[string]string
	signer           *signing.TimestampSigner
	webhookTolerance time.Duration
	clock            func() time.Time
}

var _ Gateway = (*DevGateway)(nil)

// NewDevGateway constructs a new in-memory DevGateway.
func NewDevGateway(opts ...DevOption) (*DevGateway, error) {
	cfg := devConfig{
		webhookTolerance: DefaultWebhookTolerance,
		clock:            func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	secret := cfg.webhookSecret
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("payments: generating dev webhook secret: %w", err)
		}
	}

	ts, err := signing.NewTimestampSigner(
		secret,
		signing.WithSalt(devWebhookSalt),
		signing.WithClock(cfg.clock),
	)
	if err != nil {
		return nil, fmt.Errorf("payments: initializing dev webhook signer: %w", err)
	}

	return &DevGateway{
		intents:          make(map[string]*devIntentRecord),
		intentByIdemKey:  make(map[string]string),
		refunds:          make(map[string]*devRefundRecord),
		refundByIdemKey:  make(map[string]string),
		signer:           ts,
		webhookTolerance: cfg.webhookTolerance,
		clock:            cfg.clock,
	}, nil
}

// Name returns "dev".
func (g *DevGateway) Name() string {
	return DevProviderName
}

// CreateIntent creates a simulated PaymentIntent with idempotency protection.
// If in.PaymentMethod is provided, it is evaluated immediately using DevGateway's
// deterministic test tokens (tok_ok, tok_decline, tok_pending).
func (g *DevGateway) CreateIntent(ctx context.Context, in CreateIntentInput) (PaymentIntent, error) {
	if err := ctx.Err(); err != nil {
		return PaymentIntent{}, err
	}
	if err := validateCreateIntentInput(in); err != nil {
		return PaymentIntent{}, err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if existingID, ok := g.intentByIdemKey[in.IdempotencyKey]; ok {
		rec := g.intents[existingID]
		if rec.intent.OrderID != in.OrderID || !rec.intent.Amount.Equal(in.Amount) {
			return PaymentIntent{}, fmt.Errorf("%w: intent idempotency key %q", ErrIdempotencyConflict, in.IdempotencyKey)
		}
		return cloneIntent(rec.intent), nil
	}

	status, failureReason, err := evaluateDevToken(in.PaymentMethod, in.CaptureManual)
	if err != nil {
		return PaymentIntent{}, err
	}

	now := g.clock().UTC()
	id := "pi_dev_" + uuid.NewString()
	intent := PaymentIntent{
		ID:            id,
		Provider:      DevProviderName,
		OrderID:       in.OrderID,
		Amount:        in.Amount,
		Status:        status,
		ClientSecret:  id + "_secret_" + uuid.NewString(),
		FailureReason: failureReason,
		Metadata:      cloneMetadata(in.Metadata),
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	g.intents[id] = &devIntentRecord{
		intent:        intent,
		captureManual: in.CaptureManual,
	}
	g.intentByIdemKey[in.IdempotencyKey] = id

	return cloneIntent(intent), nil
}

// GetIntent returns the current state of the PaymentIntent identified by intentID.
func (g *DevGateway) GetIntent(ctx context.Context, intentID string) (PaymentIntent, error) {
	if err := ctx.Err(); err != nil {
		return PaymentIntent{}, err
	}
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	rec, ok := g.intents[intentID]
	if !ok {
		return PaymentIntent{}, fmt.Errorf("%w: %s", ErrIntentNotFound, intentID)
	}
	return cloneIntent(rec.intent), nil
}

// ConfirmIntent confirms a PaymentIntent using one of DevGateway's deterministic
// tokens: tok_ok -> succeeded (or processing if CaptureManual), tok_decline ->
// failed, tok_pending -> requires_payment.
func (g *DevGateway) ConfirmIntent(ctx context.Context, intentID string, paymentMethod string) (PaymentIntent, error) {
	if err := ctx.Err(); err != nil {
		return PaymentIntent{}, err
	}
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(paymentMethod) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: payment_method is required", ErrInvalidInput)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	rec, ok := g.intents[intentID]
	if !ok {
		return PaymentIntent{}, fmt.Errorf("%w: %s", ErrIntentNotFound, intentID)
	}
	if rec.intent.Status != StatusRequiresPayment && rec.intent.Status != StatusFailed {
		return PaymentIntent{}, fmt.Errorf("%w: cannot confirm intent in status %s", ErrInvalidState, rec.intent.Status)
	}

	status, failureReason, err := evaluateDevToken(paymentMethod, rec.captureManual)
	if err != nil {
		return PaymentIntent{}, err
	}

	rec.intent.Status = status
	rec.intent.FailureReason = failureReason
	rec.intent.UpdatedAt = g.clock().UTC()
	return cloneIntent(rec.intent), nil
}

// Capture transitions an authorized (StatusProcessing) intent to StatusSucceeded.
// If amount is non-nil, it must be positive, match the intent currency, and not
// exceed the originally authorized amount.
func (g *DevGateway) Capture(ctx context.Context, intentID string, amount *money.Money) (PaymentIntent, error) {
	if err := ctx.Err(); err != nil {
		return PaymentIntent{}, err
	}
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	rec, ok := g.intents[intentID]
	if !ok {
		return PaymentIntent{}, fmt.Errorf("%w: %s", ErrIntentNotFound, intentID)
	}
	if rec.intent.Status != StatusProcessing {
		return PaymentIntent{}, fmt.Errorf("%w: cannot capture intent in status %s", ErrInvalidState, rec.intent.Status)
	}

	if amount != nil {
		if !amount.Currency.IsValid() {
			return PaymentIntent{}, fmt.Errorf("%w: %w", ErrInvalidInput, money.ErrInvalidCurrency)
		}
		if !amount.IsPositive() {
			return PaymentIntent{}, fmt.Errorf("%w: capture amount must be positive", ErrInvalidInput)
		}
		cmpResult, err := amount.Compare(rec.intent.Amount)
		if err != nil {
			return PaymentIntent{}, err
		}
		if cmpResult > 0 {
			return PaymentIntent{}, fmt.Errorf("%w: capture amount exceeds authorized amount", ErrInvalidInput)
		}
		rec.intent.Amount = *amount
	}

	rec.intent.Status = StatusSucceeded
	rec.intent.UpdatedAt = g.clock().UTC()
	return cloneIntent(rec.intent), nil
}

// Cancel transitions a requires_payment or processing intent to StatusCanceled.
func (g *DevGateway) Cancel(ctx context.Context, intentID string) (PaymentIntent, error) {
	if err := ctx.Err(); err != nil {
		return PaymentIntent{}, err
	}
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	rec, ok := g.intents[intentID]
	if !ok {
		return PaymentIntent{}, fmt.Errorf("%w: %s", ErrIntentNotFound, intentID)
	}
	if rec.intent.Status != StatusRequiresPayment && rec.intent.Status != StatusProcessing {
		return PaymentIntent{}, fmt.Errorf("%w: cannot cancel intent in status %s", ErrInvalidState, rec.intent.Status)
	}

	rec.intent.Status = StatusCanceled
	rec.intent.UpdatedAt = g.clock().UTC()
	return cloneIntent(rec.intent), nil
}

// Refund issues a full or partial simulated refund against a succeeded intent,
// enforcing idempotency and preventing over-refunding.
func (g *DevGateway) Refund(ctx context.Context, in RefundInput) (Refund, error) {
	if err := ctx.Err(); err != nil {
		return Refund{}, err
	}
	if err := validateRefundInput(in); err != nil {
		return Refund{}, err
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if existingID, ok := g.refundByIdemKey[in.IdempotencyKey]; ok {
		existing := g.refunds[existingID]
		if existing.intentID != in.IntentID || !equalOptionalMoney(existing.amount, in.Amount) {
			return Refund{}, fmt.Errorf("%w: refund idempotency key %q", ErrIdempotencyConflict, in.IdempotencyKey)
		}
		return cloneRefund(existing.refund), nil
	}

	rec, ok := g.intents[in.IntentID]
	if !ok {
		return Refund{}, fmt.Errorf("%w: %s", ErrIntentNotFound, in.IntentID)
	}
	if rec.intent.Status != StatusSucceeded {
		return Refund{}, fmt.Errorf("%w: cannot refund intent in status %s", ErrInvalidState, rec.intent.Status)
	}

	remaining := rec.intent.Amount.Amount - rec.refunded
	if remaining <= 0 {
		return Refund{}, ErrRefundExceedsAmount
	}

	refundAmt := money.Money{Amount: remaining, Currency: rec.intent.Amount.Currency}
	if in.Amount != nil {
		if _, err := in.Amount.Compare(rec.intent.Amount); err != nil {
			return Refund{}, err
		}
		if in.Amount.Amount > remaining {
			return Refund{}, ErrRefundExceedsAmount
		}
		refundAmt = *in.Amount
	}

	now := g.clock().UTC()
	id := "re_dev_" + uuid.NewString()
	refund := Refund{
		ID:        id,
		Provider:  DevProviderName,
		IntentID:  in.IntentID,
		Amount:    refundAmt,
		Status:    RefundSucceeded,
		Reason:    in.Reason,
		Metadata:  cloneMetadata(in.Metadata),
		CreatedAt: now,
	}

	var requestedCopy *money.Money
	if in.Amount != nil {
		copied := *in.Amount
		requestedCopy = &copied
	}

	rec.refunded += refundAmt.Amount
	rec.intent.UpdatedAt = now
	g.refunds[id] = &devRefundRecord{
		refund:   refund,
		intentID: in.IntentID,
		amount:   requestedCopy,
	}
	g.refundByIdemKey[in.IdempotencyKey] = id

	return cloneRefund(refund), nil
}

// SignWebhook serializes event to JSON and produces a timestamped HMAC-SHA256
// signature header value verifiable by DevGateway.ParseWebhook.
func (g *DevGateway) SignWebhook(event WebhookEvent) ([]byte, string, error) {
	if strings.TrimSpace(event.ID) == "" {
		event.ID = "evt_dev_" + uuid.NewString()
	}
	if strings.TrimSpace(event.Type) == "" {
		return nil, "", fmt.Errorf("%w: webhook event type is required", ErrInvalidInput)
	}
	event.Provider = DevProviderName
	if event.OccurredAt.IsZero() {
		event.OccurredAt = g.clock().UTC()
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return nil, "", fmt.Errorf("payments: marshaling dev webhook event: %w", err)
	}

	digest := sha256.Sum256(payload)
	sig := g.signer.Sign(hex.EncodeToString(digest[:]))
	return payload, sig, nil
}

// ParseWebhook verifies X-Butterfly-Dev-Signature via signing.TimestampSigner
// (enforcing replay tolerance and constant-time digest equality) and decodes
// the webhook payload into WebhookEvent.
func (g *DevGateway) ParseWebhook(r *http.Request) (WebhookEvent, error) {
	if r == nil {
		return WebhookEvent{}, fmt.Errorf("%w: nil webhook request", ErrInvalidWebhookSignature)
	}

	sigHeader := strings.TrimSpace(r.Header.Get(DevWebhookSignatureHeader))
	if sigHeader == "" {
		return WebhookEvent{}, fmt.Errorf("%w: missing %s header", ErrInvalidWebhookSignature, DevWebhookSignatureHeader)
	}

	body, err := readBoundedBody(r, maxWebhookBodyBytes)
	if err != nil {
		return WebhookEvent{}, err
	}

	unsignedDigest, err := g.signer.Unsign(sigHeader, g.webhookTolerance)
	if err != nil {
		if errors.Is(err, signing.ErrSignatureExpired) {
			return WebhookEvent{}, fmt.Errorf("%w: %w", ErrWebhookExpired, ErrInvalidWebhookSignature)
		}
		return WebhookEvent{}, fmt.Errorf("%w: %v", ErrInvalidWebhookSignature, err)
	}

	expectedSum := sha256.Sum256(body)
	expectedHex := hex.EncodeToString(expectedSum[:])
	if !hmac.Equal([]byte(expectedHex), []byte(unsignedDigest)) {
		return WebhookEvent{}, fmt.Errorf("%w: payload digest mismatch", ErrInvalidWebhookSignature)
	}

	var event WebhookEvent
	if err := json.Unmarshal(body, &event); err != nil {
		return WebhookEvent{}, fmt.Errorf("%w: invalid webhook json: %v", ErrInvalidWebhookSignature, err)
	}
	if strings.TrimSpace(event.ID) == "" || strings.TrimSpace(event.Type) == "" {
		return WebhookEvent{}, fmt.Errorf("%w: webhook event missing id or type", ErrInvalidWebhookSignature)
	}

	event.Provider = DevProviderName
	event.RawPayload = body
	return event, nil
}

// DevCheck returns a deploy-only system check (commerce.E001, SeverityError)
// that fails `butterfly check --deploy` when DevGateway is active.
func DevCheck(gw Gateway) checks.Check {
	return checks.Check{
		Name:       "commerce.payments.dev_gateway",
		Tags:       []string{checks.TagSecurity, "commerce"},
		DeployOnly: true,
		Fn: func(_ context.Context, _ *app.Engine) []checks.Message {
			if !isDevGateway(gw) {
				return nil
			}
			return []checks.Message{
				checks.Error(
					"commerce.E001",
					"DevGateway is configured as the payment provider in a deploy environment",
					"Configure a production payment provider (e.g. BUTTERFLY_PAYMENT_PROVIDER=stripe) with live credentials before deploying.",
				).WithObject("commerce.payments").WithTag("commerce"),
			}
		},
	}
}

func isDevGateway(gw Gateway) bool {
	if gw == nil {
		return false
	}
	if _, ok := gw.(*DevGateway); ok {
		return true
	}
	return gw.Name() == DevProviderName
}

func evaluateDevToken(token string, captureManual bool) (IntentStatus, string, error) {
	switch strings.TrimSpace(token) {
	case "", DevTokenPending:
		return StatusRequiresPayment, "", nil
	case DevTokenOK:
		if captureManual {
			return StatusProcessing, "", nil
		}
		return StatusSucceeded, "", nil
	case DevTokenDecline:
		return StatusFailed, "card declined", nil
	default:
		return "", "", fmt.Errorf("%w: unsupported dev payment token %q", ErrInvalidInput, token)
	}
}

func equalOptionalMoney(a, b *money.Money) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Equal(*b)
}
