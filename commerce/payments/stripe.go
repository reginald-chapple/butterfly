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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"butterfly/commerce/money"
)

const (
	// StripeProviderName is the provider name reported by StripeGateway.
	StripeProviderName = "stripe"

	// DefaultStripeBaseURL is Stripe's production REST API base URL.
	DefaultStripeBaseURL = "https://api.stripe.com"

	// StripeSignatureHeader is the HTTP header carrying Stripe's HMAC signature.
	StripeSignatureHeader = "Stripe-Signature"

	defaultStripeHTTPTimeout = 15 * time.Second
	maxStripeResponseBytes   = 2 << 20 // 2 MiB
)

type stripeConfig struct {
	webhookSecret    string
	baseURL          string
	httpClient       *http.Client
	webhookTolerance time.Duration
	clock            func() time.Time
}

// StripeOption configures StripeGateway.
type StripeOption func(*stripeConfig)

// WithStripeWebhookSecret configures the webhook endpoint signing secret
// (whsec_...) required by StripeGateway.ParseWebhook.
func WithStripeWebhookSecret(secret string) StripeOption {
	return func(c *stripeConfig) {
		c.webhookSecret = secret
	}
}

// WithStripeBaseURL overrides Stripe's API base URL (e.g., an httptest.Server URL).
func WithStripeBaseURL(baseURL string) StripeOption {
	return func(c *stripeConfig) {
		if trimmed := strings.TrimSpace(baseURL); trimmed != "" {
			c.baseURL = strings.TrimRight(trimmed, "/")
		}
	}
}

// WithStripeHTTPClient overrides the *http.Client used for outbound Stripe requests.
func WithStripeHTTPClient(client *http.Client) StripeOption {
	return func(c *stripeConfig) {
		if client != nil {
			c.httpClient = client
		}
	}
}

// WithStripeWebhookTolerance overrides the replay window enforced by
// StripeGateway.ParseWebhook (defaults to DefaultWebhookTolerance, 5 minutes).
func WithStripeWebhookTolerance(d time.Duration) StripeOption {
	return func(c *stripeConfig) {
		if d > 0 {
			c.webhookTolerance = d
		}
	}
}

// WithStripeClock overrides the clock used for Stripe webhook replay checks.
func WithStripeClock(fn func() time.Time) StripeOption {
	return func(c *stripeConfig) {
		if fn != nil {
			c.clock = fn
		}
	}
}

// StripeGateway implements Gateway against the Stripe REST API using only the
// Go standard library net/http client.
//
// StripeGateway is immutable after construction and safe for concurrent use.
type StripeGateway struct {
	secretKey        string
	webhookSecret    string
	baseURL          string
	httpClient       *http.Client
	webhookTolerance time.Duration
	clock            func() time.Time
}

var _ Gateway = (*StripeGateway)(nil)

// NewStripeGateway constructs a StripeGateway authenticated with secretKey.
func NewStripeGateway(secretKey string, opts ...StripeOption) (*StripeGateway, error) {
	if strings.TrimSpace(secretKey) == "" {
		return nil, fmt.Errorf("%w: stripe secret key is required", ErrInvalidInput)
	}

	cfg := stripeConfig{
		baseURL:          DefaultStripeBaseURL,
		httpClient:       &http.Client{Timeout: defaultStripeHTTPTimeout},
		webhookTolerance: DefaultWebhookTolerance,
		clock:            func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &StripeGateway{
		secretKey:        secretKey,
		webhookSecret:    cfg.webhookSecret,
		baseURL:          cfg.baseURL,
		httpClient:       cfg.httpClient,
		webhookTolerance: cfg.webhookTolerance,
		clock:            cfg.clock,
	}, nil
}

// Name returns "stripe".
func (g *StripeGateway) Name() string {
	return StripeProviderName
}

// CreateIntent creates a Stripe PaymentIntent (POST /v1/payment_intents) with
// the caller's Idempotency-Key header.
func (g *StripeGateway) CreateIntent(ctx context.Context, in CreateIntentInput) (PaymentIntent, error) {
	if err := validateCreateIntentInput(in); err != nil {
		return PaymentIntent{}, err
	}

	form := url.Values{}
	form.Set("amount", strconv.FormatInt(in.Amount.Amount, 10))
	form.Set("currency", strings.ToLower(in.Amount.Currency.Code))
	form.Set("metadata[order_id]", in.OrderID)
	appendMetadataForm(form, in.Metadata)

	if in.CaptureManual {
		form.Set("capture_method", "manual")
	}
	if in.Description != "" {
		form.Set("description", in.Description)
	}
	if in.PaymentMethod != "" {
		form.Set("payment_method", in.PaymentMethod)
		form.Set("confirm", "true")
	}

	var raw stripePaymentIntent
	err := g.doRequest(
		ctx,
		http.MethodPost,
		"/v1/payment_intents",
		form,
		in.IdempotencyKey,
		&raw,
	)
	if err != nil {
		return PaymentIntent{}, err
	}
	return raw.toPaymentIntent()
}

// GetIntent retrieves a Stripe PaymentIntent (GET /v1/payment_intents/{id}).
func (g *StripeGateway) GetIntent(ctx context.Context, intentID string) (PaymentIntent, error) {
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}

	var raw stripePaymentIntent
	err := g.doRequest(
		ctx,
		http.MethodGet,
		"/v1/payment_intents/"+url.PathEscape(intentID),
		nil,
		"",
		&raw,
	)
	if err != nil {
		return PaymentIntent{}, err
	}
	return raw.toPaymentIntent()
}

// ConfirmIntent confirms a Stripe PaymentIntent (POST /v1/payment_intents/{id}/confirm).
func (g *StripeGateway) ConfirmIntent(ctx context.Context, intentID string, paymentMethod string) (PaymentIntent, error) {
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}

	form := url.Values{}
	if paymentMethod != "" {
		form.Set("payment_method", paymentMethod)
	}

	var raw stripePaymentIntent
	err := g.doRequest(
		ctx,
		http.MethodPost,
		"/v1/payment_intents/"+url.PathEscape(intentID)+"/confirm",
		form,
		"confirm:"+intentID+":"+paymentMethod,
		&raw,
	)
	if err != nil {
		return PaymentIntent{}, err
	}
	return raw.toPaymentIntent()
}

// Capture captures a manually-authorized Stripe PaymentIntent
// (POST /v1/payment_intents/{id}/capture).
func (g *StripeGateway) Capture(ctx context.Context, intentID string, amount *money.Money) (PaymentIntent, error) {
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}

	form := url.Values{}
	idemKey := "capture:" + intentID
	if amount != nil {
		if !amount.Currency.IsValid() {
			return PaymentIntent{}, fmt.Errorf("%w: %w", ErrInvalidInput, money.ErrInvalidCurrency)
		}
		if !amount.IsPositive() {
			return PaymentIntent{}, fmt.Errorf("%w: capture amount must be positive", ErrInvalidInput)
		}
		amtStr := strconv.FormatInt(amount.Amount, 10)
		form.Set("amount_to_capture", amtStr)
		idemKey += ":" + amtStr
	}

	var raw stripePaymentIntent
	err := g.doRequest(
		ctx,
		http.MethodPost,
		"/v1/payment_intents/"+url.PathEscape(intentID)+"/capture",
		form,
		idemKey,
		&raw,
	)
	if err != nil {
		return PaymentIntent{}, err
	}
	return raw.toPaymentIntent()
}

// Cancel cancels a Stripe PaymentIntent (POST /v1/payment_intents/{id}/cancel).
func (g *StripeGateway) Cancel(ctx context.Context, intentID string) (PaymentIntent, error) {
	if strings.TrimSpace(intentID) == "" {
		return PaymentIntent{}, fmt.Errorf("%w: intent_id is required", ErrInvalidInput)
	}

	var raw stripePaymentIntent
	err := g.doRequest(
		ctx,
		http.MethodPost,
		"/v1/payment_intents/"+url.PathEscape(intentID)+"/cancel",
		url.Values{},
		"cancel:"+intentID,
		&raw,
	)
	if err != nil {
		return PaymentIntent{}, err
	}
	return raw.toPaymentIntent()
}

// Refund creates a Stripe Refund (POST /v1/refunds) with the caller's
// Idempotency-Key header.
func (g *StripeGateway) Refund(ctx context.Context, in RefundInput) (Refund, error) {
	if err := validateRefundInput(in); err != nil {
		return Refund{}, err
	}

	form := url.Values{}
	form.Set("payment_intent", in.IntentID)
	if in.Amount != nil {
		form.Set("amount", strconv.FormatInt(in.Amount.Amount, 10))
	}
	if in.Reason != "" {
		form.Set("reason", in.Reason)
	}
	appendMetadataForm(form, in.Metadata)

	var raw stripeRefund
	err := g.doRequest(
		ctx,
		http.MethodPost,
		"/v1/refunds",
		form,
		in.IdempotencyKey,
		&raw,
	)
	if err != nil {
		return Refund{}, err
	}
	return raw.toRefund()
}

// SignStripeWebhook formats a valid Stripe-Signature header value
// (`t=<unix>,v1=<hex>`) for payload at timestamp ts using secret.
func SignStripeWebhook(secret string, ts time.Time, payload []byte) string {
	tsStr := strconv.FormatInt(ts.UTC().Unix(), 10)
	sig := computeStripeMAC(secret, tsStr, payload)
	return fmt.Sprintf("t=%s,v1=%s", tsStr, hex.EncodeToString(sig))
}

// ParseWebhook verifies Stripe's Stripe-Signature header (`t=<ts>,v1=<hex>`)
// using HMAC-SHA256 with constant-time comparison and a 5-minute default
// replay window, then decodes the Stripe event into a normalized WebhookEvent.
func (g *StripeGateway) ParseWebhook(r *http.Request) (WebhookEvent, error) {
	if r == nil {
		return WebhookEvent{}, fmt.Errorf("%w: nil webhook request", ErrInvalidWebhookSignature)
	}
	if strings.TrimSpace(g.webhookSecret) == "" {
		return WebhookEvent{}, fmt.Errorf("%w: stripe webhook secret is not configured", ErrInvalidWebhookSignature)
	}

	sigHeader := strings.TrimSpace(r.Header.Get(StripeSignatureHeader))
	if sigHeader == "" {
		return WebhookEvent{}, fmt.Errorf("%w: missing %s header", ErrInvalidWebhookSignature, StripeSignatureHeader)
	}

	body, err := readBoundedBody(r, maxWebhookBodyBytes)
	if err != nil {
		return WebhookEvent{}, err
	}

	tsStr, tsUnix, v1Sigs, err := parseStripeSignatureHeader(sigHeader)
	if err != nil {
		return WebhookEvent{}, err
	}

	now := g.clock().UTC()
	signedAt := time.Unix(tsUnix, 0).UTC()
	delta := now.Sub(signedAt)
	if delta > g.webhookTolerance || delta < -g.webhookTolerance {
		return WebhookEvent{}, fmt.Errorf("%w: %w", ErrWebhookExpired, ErrInvalidWebhookSignature)
	}

	expectedMAC := computeStripeMAC(g.webhookSecret, tsStr, body)
	verified := false
	for _, hexSig := range v1Sigs {
		sigBytes, decErr := hex.DecodeString(hexSig)
		if decErr == nil && len(sigBytes) == sha256.Size && hmac.Equal(expectedMAC, sigBytes) {
			verified = true
		}
	}
	if !verified {
		return WebhookEvent{}, fmt.Errorf("%w: signature mismatch", ErrInvalidWebhookSignature)
	}

	return decodeStripeWebhookEvent(body)
}

func (g *StripeGateway) doRequest(
	ctx context.Context,
	method string,
	path string,
	form url.Values,
	idempotencyKey string,
	out any,
) error {
	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, method, g.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("%w: constructing request: %v", ErrProviderError, err)
	}

	req.Header.Set("Authorization", "Bearer "+g.secretKey)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: executing request: %w", ErrProviderError, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxStripeResponseBytes))
	if err != nil {
		return fmt.Errorf("%w: reading response: %v", ErrProviderError, err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return mapStripeHTTPError(resp.StatusCode, respBody)
	}

	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("%w: decoding stripe response: %v", ErrProviderError, err)
	}
	return nil
}

type stripeErrorEnvelope struct {
	Error struct {
		Type    string `json:"type"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func mapStripeHTTPError(statusCode int, body []byte) error {
	var env stripeErrorEnvelope
	_ = json.Unmarshal(body, &env)

	msg := env.Error.Message
	if msg == "" {
		msg = fmt.Sprintf("http %d", statusCode)
	}

	switch {
	case statusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrIntentNotFound, msg)
	case env.Error.Type == "card_error" || env.Error.Code == "card_declined":
		return fmt.Errorf("%w: %s", ErrPaymentDeclined, msg)
	case statusCode == http.StatusConflict || env.Error.Type == "idempotency_error":
		return fmt.Errorf("%w: %s", ErrIdempotencyConflict, msg)
	case env.Error.Code == "payment_intent_unexpected_state":
		return fmt.Errorf("%w: %s", ErrInvalidState, msg)
	case env.Error.Code == "charge_already_refunded":
		return fmt.Errorf("%w: %s", ErrRefundExceedsAmount, msg)
	default:
		return fmt.Errorf("%w: stripe http %d: %s", ErrProviderError, statusCode, msg)
	}
}

type stripePaymentIntent struct {
	ID               string            `json:"id"`
	Amount           int64             `json:"amount"`
	Currency         string            `json:"currency"`
	Status           string            `json:"status"`
	ClientSecret     string            `json:"client_secret"`
	Created          int64             `json:"created"`
	Metadata         map[string]string `json:"metadata"`
	LastPaymentError *struct {
		Message string `json:"message"`
	} `json:"last_payment_error"`
}

func (s stripePaymentIntent) toPaymentIntent() (PaymentIntent, error) {
	amt, err := money.NewFromCode(s.Amount, s.Currency)
	if err != nil {
		return PaymentIntent{}, fmt.Errorf("%w: invalid stripe currency %q: %w", ErrProviderError, s.Currency, err)
	}

	var failureReason string
	if s.LastPaymentError != nil {
		failureReason = s.LastPaymentError.Message
	}

	createdAt := time.Unix(s.Created, 0).UTC()
	return PaymentIntent{
		ID:            s.ID,
		Provider:      StripeProviderName,
		OrderID:       s.Metadata["order_id"],
		Amount:        amt,
		Status:        mapStripeIntentStatus(s.Status),
		ClientSecret:  s.ClientSecret,
		FailureReason: failureReason,
		Metadata:      cloneMetadata(s.Metadata),
		CreatedAt:     createdAt,
		UpdatedAt:     createdAt,
	}, nil
}

type stripeRefund struct {
	ID            string            `json:"id"`
	PaymentIntent string            `json:"payment_intent"`
	Amount        int64             `json:"amount"`
	Currency      string            `json:"currency"`
	Status        string            `json:"status"`
	Reason        string            `json:"reason"`
	Created       int64             `json:"created"`
	Metadata      map[string]string `json:"metadata"`
}

func (r stripeRefund) toRefund() (Refund, error) {
	amt, err := money.NewFromCode(r.Amount, r.Currency)
	if err != nil {
		return Refund{}, fmt.Errorf("%w: invalid stripe refund currency %q: %w", ErrProviderError, r.Currency, err)
	}

	status := RefundPending
	switch r.Status {
	case "succeeded":
		status = RefundSucceeded
	case "failed", "canceled":
		status = RefundFailed
	}

	return Refund{
		ID:        r.ID,
		Provider:  StripeProviderName,
		IntentID:  r.PaymentIntent,
		Amount:    amt,
		Status:    status,
		Reason:    r.Reason,
		Metadata:  cloneMetadata(r.Metadata),
		CreatedAt: time.Unix(r.Created, 0).UTC(),
	}, nil
}

type stripeWebhookEnvelope struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Created int64  `json:"created"`
	Data    struct {
		Object struct {
			ID            string            `json:"id"`
			PaymentIntent string            `json:"payment_intent"`
			Amount        int64             `json:"amount"`
			Currency      string            `json:"currency"`
			Status        string            `json:"status"`
			Metadata      map[string]string `json:"metadata"`
		} `json:"object"`
	} `json:"data"`
}

func decodeStripeWebhookEvent(body []byte) (WebhookEvent, error) {
	var raw stripeWebhookEnvelope
	if err := json.Unmarshal(body, &raw); err != nil {
		return WebhookEvent{}, fmt.Errorf("%w: invalid stripe event json: %v", ErrInvalidWebhookSignature, err)
	}
	if strings.TrimSpace(raw.ID) == "" || strings.TrimSpace(raw.Type) == "" {
		return WebhookEvent{}, fmt.Errorf("%w: stripe event missing id or type", ErrInvalidWebhookSignature)
	}

	obj := raw.Data.Object
	intentID := obj.PaymentIntent
	if intentID == "" && strings.HasPrefix(obj.ID, "pi_") {
		intentID = obj.ID
	}

	var amtPtr *money.Money
	if obj.Currency != "" {
		if amt, err := money.NewFromCode(obj.Amount, obj.Currency); err == nil {
			amtPtr = &amt
		}
	}

	var status IntentStatus
	if obj.Status != "" {
		status = mapStripeIntentStatus(obj.Status)
	}
	if raw.Type == EventPaymentFailed {
		status = StatusFailed
	}

	return WebhookEvent{
		ID:         raw.ID,
		Provider:   StripeProviderName,
		Type:       raw.Type,
		IntentID:   intentID,
		OrderID:    obj.Metadata["order_id"],
		Status:     status,
		Amount:     amtPtr,
		Metadata:   cloneMetadata(obj.Metadata),
		OccurredAt: time.Unix(raw.Created, 0).UTC(),
		RawPayload: body,
	}, nil
}

func mapStripeIntentStatus(s string) IntentStatus {
	switch s {
	case "requires_payment_method", "requires_confirmation", "requires_action":
		return StatusRequiresPayment
	case "processing", "requires_capture":
		return StatusProcessing
	case "succeeded":
		return StatusSucceeded
	case "canceled":
		return StatusCanceled
	default:
		return StatusFailed
	}
}

func parseStripeSignatureHeader(header string) (string, int64, []string, error) {
	var (
		tsStr  string
		tsUnix int64
		hasTS  bool
		v1Sigs []string
	)

	for part := range strings.SplitSeq(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return "", 0, nil, fmt.Errorf("%w: invalid timestamp in signature header", ErrInvalidWebhookSignature)
			}
			if hasTS && parsed != tsUnix {
				return "", 0, nil, fmt.Errorf("%w: conflicting timestamps in signature header", ErrInvalidWebhookSignature)
			}
			tsStr = v
			tsUnix = parsed
			hasTS = true
		case "v1":
			if v != "" {
				v1Sigs = append(v1Sigs, v)
			}
		}
	}

	if !hasTS || len(v1Sigs) == 0 {
		return "", 0, nil, fmt.Errorf("%w: missing t or v1 component in signature header", ErrInvalidWebhookSignature)
	}
	return tsStr, tsUnix, v1Sigs, nil
}

func computeStripeMAC(secret string, tsStr string, payload []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte{'.'})
	mac.Write(payload)
	return mac.Sum(nil)
}

func appendMetadataForm(form url.Values, metadata map[string]string) {
	if len(metadata) == 0 {
		return
	}
	keys := make([]string, 0, len(metadata))
	for k := range metadata {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		form.Set("metadata["+k+"]", metadata[k])
	}
}
