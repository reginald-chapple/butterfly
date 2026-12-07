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

package payments_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/money"
	"butterfly/commerce/payments"
)

func TestNewStripeGateway_Validation(t *testing.T) {
	t.Parallel()

	_, err := payments.NewStripeGateway("")
	require.ErrorIs(t, err, payments.ErrInvalidInput)

	gw, err := payments.NewStripeGateway("sk_test_valid")
	require.NoError(t, err)
	assert.Equal(t, payments.StripeProviderName, gw.Name())
}

func TestStripeGateway_HTTPInteractions(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		requests []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer sk_test_secret", r.Header.Get("Authorization"))

		if r.Method == http.MethodPost {
			assert.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
			assert.NotEmpty(t, r.Header.Get("Idempotency-Key"), "all POST mutations must send Idempotency-Key")
		}

		require.NoError(t, r.ParseForm())

		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment_intents":
			assert.Equal(t, "idem-create-1", r.Header.Get("Idempotency-Key"))
			assert.Equal(t, "2500", r.FormValue("amount"))
			assert.Equal(t, "usd", r.FormValue("currency"))
			assert.Equal(t, "ord_77", r.FormValue("metadata[order_id]"))
			assert.Equal(t, "web", r.FormValue("metadata[channel]"))
			assert.Equal(t, "manual", r.FormValue("capture_method"))

			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":            "pi_stripe_1",
				"amount":        2500,
				"currency":      "usd",
				"status":        "requires_confirmation",
				"client_secret": "pi_stripe_1_secret_abc",
				"created":       1780000000,
				"metadata":      map[string]string{"order_id": "ord_77", "channel": "web"},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/payment_intents/pi_stripe_1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "pi_stripe_1",
				"amount":   2500,
				"currency": "usd",
				"status":   "requires_capture",
				"created":  1780000000,
				"metadata": map[string]string{"order_id": "ord_77"},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment_intents/pi_stripe_1/confirm":
			assert.Equal(t, "pm_card_visa", r.FormValue("payment_method"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "pi_stripe_1",
				"amount":   2500,
				"currency": "usd",
				"status":   "requires_capture",
				"created":  1780000000,
				"metadata": map[string]string{"order_id": "ord_77"},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment_intents/pi_stripe_1/capture":
			assert.Equal(t, "2000", r.FormValue("amount_to_capture"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "pi_stripe_1",
				"amount":   2000,
				"currency": "usd",
				"status":   "succeeded",
				"created":  1780000000,
				"metadata": map[string]string{"order_id": "ord_77"},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment_intents/pi_stripe_2/cancel":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "pi_stripe_2",
				"amount":   1000,
				"currency": "usd",
				"status":   "canceled",
				"created":  1780000000,
				"metadata": map[string]string{"order_id": "ord_78"},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/refunds":
			assert.Equal(t, "idem-refund-1", r.Header.Get("Idempotency-Key"))
			assert.Equal(t, "pi_stripe_1", r.FormValue("payment_intent"))
			assert.Equal(t, "500", r.FormValue("amount"))
			assert.Equal(t, "requested_by_customer", r.FormValue("reason"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             "re_stripe_1",
				"payment_intent": "pi_stripe_1",
				"amount":         500,
				"currency":       "usd",
				"status":         "succeeded",
				"reason":         "requested_by_customer",
				"created":        1780000010,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/payment_intents/pi_missing":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{
					"type":    "invalid_request_error",
					"message": "No such payment_intent",
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment_intents/pi_decline/confirm":
			w.WriteHeader(http.StatusPaymentRequired)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{
					"type":    "card_error",
					"code":    "card_declined",
					"message": "Your card was declined.",
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment_intents/pi_conflict/cancel":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{
					"type":    "idempotency_error",
					"message": "Keys for idempotent requests can only be used with the same parameters",
				},
			})

		default:
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{"message": "unexpected route " + r.Method + " " + r.URL.Path},
			})
		}
	}))
	defer srv.Close()

	gw, err := payments.NewStripeGateway(
		"sk_test_secret",
		payments.WithStripeBaseURL(srv.URL),
		payments.WithStripeHTTPClient(srv.Client()),
	)
	require.NoError(t, err)

	// CreateIntent
	intent, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
		IdempotencyKey: "idem-create-1",
		OrderID:        "ord_77",
		Amount:         money.MustNew(2500, money.USD),
		CaptureManual:  true,
		Metadata:       map[string]string{"channel": "web"},
	})
	require.NoError(t, err)
	assert.Equal(t, "pi_stripe_1", intent.ID)
	assert.Equal(t, payments.StatusRequiresPayment, intent.Status)
	assert.Equal(t, "ord_77", intent.OrderID)
	assert.Equal(t, money.MustNew(2500, money.USD), intent.Amount)

	// ConfirmIntent
	confirmed, err := gw.ConfirmIntent(t.Context(), "pi_stripe_1", "pm_card_visa")
	require.NoError(t, err)
	assert.Equal(t, payments.StatusProcessing, confirmed.Status)

	// GetIntent
	fetched, err := gw.GetIntent(t.Context(), "pi_stripe_1")
	require.NoError(t, err)
	assert.Equal(t, payments.StatusProcessing, fetched.Status)

	// Capture (partial)
	capAmt := money.MustNew(2000, money.USD)
	captured, err := gw.Capture(t.Context(), "pi_stripe_1", &capAmt)
	require.NoError(t, err)
	assert.Equal(t, payments.StatusSucceeded, captured.Status)
	assert.Equal(t, capAmt, captured.Amount)

	// Cancel
	canceled, err := gw.Cancel(t.Context(), "pi_stripe_2")
	require.NoError(t, err)
	assert.Equal(t, payments.StatusCanceled, canceled.Status)

	// Refund
	refAmt := money.MustNew(500, money.USD)
	refund, err := gw.Refund(t.Context(), payments.RefundInput{
		IdempotencyKey: "idem-refund-1",
		IntentID:       "pi_stripe_1",
		Amount:         &refAmt,
		Reason:         "requested_by_customer",
	})
	require.NoError(t, err)
	assert.Equal(t, "re_stripe_1", refund.ID)
	assert.Equal(t, payments.RefundSucceeded, refund.Status)
	assert.Equal(t, refAmt, refund.Amount)

	// Error mappings
	_, err = gw.GetIntent(t.Context(), "pi_missing")
	require.ErrorIs(t, err, payments.ErrIntentNotFound)

	_, err = gw.ConfirmIntent(t.Context(), "pi_decline", "pm_card_chargeDeclined")
	require.ErrorIs(t, err, payments.ErrPaymentDeclined)

	_, err = gw.Cancel(t.Context(), "pi_conflict")
	require.ErrorIs(t, err, payments.ErrIdempotencyConflict)

	// Canceled context propagates cleanly.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = gw.GetIntent(canceledCtx, "pi_stripe_1")
	require.ErrorIs(t, err, context.Canceled)
}

func TestStripeGateway_ParseWebhook(t *testing.T) {
	t.Parallel()

	const webhookSecret = "whsec_test_stripe_secret_0123456789abcdef"
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	gw, err := payments.NewStripeGateway(
		"sk_test_123",
		payments.WithStripeWebhookSecret(webhookSecret),
		payments.WithStripeClock(func() time.Time { return now }),
	)
	require.NoError(t, err)

	validBody := []byte(`{
		"id": "evt_stripe_1",
		"type": "payment_intent.succeeded",
		"created": 1780315200,
		"data": {
			"object": {
				"id": "pi_stripe_42",
				"amount": 2500,
				"currency": "usd",
				"status": "succeeded",
				"metadata": {"order_id": "ord_42"}
			}
		}
	}`)

	t.Run("valid signature", func(t *testing.T) {
		t.Parallel()

		sig := payments.SignStripeWebhook(webhookSecret, now, validBody)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/stripe", bytes.NewReader(validBody))
		req.Header.Set(payments.StripeSignatureHeader, sig)

		evt, err := gw.ParseWebhook(req)
		require.NoError(t, err)
		assert.Equal(t, "evt_stripe_1", evt.ID)
		assert.Equal(t, payments.StripeProviderName, evt.Provider)
		assert.Equal(t, payments.EventPaymentSucceeded, evt.Type)
		assert.Equal(t, "pi_stripe_42", evt.IntentID)
		assert.Equal(t, "ord_42", evt.OrderID)
		assert.Equal(t, payments.StatusSucceeded, evt.Status)
		require.NotNil(t, evt.Amount)
		assert.Equal(t, money.MustNew(2500, money.USD), *evt.Amount)
		assert.Equal(t, validBody, evt.RawPayload)
	})

	t.Run("valid rotated multiple v1 signatures", func(t *testing.T) {
		t.Parallel()

		goodSig := payments.SignStripeWebhook(webhookSecret, now, validBody)
		rotatedHeader := strings.Replace(goodSig, "v1=", "v1=deadbeef,v1=", 1)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/stripe", bytes.NewReader(validBody))
		req.Header.Set(payments.StripeSignatureHeader, rotatedHeader)

		evt, err := gw.ParseWebhook(req)
		require.NoError(t, err)
		assert.Equal(t, "evt_stripe_1", evt.ID)
	})

	t.Run("charge refunded event extracts payment_intent", func(t *testing.T) {
		t.Parallel()

		refundBody := []byte(`{
			"id": "evt_ref_1",
			"type": "charge.refunded",
			"created": 1780315200,
			"data": {
				"object": {
					"id": "ch_123",
					"payment_intent": "pi_stripe_42",
					"amount": 2500,
					"currency": "usd",
					"status": "succeeded",
					"metadata": {"order_id": "ord_42"}
				}
			}
		}`)
		sig := payments.SignStripeWebhook(webhookSecret, now, refundBody)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/stripe", bytes.NewReader(refundBody))
		req.Header.Set(payments.StripeSignatureHeader, sig)

		evt, err := gw.ParseWebhook(req)
		require.NoError(t, err)
		assert.Equal(t, payments.EventChargeRefunded, evt.Type)
		assert.Equal(t, "pi_stripe_42", evt.IntentID)
	})

	invalidCases := []struct {
		name      string
		body      []byte
		sigHeader string
		expectErr error
	}{
		{
			name:      "tampered body",
			body:      bytes.Replace(validBody, []byte("2500"), []byte("1"), 1),
			sigHeader: payments.SignStripeWebhook(webhookSecret, now, validBody),
			expectErr: payments.ErrInvalidWebhookSignature,
		},
		{
			name:      "wrong signing secret",
			body:      validBody,
			sigHeader: payments.SignStripeWebhook("whsec_wrong_secret", now, validBody),
			expectErr: payments.ErrInvalidWebhookSignature,
		},
		{
			name:      "missing header",
			body:      validBody,
			sigHeader: "",
			expectErr: payments.ErrInvalidWebhookSignature,
		},
		{
			name:      "missing v1 component",
			body:      validBody,
			sigHeader: "t=1780315200",
			expectErr: payments.ErrInvalidWebhookSignature,
		},
		{
			name:      "missing timestamp component",
			body:      validBody,
			sigHeader: "v1=abcdef",
			expectErr: payments.ErrInvalidWebhookSignature,
		},
		{
			name:      "non-numeric timestamp",
			body:      validBody,
			sigHeader: "t=notanumber,v1=abcdef",
			expectErr: payments.ErrInvalidWebhookSignature,
		},
		{
			name:      "expired beyond 5 minute replay window",
			body:      validBody,
			sigHeader: payments.SignStripeWebhook(webhookSecret, now.Add(-5*time.Minute-time.Second), validBody),
			expectErr: payments.ErrWebhookExpired,
		},
		{
			name:      "future timestamp beyond 5 minute replay window",
			body:      validBody,
			sigHeader: payments.SignStripeWebhook(webhookSecret, now.Add(5*time.Minute+time.Second), validBody),
			expectErr: payments.ErrWebhookExpired,
		},
	}

	for _, tt := range invalidCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/stripe", bytes.NewReader(tt.body))
			if tt.sigHeader != "" {
				req.Header.Set(payments.StripeSignatureHeader, tt.sigHeader)
			}

			_, err := gw.ParseWebhook(req)
			require.ErrorIs(t, err, tt.expectErr)
			require.ErrorIs(t, err, payments.ErrInvalidWebhookSignature)
		})
	}

	t.Run("fails closed without webhook secret", func(t *testing.T) {
		t.Parallel()

		noSecretGW, err := payments.NewStripeGateway("sk_test_123")
		require.NoError(t, err)

		sig := payments.SignStripeWebhook(webhookSecret, now, validBody)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/stripe", bytes.NewReader(validBody))
		req.Header.Set(payments.StripeSignatureHeader, sig)

		_, err = noSecretGW.ParseWebhook(req)
		require.ErrorIs(t, err, payments.ErrInvalidWebhookSignature)
	})
}
