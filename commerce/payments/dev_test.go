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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/checks"
	"butterfly/commerce/money"
	"butterfly/commerce/payments"
)

func TestDevGateway_TokenFlows(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		token          string
		captureManual  bool
		expectedStatus payments.IntentStatus
		expectReason   bool
		expectErr      error
	}{
		{
			name:           "tok_ok succeeds immediately",
			token:          payments.DevTokenOK,
			expectedStatus: payments.StatusSucceeded,
		},
		{
			name:           "tok_ok with manual capture enters processing",
			token:          payments.DevTokenOK,
			captureManual:  true,
			expectedStatus: payments.StatusProcessing,
		},
		{
			name:           "tok_decline fails with reason",
			token:          payments.DevTokenDecline,
			expectedStatus: payments.StatusFailed,
			expectReason:   true,
		},
		{
			name:           "tok_pending stays requires_payment",
			token:          payments.DevTokenPending,
			expectedStatus: payments.StatusRequiresPayment,
		},
		{
			name:           "empty token starts in requires_payment",
			token:          "",
			expectedStatus: payments.StatusRequiresPayment,
		},
		{
			name:      "unknown token rejected",
			token:     "tok_unknown",
			expectErr: payments.ErrInvalidInput,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			gw, err := payments.NewDevGateway()
			require.NoError(t, err)
			assert.Equal(t, payments.DevProviderName, gw.Name())

			intent, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
				IdempotencyKey: "idem-token-" + tt.name,
				OrderID:        "ord_100",
				Amount:         money.MustNew(2500, money.USD),
				PaymentMethod:  tt.token,
				CaptureManual:  tt.captureManual,
			})
			if tt.expectErr != nil {
				require.ErrorIs(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expectedStatus, intent.Status)
			assert.Equal(t, payments.DevProviderName, intent.Provider)
			assert.Equal(t, "ord_100", intent.OrderID)
			assert.Equal(t, money.MustNew(2500, money.USD), intent.Amount)
			assert.NotEmpty(t, intent.ID)
			assert.NotEmpty(t, intent.ClientSecret)
			if tt.expectReason {
				assert.NotEmpty(t, intent.FailureReason)
			}

			fetched, err := gw.GetIntent(t.Context(), intent.ID)
			require.NoError(t, err)
			assert.Equal(t, intent, fetched)
		})
	}
}

func TestDevGateway_ConfirmCaptureCancelAndRefund(t *testing.T) {
	t.Parallel()

	t.Run("confirm pending then decline then approve then partial and full refund", func(t *testing.T) {
		t.Parallel()

		gw, err := payments.NewDevGateway()
		require.NoError(t, err)

		meta := map[string]string{"customer": "alice"}
		intent, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "idem-flow-1",
			OrderID:        "ord_1",
			Amount:         money.MustNew(5000, money.USD),
			Metadata:       meta,
		})
		require.NoError(t, err)
		assert.Equal(t, payments.StatusRequiresPayment, intent.Status)

		// Mutating caller metadata must not mutate gateway state.
		meta["customer"] = "mallory"
		fetched, err := gw.GetIntent(t.Context(), intent.ID)
		require.NoError(t, err)
		assert.Equal(t, "alice", fetched.Metadata["customer"])

		// First attempt declines.
		declined, err := gw.ConfirmIntent(t.Context(), intent.ID, payments.DevTokenDecline)
		require.NoError(t, err)
		assert.Equal(t, payments.StatusFailed, declined.Status)
		assert.NotEmpty(t, declined.FailureReason)

		// Cannot refund a failed intent.
		_, err = gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-fail",
			IntentID:       intent.ID,
		})
		require.ErrorIs(t, err, payments.ErrInvalidState)

		// Customer retries with valid card token -> succeeds.
		approved, err := gw.ConfirmIntent(t.Context(), intent.ID, payments.DevTokenOK)
		require.NoError(t, err)
		assert.Equal(t, payments.StatusSucceeded, approved.Status)
		assert.Empty(t, approved.FailureReason)

		// Cannot confirm or cancel a succeeded intent.
		_, err = gw.ConfirmIntent(t.Context(), intent.ID, payments.DevTokenOK)
		require.ErrorIs(t, err, payments.ErrInvalidState)
		_, err = gw.Cancel(t.Context(), intent.ID)
		require.ErrorIs(t, err, payments.ErrInvalidState)

		// Partial refund of $20.00.
		partialAmt := money.MustNew(2000, money.USD)
		ref1, err := gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-1",
			IntentID:       intent.ID,
			Amount:         &partialAmt,
			Reason:         "requested_by_customer",
		})
		require.NoError(t, err)
		assert.Equal(t, payments.RefundSucceeded, ref1.Status)
		assert.Equal(t, partialAmt, ref1.Amount)

		// Idempotent retry returns identical refund.
		ref1Dup, err := gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-1",
			IntentID:       intent.ID,
			Amount:         &partialAmt,
		})
		require.NoError(t, err)
		assert.Equal(t, ref1.ID, ref1Dup.ID)

		// Reusing refund idempotency key with different amount conflicts.
		otherAmt := money.MustNew(1500, money.USD)
		_, err = gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-1",
			IntentID:       intent.ID,
			Amount:         &otherAmt,
		})
		require.ErrorIs(t, err, payments.ErrIdempotencyConflict)

		// Currency mismatch on refund is rejected.
		eurAmt := money.MustNew(500, money.EUR)
		_, err = gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-eur",
			IntentID:       intent.ID,
			Amount:         &eurAmt,
		})
		require.ErrorIs(t, err, money.ErrCurrencyMismatch)

		// Over-refunding ($35 remaining is only $30) is rejected.
		overAmt := money.MustNew(3500, money.USD)
		_, err = gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-over",
			IntentID:       intent.ID,
			Amount:         &overAmt,
		})
		require.ErrorIs(t, err, payments.ErrRefundExceedsAmount)

		// Remaining full refund (Amount == nil) refunds exact $30.00 remainder.
		ref2, err := gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-2",
			IntentID:       intent.ID,
		})
		require.NoError(t, err)
		assert.Equal(t, money.MustNew(3000, money.USD), ref2.Amount)

		// Further refund fails with ErrRefundExceedsAmount.
		_, err = gw.Refund(t.Context(), payments.RefundInput{
			IdempotencyKey: "ref-3",
			IntentID:       intent.ID,
		})
		require.ErrorIs(t, err, payments.ErrRefundExceedsAmount)
	})

	t.Run("manual capture and cancel", func(t *testing.T) {
		t.Parallel()

		gw, err := payments.NewDevGateway()
		require.NoError(t, err)

		intent, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "idem-cap-1",
			OrderID:        "ord_cap",
			Amount:         money.MustNew(4000, money.USD),
			PaymentMethod:  payments.DevTokenOK,
			CaptureManual:  true,
		})
		require.NoError(t, err)
		assert.Equal(t, payments.StatusProcessing, intent.Status)

		// Over-capture rejected.
		tooBig := money.MustNew(4500, money.USD)
		_, err = gw.Capture(t.Context(), intent.ID, &tooBig)
		require.ErrorIs(t, err, payments.ErrInvalidInput)

		// Partial capture succeeds.
		capAmt := money.MustNew(3500, money.USD)
		captured, err := gw.Capture(t.Context(), intent.ID, &capAmt)
		require.NoError(t, err)
		assert.Equal(t, payments.StatusSucceeded, captured.Status)
		assert.Equal(t, capAmt, captured.Amount)

		// Cancelable pending intent.
		pending, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "idem-cancel-1",
			OrderID:        "ord_cancel",
			Amount:         money.MustNew(1500, money.USD),
		})
		require.NoError(t, err)

		canceled, err := gw.Cancel(t.Context(), pending.ID)
		require.NoError(t, err)
		assert.Equal(t, payments.StatusCanceled, canceled.Status)
	})

	t.Run("create intent validation and idempotency conflict", func(t *testing.T) {
		t.Parallel()

		gw, err := payments.NewDevGateway()
		require.NoError(t, err)

		_, err = gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "",
			OrderID:        "ord_1",
			Amount:         money.MustNew(100, money.USD),
		})
		require.ErrorIs(t, err, payments.ErrInvalidInput)

		_, err = gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "k-neg",
			OrderID:        "ord_1",
			Amount:         money.MustNew(-100, money.USD),
		})
		require.ErrorIs(t, err, payments.ErrInvalidInput)

		first, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "k-dup",
			OrderID:        "ord_1",
			Amount:         money.MustNew(1000, money.USD),
		})
		require.NoError(t, err)

		second, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "k-dup",
			OrderID:        "ord_1",
			Amount:         money.MustNew(1000, money.USD),
		})
		require.NoError(t, err)
		assert.Equal(t, first.ID, second.ID)

		_, err = gw.CreateIntent(t.Context(), payments.CreateIntentInput{
			IdempotencyKey: "k-dup",
			OrderID:        "ord_1",
			Amount:         money.MustNew(2000, money.USD),
		})
		require.ErrorIs(t, err, payments.ErrIdempotencyConflict)
	})
}

func TestDevGateway_Webhooks(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	gw, err := payments.NewDevGateway(
		payments.WithDevWebhookSecret("dev-webhook-secret-key-32-bytes!!"),
		payments.WithDevClock(clock),
	)
	require.NoError(t, err)

	amt := money.MustNew(2500, money.USD)
	payload, sig, err := gw.SignWebhook(payments.WebhookEvent{
		ID:       "evt_dev_1",
		Type:     payments.EventPaymentSucceeded,
		IntentID: "pi_dev_1",
		OrderID:  "ord_42",
		Status:   payments.StatusSucceeded,
		Amount:   &amt,
	})
	require.NoError(t, err)

	// Valid webhook succeeds.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/dev", bytes.NewReader(payload))
	req.Header.Set(payments.DevWebhookSignatureHeader, sig)
	evt, err := gw.ParseWebhook(req)
	require.NoError(t, err)
	assert.Equal(t, "evt_dev_1", evt.ID)
	assert.Equal(t, payments.DevProviderName, evt.Provider)
	assert.Equal(t, payments.EventPaymentSucceeded, evt.Type)
	assert.Equal(t, "ord_42", evt.OrderID)
	assert.Equal(t, payload, evt.RawPayload)

	// Tampered payload fails.
	tampered := bytes.Replace(payload, []byte("2500"), []byte("100"), 1)
	reqTampered := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/dev", bytes.NewReader(tampered))
	reqTampered.Header.Set(payments.DevWebhookSignatureHeader, sig)
	_, err = gw.ParseWebhook(reqTampered)
	require.ErrorIs(t, err, payments.ErrInvalidWebhookSignature)

	// Missing header fails.
	reqMissing := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/dev", bytes.NewReader(payload))
	_, err = gw.ParseWebhook(reqMissing)
	require.ErrorIs(t, err, payments.ErrInvalidWebhookSignature)

	// Oversized payload fails.
	huge := strings.Repeat("a", (1<<20)+64)
	reqHuge := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/dev", strings.NewReader(huge))
	reqHuge.Header.Set(payments.DevWebhookSignatureHeader, sig)
	_, err = gw.ParseWebhook(reqHuge)
	require.ErrorIs(t, err, payments.ErrInvalidWebhookSignature)

	// Expired signature (6 minutes later) fails with ErrWebhookExpired and ErrInvalidWebhookSignature.
	mu.Lock()
	now = now.Add(6 * time.Minute)
	mu.Unlock()

	reqExpired := httptest.NewRequest(http.MethodPost, "/api/v1/payments/webhook/dev", bytes.NewReader(payload))
	reqExpired.Header.Set(payments.DevWebhookSignatureHeader, sig)
	_, err = gw.ParseWebhook(reqExpired)
	require.ErrorIs(t, err, payments.ErrWebhookExpired)
	require.ErrorIs(t, err, payments.ErrInvalidWebhookSignature)
}

func TestDevCheck(t *testing.T) {
	t.Parallel()

	devGW, err := payments.NewDevGateway()
	require.NoError(t, err)

	stripeGW, err := payments.NewStripeGateway("sk_test_123")
	require.NoError(t, err)

	t.Run("deploy check fails with commerce.E001 for DevGateway", func(t *testing.T) {
		t.Parallel()

		reg := checks.NewRegistry()
		require.NoError(t, reg.Register(payments.DevCheck(devGW)))

		// Non-deploy check skips DeployOnly checks.
		nonDeploy := reg.Run(t.Context(), nil, checks.RunOptions{Deploy: false})
		assert.False(t, nonDeploy.HasErrors())
		assert.Empty(t, nonDeploy.Messages)

		// Deploy check fails with commerce.E001 at SeverityError.
		deploy := reg.Run(t.Context(), nil, checks.RunOptions{Deploy: true})
		assert.True(t, deploy.HasErrors())
		require.Len(t, deploy.Messages, 1)
		assert.Equal(t, "commerce.E001", deploy.Messages[0].ID)
		assert.Equal(t, checks.SeverityError, deploy.Messages[0].Severity)
	})

	t.Run("deploy check passes for StripeGateway", func(t *testing.T) {
		t.Parallel()

		reg := checks.NewRegistry()
		require.NoError(t, reg.Register(payments.DevCheck(stripeGW)))

		deploy := reg.Run(t.Context(), nil, checks.RunOptions{Deploy: true})
		assert.False(t, deploy.HasErrors())
		assert.Empty(t, deploy.Messages)
	})
}

func TestDevGateway_ConcurrentSafety(t *testing.T) {
	t.Parallel()

	gw, err := payments.NewDevGateway()
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			intent, err := gw.CreateIntent(t.Context(), payments.CreateIntentInput{
				IdempotencyKey: "conc-shared-key",
				OrderID:        "ord_conc",
				Amount:         money.MustNew(1000, money.USD),
				PaymentMethod:  payments.DevTokenOK,
			})
			assert.NoError(t, err)
			assert.Equal(t, payments.StatusSucceeded, intent.Status)

			_, err = gw.GetIntent(t.Context(), intent.ID)
			assert.NoError(t, err)
			_ = id
		}(i)
	}
	wg.Wait()
}
