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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/dispatch"
	"butterfly/commerce/money"
)

func moneyPtr(m money.Money) *money.Money {
	return &m
}

func TestComputeTip_PercentageAndFixed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		subtotal money.Money
		tipBps   int64
		fixedTip *money.Money
		wantAmt  int64
		wantCur  money.Currency
	}{
		{
			name:     "0% tip returns zero in subtotal currency",
			subtotal: money.MustNew(2500, money.USD),
			tipBps:   0,
			wantAmt:  0,
			wantCur:  money.USD,
		},
		{
			name:     "15% tip on exact dollar subtotal",
			subtotal: money.MustNew(2000, money.USD),
			tipBps:   1500,
			wantAmt:  300,
			wantCur:  money.USD,
		},
		{
			name:     "20% tip on exact dollar subtotal",
			subtotal: money.MustNew(2500, money.USD),
			tipBps:   2000,
			wantAmt:  500,
			wantCur:  money.USD,
		},
		{
			name:     "25% tip on odd-cent subtotal rounds half-up",
			subtotal: money.MustNew(1999, money.USD),
			tipBps:   2500, // 1999 * 2500 / 10000 = 499.75 -> 500
			wantAmt:  500,
			wantCur:  money.USD,
		},
		{
			name:     "15% tip below half-cent rounds down",
			subtotal: money.MustNew(1003, money.USD),
			tipBps:   1500, // 1003 * 1500 / 10000 = 150.45 -> 150
			wantAmt:  150,
			wantCur:  money.USD,
		},
		{
			name:     "15% tip exact half-cent tie rounds up",
			subtotal: money.MustNew(10, money.USD),
			tipBps:   1500, // 10 * 1500 / 10000 = 1.5 -> 2
			wantAmt:  2,
			wantCur:  money.USD,
		},
		{
			name:     "15% tip on zero subtotal returns zero",
			subtotal: money.MustNew(0, money.USD),
			tipBps:   1500,
			wantAmt:  0,
			wantCur:  money.USD,
		},
		{
			name:     "15% tip in zero-decimal JPY",
			subtotal: money.MustNew(1235, money.JPY),
			tipBps:   1500, // 1235 * 1500 / 10000 = 185.25 -> 185
			wantAmt:  185,
			wantCur:  money.JPY,
		},
		{
			name:     "fixed tip returns exact amount",
			subtotal: money.MustNew(1850, money.USD),
			tipBps:   0,
			fixedTip: moneyPtr(money.MustNew(500, money.USD)),
			wantAmt:  500,
			wantCur:  money.USD,
		},
		{
			name:     "zero fixed tip allowed",
			subtotal: money.MustNew(1850, money.USD),
			tipBps:   0,
			fixedTip: moneyPtr(money.MustNew(0, money.USD)),
			wantAmt:  0,
			wantCur:  money.USD,
		},
		{
			name:     "fixed tip allowed on zero-subtotal complimentary order",
			subtotal: money.MustNew(0, money.USD),
			tipBps:   0,
			fixedTip: moneyPtr(money.MustNew(300, money.USD)),
			wantAmt:  300,
			wantCur:  money.USD,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := dispatch.ComputeTip(tt.subtotal, tt.tipBps, tt.fixedTip)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAmt, got.Amount)
			assert.Equal(t, tt.wantCur, got.Currency)
		})
	}
}

func TestComputeTip_Errors(t *testing.T) {
	t.Parallel()

	usdSubtotal := money.MustNew(2500, money.USD)

	tests := []struct {
		name     string
		subtotal money.Money
		tipBps   int64
		fixedTip *money.Money
		wantErr  error
	}{
		{
			name:     "negative tipBps rejected",
			subtotal: usdSubtotal,
			tipBps:   -1500,
			wantErr:  dispatch.ErrInvalidTip,
		},
		{
			name:     "negative fixed tip rejected",
			subtotal: usdSubtotal,
			tipBps:   0,
			fixedTip: moneyPtr(money.MustNew(-200, money.USD)),
			wantErr:  dispatch.ErrInvalidTip,
		},
		{
			name:     "both positive tipBps and fixedTip rejected as ambiguous",
			subtotal: usdSubtotal,
			tipBps:   1500,
			fixedTip: moneyPtr(money.MustNew(400, money.USD)),
			wantErr:  dispatch.ErrInvalidTip,
		},
		{
			name:     "fixed tip currency mismatch rejected",
			subtotal: usdSubtotal,
			tipBps:   0,
			fixedTip: moneyPtr(money.MustNew(400, money.EUR)),
			wantErr:  money.ErrCurrencyMismatch,
		},
		{
			name:     "invalid fixed tip currency rejected",
			subtotal: usdSubtotal,
			tipBps:   0,
			fixedTip: moneyPtr(money.Money{Amount: 400}),
			wantErr:  money.ErrInvalidCurrency,
		},
		{
			name:     "negative subtotal rejected",
			subtotal: money.MustNew(-500, money.USD),
			tipBps:   1500,
			wantErr:  dispatch.ErrInvalidInput,
		},
		{
			name:     "invalid subtotal currency rejected",
			subtotal: money.Money{Amount: 500},
			tipBps:   1500,
			wantErr:  money.ErrInvalidCurrency,
		},
		{
			name:     "overflowing percentage tip rejected",
			subtotal: money.MustNew(math.MaxInt64, money.USD),
			tipBps:   20000, // 200% of MaxInt64 overflows int64
			wantErr:  money.ErrOverflow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := dispatch.ComputeTip(tt.subtotal, tt.tipBps, tt.fixedTip)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}
