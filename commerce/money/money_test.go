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

package money_test

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/money"
)

func TestNew(t *testing.T) {
	t.Parallel()

	m, err := money.New(2500, money.USD)
	require.NoError(t, err)
	assert.Equal(t, int64(2500), m.Amount)
	assert.Equal(t, money.USD, m.Currency)

	_, err = money.New(100, money.Currency{})
	require.ErrorIs(t, err, money.ErrInvalidCurrency)

	assert.Panics(t, func() {
		_ = money.MustNew(100, money.Currency{})
	})

	fromCode, err := money.NewFromCode(1500, "jpy")
	require.NoError(t, err)
	assert.Equal(t, money.MustNew(1500, money.JPY), fromCode)

	_, err = money.NewFromCode(100, "NOPE")
	require.ErrorIs(t, err, money.ErrInvalidCurrency)

	z, err := money.Zero(money.KWD)
	require.NoError(t, err)
	assert.True(t, z.IsZero())
	assert.Equal(t, money.KWD, z.Currency)
}

func TestMoney_Add(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		a         money.Money
		b         money.Money
		expected  money.Money
		expectErr error
	}{
		{
			name:     "positive usd",
			a:        money.MustNew(1250, money.USD),
			b:        money.MustNew(750, money.USD),
			expected: money.MustNew(2000, money.USD),
		},
		{
			name:     "zero-decimal jpy",
			a:        money.MustNew(1500, money.JPY),
			b:        money.MustNew(500, money.JPY),
			expected: money.MustNew(2000, money.JPY),
		},
		{
			name:     "three-decimal kwd",
			a:        money.MustNew(1250, money.KWD),
			b:        money.MustNew(750, money.KWD),
			expected: money.MustNew(2000, money.KWD),
		},
		{
			name:     "positive plus negative",
			a:        money.MustNew(1000, money.EUR),
			b:        money.MustNew(-1250, money.EUR),
			expected: money.MustNew(-250, money.EUR),
		},
		{
			name:     "max int64 plus min int64",
			a:        money.MustNew(math.MaxInt64, money.USD),
			b:        money.MustNew(math.MinInt64, money.USD),
			expected: money.MustNew(-1, money.USD),
		},
		{
			name:      "positive overflow at max int64",
			a:         money.MustNew(math.MaxInt64, money.USD),
			b:         money.MustNew(1, money.USD),
			expectErr: money.ErrOverflow,
		},
		{
			name:      "negative underflow at min int64",
			a:         money.MustNew(math.MinInt64, money.USD),
			b:         money.MustNew(-1, money.USD),
			expectErr: money.ErrOverflow,
		},
		{
			name:      "currency mismatch usd vs eur",
			a:         money.MustNew(100, money.USD),
			b:         money.MustNew(100, money.EUR),
			expectErr: money.ErrCurrencyMismatch,
		},
		{
			name:      "invalid zero currency",
			a:         money.Money{Amount: 100},
			b:         money.MustNew(100, money.USD),
			expectErr: money.ErrInvalidCurrency,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.a.Add(tt.b)
			if tt.expectErr != nil {
				require.ErrorIs(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestMoney_Sub(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		a         money.Money
		b         money.Money
		expected  money.Money
		expectErr error
	}{
		{
			name:     "standard subtraction",
			a:        money.MustNew(2500, money.USD),
			b:        money.MustNew(1000, money.USD),
			expected: money.MustNew(1500, money.USD),
		},
		{
			name:     "negative result",
			a:        money.MustNew(500, money.GBP),
			b:        money.MustNew(1250, money.GBP),
			expected: money.MustNew(-750, money.GBP),
		},
		{
			name:     "minus one minus min int64 equals max int64",
			a:        money.MustNew(-1, money.USD),
			b:        money.MustNew(math.MinInt64, money.USD),
			expected: money.MustNew(math.MaxInt64, money.USD),
		},
		{
			name:     "min int64 minus min int64 equals zero",
			a:        money.MustNew(math.MinInt64, money.USD),
			b:        money.MustNew(math.MinInt64, money.USD),
			expected: money.MustNew(0, money.USD),
		},
		{
			name:      "zero minus min int64 overflows",
			a:         money.MustNew(0, money.USD),
			b:         money.MustNew(math.MinInt64, money.USD),
			expectErr: money.ErrOverflow,
		},
		{
			name:      "max int64 minus negative one overflows",
			a:         money.MustNew(math.MaxInt64, money.USD),
			b:         money.MustNew(-1, money.USD),
			expectErr: money.ErrOverflow,
		},
		{
			name:      "min int64 minus one underflows",
			a:         money.MustNew(math.MinInt64, money.USD),
			b:         money.MustNew(1, money.USD),
			expectErr: money.ErrOverflow,
		},
		{
			name:      "currency mismatch",
			a:         money.MustNew(500, money.USD),
			b:         money.MustNew(500, money.JPY),
			expectErr: money.ErrCurrencyMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.a.Sub(tt.b)
			if tt.expectErr != nil {
				require.ErrorIs(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestMoney_Mul(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		m         money.Money
		factor    int64
		expected  money.Money
		expectErr error
	}{
		{
			name:     "positive quantity",
			m:        money.MustNew(1999, money.USD),
			factor:   3,
			expected: money.MustNew(5997, money.USD),
		},
		{
			name:     "multiply by zero",
			m:        money.MustNew(math.MaxInt64, money.USD),
			factor:   0,
			expected: money.MustNew(0, money.USD),
		},
		{
			name:     "negative factor",
			m:        money.MustNew(250, money.EUR),
			factor:   -4,
			expected: money.MustNew(-1000, money.EUR),
		},
		{
			name:     "negative times negative",
			m:        money.MustNew(-250, money.EUR),
			factor:   -4,
			expected: money.MustNew(1000, money.EUR),
		},
		{
			name:     "exact min int64 boundary",
			m:        money.MustNew(math.MinInt64/2, money.USD),
			factor:   2,
			expected: money.MustNew(math.MinInt64, money.USD),
		},
		{
			name:     "min int64 times one",
			m:        money.MustNew(math.MinInt64, money.USD),
			factor:   1,
			expected: money.MustNew(math.MinInt64, money.USD),
		},
		{
			name:      "min int64 times negative one overflows",
			m:         money.MustNew(math.MinInt64, money.USD),
			factor:    -1,
			expectErr: money.ErrOverflow,
		},
		{
			name:      "max int64 times two overflows",
			m:         money.MustNew(math.MaxInt64, money.USD),
			factor:    2,
			expectErr: money.ErrOverflow,
		},
		{
			name:      "max int64 squared overflows",
			m:         money.MustNew(math.MaxInt64, money.USD),
			factor:    math.MaxInt64,
			expectErr: money.ErrOverflow,
		},
		{
			name:      "large negative overflow",
			m:         money.MustNew(math.MinInt64/2-1, money.USD),
			factor:    2,
			expectErr: money.ErrOverflow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.m.Mul(tt.factor)
			if tt.expectErr != nil {
				require.ErrorIs(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestMoney_NegAndAbs(t *testing.T) {
	t.Parallel()

	pos := money.MustNew(2500, money.USD)
	neg := money.MustNew(-2500, money.USD)
	zero := money.MustNew(0, money.USD)
	minVal := money.MustNew(math.MinInt64, money.USD)

	gotNeg, err := pos.Neg()
	require.NoError(t, err)
	assert.Equal(t, neg, gotNeg)

	gotPos, err := neg.Neg()
	require.NoError(t, err)
	assert.Equal(t, pos, gotPos)

	gotZeroNeg, err := zero.Neg()
	require.NoError(t, err)
	assert.Equal(t, zero, gotZeroNeg)

	_, err = minVal.Neg()
	require.ErrorIs(t, err, money.ErrOverflow)

	gotAbsFromNeg, err := neg.Abs()
	require.NoError(t, err)
	assert.Equal(t, pos, gotAbsFromNeg)

	gotAbsFromPos, err := pos.Abs()
	require.NoError(t, err)
	assert.Equal(t, pos, gotAbsFromPos)

	_, err = minVal.Abs()
	require.ErrorIs(t, err, money.ErrOverflow)
}

func TestMoney_CompareEqualAndPredicates(t *testing.T) {
	t.Parallel()

	a := money.MustNew(1000, money.USD)
	b := money.MustNew(2000, money.USD)
	eur := money.MustNew(1000, money.EUR)
	minVal := money.MustNew(math.MinInt64, money.USD)
	maxVal := money.MustNew(math.MaxInt64, money.USD)

	c, err := a.Compare(b)
	require.NoError(t, err)
	assert.Equal(t, -1, c)

	c, err = b.Compare(a)
	require.NoError(t, err)
	assert.Equal(t, 1, c)

	c, err = a.Compare(money.MustNew(1000, money.USD))
	require.NoError(t, err)
	assert.Equal(t, 0, c)

	c, err = minVal.Compare(maxVal)
	require.NoError(t, err)
	assert.Equal(t, -1, c)

	_, err = a.Compare(eur)
	require.ErrorIs(t, err, money.ErrCurrencyMismatch)

	assert.True(t, a.Equal(money.MustNew(1000, money.USD)))
	assert.False(t, a.Equal(b))
	assert.False(t, money.MustNew(0, money.USD).Equal(money.MustNew(0, money.EUR)))

	assert.True(t, money.MustNew(0, money.USD).IsZero())
	assert.False(t, money.MustNew(0, money.USD).IsPositive())
	assert.False(t, money.MustNew(0, money.USD).IsNegative())

	assert.True(t, money.MustNew(1, money.USD).IsPositive())
	assert.False(t, money.MustNew(1, money.USD).IsZero())
	assert.False(t, money.MustNew(1, money.USD).IsNegative())

	assert.True(t, money.MustNew(-1, money.USD).IsNegative())
	assert.False(t, money.MustNew(-1, money.USD).IsZero())
	assert.False(t, money.MustNew(-1, money.USD).IsPositive())
}

func TestMoney_ApplyBasisPoints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		m         money.Money
		bps       int64
		expected  money.Money
		expectErr error
	}{
		{
			name:     "exact 10 percent discount",
			m:        money.MustNew(10000, money.USD),
			bps:      1000,
			expected: money.MustNew(1000, money.USD),
		},
		{
			name:     "8.25 percent tax exact half rounds up",
			m:        money.MustNew(1000, money.USD),
			bps:      825,
			expected: money.MustNew(83, money.USD), // 82.5 -> 83
		},
		{
			name:     "8.24 percent tax below half rounds down",
			m:        money.MustNew(1000, money.USD),
			bps:      824,
			expected: money.MustNew(82, money.USD), // 82.4 -> 82
		},
		{
			name:     "negative amount rounds symmetrically away from zero",
			m:        money.MustNew(-1000, money.USD),
			bps:      825,
			expected: money.MustNew(-83, money.USD),
		},
		{
			name:     "negative bps rounds symmetrically away from zero",
			m:        money.MustNew(1000, money.USD),
			bps:      -825,
			expected: money.MustNew(-83, money.USD),
		},
		{
			name:     "negative amount and negative bps",
			m:        money.MustNew(-1000, money.USD),
			bps:      -825,
			expected: money.MustNew(83, money.USD),
		},
		{
			name:     "zero-decimal jpy tax",
			m:        money.MustNew(1505, money.JPY),
			bps:      1000,
			expected: money.MustNew(151, money.JPY), // 150.5 -> 151
		},
		{
			name:     "three-decimal kwd tax",
			m:        money.MustNew(10000, money.KWD),
			bps:      825,
			expected: money.MustNew(825, money.KWD),
		},
		{
			name:     "zero bps returns zero",
			m:        money.MustNew(9999, money.USD),
			bps:      0,
			expected: money.MustNew(0, money.USD),
		},
		{
			name:     "max int64 at 10000 bps avoids intermediate overflow",
			m:        money.MustNew(math.MaxInt64, money.USD),
			bps:      10_000,
			expected: money.MustNew(math.MaxInt64, money.USD),
		},
		{
			name:     "min int64 at 10000 bps exact",
			m:        money.MustNew(math.MinInt64, money.USD),
			bps:      10_000,
			expected: money.MustNew(math.MinInt64, money.USD),
		},
		{
			name:      "max int64 at 10001 bps overflows",
			m:         money.MustNew(math.MaxInt64, money.USD),
			bps:       10_001,
			expectErr: money.ErrOverflow,
		},
		{
			name:      "min int64 at negative 10000 bps overflows",
			m:         money.MustNew(math.MinInt64, money.USD),
			bps:       -10_000,
			expectErr: money.ErrOverflow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.m.ApplyBasisPoints(tt.bps)
			if tt.expectErr != nil {
				require.ErrorIs(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestMoney_Allocate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		m         money.Money
		ratios    []int64
		expected  []int64
		expectErr error
	}{
		{
			name:     "equal three-way split of one dollar",
			m:        money.MustNew(100, money.USD),
			ratios:   []int64{1, 1, 1},
			expected: []int64{34, 33, 33},
		},
		{
			name:     "skewed ratio gives penny to largest remainder",
			m:        money.MustNew(2, money.USD),
			ratios:   []int64{1, 99},
			expected: []int64{0, 2},
		},
		{
			name:     "prime ratios 3 and 7",
			m:        money.MustNew(5, money.USD),
			ratios:   []int64{3, 7},
			expected: []int64{2, 3},
		},
		{
			name:     "zero-ratio buckets receive zero",
			m:        money.MustNew(100, money.USD),
			ratios:   []int64{0, 1, 0, 1, 1},
			expected: []int64{0, 34, 0, 33, 33},
		},
		{
			name:     "negative amount splits symmetrically",
			m:        money.MustNew(-100, money.USD),
			ratios:   []int64{1, 1, 1},
			expected: []int64{-34, -33, -33},
		},
		{
			name:     "zero amount preserves length and currency",
			m:        money.MustNew(0, money.JPY),
			ratios:   []int64{3, 5, 7},
			expected: []int64{0, 0, 0},
		},
		{
			name:     "max int64 across prime ratios",
			m:        money.MustNew(math.MaxInt64, money.USD),
			ratios:   []int64{3, 7, 11},
			expected: []int64{1_317_624_576_693_539_401, 3_074_457_345_618_258_602, 4_831_290_114_542_977_804},
		},
		{
			name:     "min int64 single bucket exact",
			m:        money.MustNew(math.MinInt64, money.USD),
			ratios:   []int64{0, 7},
			expected: []int64{0, math.MinInt64},
		},
		{
			name:     "huge ratio sum uses big int fallback",
			m:        money.MustNew(100, money.USD),
			ratios:   []int64{math.MaxInt64, math.MaxInt64, math.MaxInt64},
			expected: []int64{34, 33, 33},
		},
		{
			name:      "no ratios",
			m:         money.MustNew(100, money.USD),
			ratios:    nil,
			expectErr: money.ErrInvalidAllocation,
		},
		{
			name:      "negative ratio",
			m:         money.MustNew(100, money.USD),
			ratios:    []int64{5, -1},
			expectErr: money.ErrInvalidAllocation,
		},
		{
			name:      "all zero ratios",
			m:         money.MustNew(100, money.USD),
			ratios:    []int64{0, 0, 0},
			expectErr: money.ErrInvalidAllocation,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			parts, err := tt.m.Allocate(tt.ratios...)
			if tt.expectErr != nil {
				require.ErrorIs(t, err, tt.expectErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, parts, len(tt.expected))

			sum, err := money.Zero(tt.m.Currency)
			require.NoError(t, err)
			for i, part := range parts {
				assert.Equal(t, tt.expected[i], part.Amount)
				assert.Equal(t, tt.m.Currency, part.Currency)
				sum, err = sum.Add(part)
				require.NoError(t, err)
			}
			assert.Equal(t, tt.m, sum)
		})
	}
}

func TestMoney_Allocate_SumConservationAcrossPrimeRatios(t *testing.T) {
	t.Parallel()

	primeRatioSets := [][]int64{
		{2, 3},
		{3, 5, 7},
		{2, 3, 5, 7, 11, 13},
		{17, 19, 23, 29, 31},
		{1, 97, 101},
		{0, 13, 0, 37, 53},
	}
	amounts := []int64{
		0, 1, 2, 7, 13, 99, 100, 101, 10_007, 999_999,
		-1, -7, -100, -10_007,
		math.MaxInt64, math.MinInt64,
	}

	for _, cur := range []money.Currency{money.JPY, money.USD, money.KWD} {
		for _, amt := range amounts {
			orig := money.MustNew(amt, cur)
			for _, ratios := range primeRatioSets {
				parts, err := orig.Allocate(ratios...)
				require.NoError(t, err)
				require.Len(t, parts, len(ratios))

				sum, err := money.Zero(cur)
				require.NoError(t, err)
				for i, p := range parts {
					if ratios[i] == 0 {
						assert.Equal(t, int64(0), p.Amount)
					}
					sum, err = sum.Add(p)
					require.NoError(t, err)
				}
				assert.Equal(t, orig, sum)
			}
		}
	}
}

func TestMoney_Format(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		m        money.Money
		expected string
	}{
		{name: "usd standard", m: money.MustNew(2500, money.USD), expected: "$25.00"},
		{name: "usd zero", m: money.MustNew(0, money.USD), expected: "$0.00"},
		{name: "usd single cent", m: money.MustNew(5, money.USD), expected: "$0.05"},
		{name: "usd negative single cent", m: money.MustNew(-5, money.USD), expected: "-$0.05"},
		{name: "usd thousands", m: money.MustNew(123456789, money.USD), expected: "$1,234,567.89"},
		{name: "eur negative", m: money.MustNew(-1250, money.EUR), expected: "-€12.50"},
		{name: "gbp", m: money.MustNew(9999, money.GBP), expected: "£99.99"},
		{name: "jpy zero decimal with comma", m: money.MustNew(1500, money.JPY), expected: "¥1,500"},
		{name: "jpy negative", m: money.MustNew(-1500, money.JPY), expected: "-¥1,500"},
		{name: "jpy zero", m: money.MustNew(0, money.JPY), expected: "¥0"},
		{name: "kwd three decimal", m: money.MustNew(1500, money.KWD), expected: "KWD 1.500"},
		{name: "kwd leading zeros", m: money.MustNew(5, money.KWD), expected: "KWD 0.005"},
		{name: "kwd negative thousands", m: money.MustNew(-1234567, money.KWD), expected: "-KWD 1,234.567"},
		{name: "min int64 formats without overflow", m: money.MustNew(math.MinInt64, money.USD), expected: "-$92,233,720,368,547,758.08"},
		{name: "custom empty symbol falls back to code", m: money.MustNew(1234, money.Currency{Code: "XTS", Scale: 2}), expected: "XTS 12.34"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.expected, tt.m.Format())
			assert.Equal(t, tt.expected, tt.m.String())
		})
	}
}

func TestMoney_JSON(t *testing.T) {
	t.Parallel()

	t.Run("exact wire format and round-trip", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name     string
			m        money.Money
			expected string
		}{
			{name: "usd 2500", m: money.MustNew(2500, money.USD), expected: `{"amount":2500,"currency":"USD"}`},
			{name: "eur negative", m: money.MustNew(-1250, money.EUR), expected: `{"amount":-1250,"currency":"EUR"}`},
			{name: "jpy zero decimal", m: money.MustNew(1500, money.JPY), expected: `{"amount":1500,"currency":"JPY"}`},
			{name: "kwd three decimal", m: money.MustNew(1500, money.KWD), expected: `{"amount":1500,"currency":"KWD"}`},
			{name: "max int64", m: money.MustNew(math.MaxInt64, money.USD), expected: `{"amount":9223372036854775807,"currency":"USD"}`},
			{name: "min int64", m: money.MustNew(math.MinInt64, money.USD), expected: `{"amount":-9223372036854775808,"currency":"USD"}`},
		}

		for _, tt := range cases {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				raw, err := json.Marshal(tt.m)
				require.NoError(t, err)
				assert.Equal(t, tt.expected, string(raw))

				var decoded money.Money
				require.NoError(t, json.Unmarshal(raw, &decoded))
				assert.Equal(t, tt.m, decoded)
			})
		}
	})

	t.Run("lowercase currency unmarshals to canonical currency", func(t *testing.T) {
		t.Parallel()

		var got money.Money
		require.NoError(t, json.Unmarshal([]byte(`{"amount":2500,"currency":"usd"}`), &got))
		assert.Equal(t, money.MustNew(2500, money.USD), got)
	})

	t.Run("marshal rejects invalid money", func(t *testing.T) {
		t.Parallel()

		invalid := []struct {
			name string
			m    money.Money
		}{
			{name: "zero currency", m: money.Money{Amount: 100}},
			{name: "unregistered currency", m: money.Money{Amount: 100, Currency: money.Currency{Code: "XUNR", Scale: 2}}},
			{name: "mismatched scale", m: money.Money{Amount: 100, Currency: money.Currency{Code: "USD", Symbol: "$", Scale: 3}}},
		}
		for _, tt := range invalid {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				_, err := json.Marshal(tt.m)
				require.ErrorIs(t, err, money.ErrInvalidCurrency)
			})
		}
	})

	invalidPayloads := []struct {
		name      string
		payload   string
		expectErr error
	}{
		{name: "null", payload: `null`, expectErr: money.ErrInvalidJSON},
		{name: "array", payload: `[2500,"USD"]`, expectErr: money.ErrInvalidJSON},
		{name: "string", payload: `"$25.00"`, expectErr: money.ErrInvalidJSON},
		{name: "empty object", payload: `{}`, expectErr: money.ErrInvalidJSON},
		{name: "missing amount", payload: `{"currency":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "missing currency", payload: `{"amount":2500}`, expectErr: money.ErrInvalidJSON},
		{name: "unknown extra field", payload: `{"amount":2500,"currency":"USD","extra":1}`, expectErr: money.ErrInvalidJSON},
		{name: "float amount with fraction", payload: `{"amount":25.5,"currency":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "float amount with zero fraction", payload: `{"amount":25.00,"currency":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "scientific notation amount", payload: `{"amount":1e2,"currency":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "string amount", payload: `{"amount":"2500","currency":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "boolean amount", payload: `{"amount":true,"currency":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "null amount", payload: `{"amount":null,"currency":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "amount overflows int64", payload: `{"amount":9223372036854775808,"currency":"USD"}`, expectErr: money.ErrOverflow},
		{name: "numeric currency", payload: `{"amount":2500,"currency":840}`, expectErr: money.ErrInvalidJSON},
		{name: "null currency", payload: `{"amount":2500,"currency":null}`, expectErr: money.ErrInvalidJSON},
		{name: "unknown currency", payload: `{"amount":2500,"currency":"ZZZ"}`, expectErr: money.ErrInvalidCurrency},
		{name: "whitespace currency", payload: `{"amount":2500,"currency":" USD "}`, expectErr: money.ErrInvalidCurrency},
		{name: "empty currency", payload: `{"amount":2500,"currency":""}`, expectErr: money.ErrInvalidCurrency},
	}

	for _, tt := range invalidPayloads {
		t.Run("unmarshal/"+tt.name, func(t *testing.T) {
			t.Parallel()

			original := money.MustNew(999, money.EUR)
			got := original
			err := json.Unmarshal([]byte(tt.payload), &got)
			require.ErrorIs(t, err, tt.expectErr)
			assert.Equal(t, original, got, "failed unmarshal must not mutate receiver")
		})
	}
}
