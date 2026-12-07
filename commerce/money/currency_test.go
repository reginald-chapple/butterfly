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
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/money"
)

func TestParseCurrency(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		expected  money.Currency
		expectErr error
	}{
		{name: "usd uppercase", input: "USD", expected: money.USD},
		{name: "usd lowercase", input: "usd", expected: money.USD},
		{name: "eur mixed case", input: "EuR", expected: money.EUR},
		{name: "gbp", input: "GBP", expected: money.GBP},
		{name: "cad", input: "CAD", expected: money.CAD},
		{name: "aud", input: "AUD", expected: money.AUD},
		{name: "mxn", input: "MXN", expected: money.MXN},
		{name: "brl", input: "BRL", expected: money.BRL},
		{name: "inr", input: "INR", expected: money.INR},
		{name: "jpy zero decimal", input: "JPY", expected: money.JPY},
		{name: "krw zero decimal", input: "KRW", expected: money.KRW},
		{name: "kwd three decimal", input: "KWD", expected: money.KWD},
		{name: "bhd three decimal", input: "BHD", expected: money.BHD},
		{name: "empty code", input: "", expectErr: money.ErrInvalidCurrency},
		{name: "too short", input: "US", expectErr: money.ErrInvalidCurrency},
		{name: "too long", input: "ABCDEFGHI", expectErr: money.ErrInvalidCurrency},
		{name: "unknown code", input: "ZZZ", expectErr: money.ErrInvalidCurrency},
		{name: "surrounding whitespace", input: " USD ", expectErr: money.ErrInvalidCurrency},
		{name: "numeric code", input: "840", expectErr: money.ErrInvalidCurrency},
		{name: "symbol instead of code", input: "$", expectErr: money.ErrInvalidCurrency},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := money.ParseCurrency(tt.input)
			if tt.expectErr != nil {
				require.ErrorIs(t, err, tt.expectErr)
				assert.True(t, got.IsZero())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestRegisterCurrency(t *testing.T) {
	t.Parallel()

	t.Run("custom four-decimal currency normalized to uppercase", func(t *testing.T) {
		t.Parallel()

		err := money.RegisterCurrency(money.Currency{
			Code:   "xclf",
			Symbol: "UF ",
			Scale:  4,
		})
		require.NoError(t, err)

		got, err := money.ParseCurrency("XCLF")
		require.NoError(t, err)
		assert.Equal(t, money.Currency{Code: "XCLF", Symbol: "UF ", Scale: 4}, got)
	})

	t.Run("empty symbol defaults to code with trailing space", func(t *testing.T) {
		t.Parallel()

		err := money.RegisterCurrency(money.Currency{
			Code:  "XREG",
			Scale: 2,
		})
		require.NoError(t, err)

		got, err := money.ParseCurrency("xreg")
		require.NoError(t, err)
		assert.Equal(t, money.Currency{Code: "XREG", Symbol: "XREG ", Scale: 2}, got)
	})

	invalidCases := []struct {
		name     string
		currency money.Currency
	}{
		{name: "empty code", currency: money.Currency{Code: "", Symbol: "X", Scale: 2}},
		{name: "short code", currency: money.Currency{Code: "AB", Symbol: "X", Scale: 2}},
		{name: "digits in code", currency: money.Currency{Code: "US1", Symbol: "$", Scale: 2}},
		{name: "whitespace in code", currency: money.Currency{Code: "US D", Symbol: "$", Scale: 2}},
		{name: "negative scale", currency: money.Currency{Code: "XNEG", Symbol: "X", Scale: -1}},
		{name: "scale exceeds max", currency: money.Currency{Code: "XBIG", Symbol: "X", Scale: money.MaxScale + 1}},
	}

	for _, tt := range invalidCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := money.RegisterCurrency(tt.currency)
			require.ErrorIs(t, err, money.ErrInvalidCurrency)
		})
	}
}

func TestRegisterCurrency_ConcurrentSafety(t *testing.T) {
	t.Parallel()

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			code := "XCON" + string(rune('A'+(id%8)))
			for range 25 {
				err := money.RegisterCurrency(money.Currency{
					Code:   code,
					Symbol: code + " ",
					Scale:  id % 4,
				})
				assert.NoError(t, err)

				got, err := money.ParseCurrency(code)
				assert.NoError(t, err)
				assert.Equal(t, code, got.Code)
			}
		}(i)
	}
	wg.Wait()
}

func TestCurrency_PropertiesAndText(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "USD", money.USD.String())
	assert.False(t, money.USD.IsZero())
	assert.True(t, money.USD.IsValid())

	var zero money.Currency
	assert.True(t, zero.IsZero())
	assert.False(t, zero.IsValid())
	assert.False(t, money.Currency{Code: "usd", Scale: 2}.IsValid())
	assert.False(t, money.Currency{Code: "USD", Scale: -1}.IsValid())

	text, err := money.EUR.MarshalText()
	require.NoError(t, err)
	assert.Equal(t, []byte("EUR"), text)

	var decoded money.Currency
	require.NoError(t, decoded.UnmarshalText([]byte("eur")))
	assert.Equal(t, money.EUR, decoded)

	_, err = zero.MarshalText()
	require.ErrorIs(t, err, money.ErrInvalidCurrency)

	err = decoded.UnmarshalText([]byte("NOPE"))
	require.ErrorIs(t, err, money.ErrInvalidCurrency)
	assert.Equal(t, money.EUR, decoded)
}

func TestCurrency_JSON(t *testing.T) {
	t.Parallel()

	t.Run("valid round-trip", func(t *testing.T) {
		t.Parallel()

		for _, cur := range []money.Currency{money.USD, money.JPY, money.KWD} {
			raw, err := json.Marshal(cur)
			require.NoError(t, err)
			assert.Equal(t, `"`+cur.Code+`"`, string(raw))

			var got money.Currency
			require.NoError(t, json.Unmarshal(raw, &got))
			assert.Equal(t, cur, got)
		}
	})

	invalidMarshal := []struct {
		name     string
		currency money.Currency
	}{
		{name: "zero currency", currency: money.Currency{}},
		{name: "unregistered currency", currency: money.Currency{Code: "XUNR", Symbol: "X", Scale: 2}},
		{name: "mismatched scale", currency: money.Currency{Code: "USD", Symbol: "$", Scale: 3}},
	}
	for _, tt := range invalidMarshal {
		t.Run("marshal/"+tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := json.Marshal(tt.currency)
			require.ErrorIs(t, err, money.ErrInvalidCurrency)
		})
	}

	invalidUnmarshal := []struct {
		name      string
		payload   string
		expectErr error
	}{
		{name: "null", payload: `null`, expectErr: money.ErrInvalidJSON},
		{name: "number", payload: `840`, expectErr: money.ErrInvalidJSON},
		{name: "boolean", payload: `true`, expectErr: money.ErrInvalidJSON},
		{name: "object", payload: `{"code":"USD"}`, expectErr: money.ErrInvalidJSON},
		{name: "empty string", payload: `""`, expectErr: money.ErrInvalidCurrency},
		{name: "unknown code", payload: `"ZZZ"`, expectErr: money.ErrInvalidCurrency},
	}
	for _, tt := range invalidUnmarshal {
		t.Run("unmarshal/"+tt.name, func(t *testing.T) {
			t.Parallel()

			got := money.USD
			err := json.Unmarshal([]byte(tt.payload), &got)
			require.ErrorIs(t, err, tt.expectErr)
			assert.Equal(t, money.USD, got)
		})
	}
}
