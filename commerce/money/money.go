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

package money

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"slices"
	"strconv"
	"strings"
)

const (
	// BasisPointsDenominator is the number of basis points in 100% (1 bps = 0.01%).
	BasisPointsDenominator = 10_000

	bpsHalf = BasisPointsDenominator / 2
)

// Money represents an exact monetary amount stored in integer minor units
// (e.g., cents for USD, yen for JPY, fils for KWD) paired with its Currency.
//
// All arithmetic methods are overflow-checked and reject cross-currency
// operations with ErrCurrencyMismatch.
type Money struct {
	Amount   int64    `json:"amount"`
	Currency Currency `json:"currency"`
}

var (
	_ fmt.Stringer     = Money{}
	_ json.Marshaler   = Money{}
	_ json.Unmarshaler = (*Money)(nil)
)

// New constructs a Money value with the given minor-unit amount and Currency.
func New(amount int64, currency Currency) (Money, error) {
	if !currency.IsValid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, currency.Code)
	}
	return Money{
		Amount:   amount,
		Currency: currency,
	}, nil
}

// MustNew constructs a Money value and panics if currency is invalid.
// Intended for static constants and test fixtures.
func MustNew(amount int64, currency Currency) Money {
	m, err := New(amount, currency)
	if err != nil {
		panic(err)
	}
	return m
}

// NewFromCode parses a registered currency code and constructs a Money value
// with the given minor-unit amount.
func NewFromCode(amount int64, code string) (Money, error) {
	cur, err := ParseCurrency(code)
	if err != nil {
		return Money{}, err
	}
	return Money{
		Amount:   amount,
		Currency: cur,
	}, nil
}

// Zero returns a zero-amount Money value in the given Currency.
func Zero(currency Currency) (Money, error) {
	return New(0, currency)
}

// Add returns m + other, guarding against currency mismatch and int64 overflow.
func (m Money) Add(other Money) (Money, error) {
	if err := sameCurrency(m.Currency, other.Currency); err != nil {
		return Money{}, err
	}
	sum, err := checkedAddInt64(m.Amount, other.Amount)
	if err != nil {
		return Money{}, err
	}
	return Money{Amount: sum, Currency: m.Currency}, nil
}

// Sub returns m - other, guarding against currency mismatch and int64 overflow.
func (m Money) Sub(other Money) (Money, error) {
	if err := sameCurrency(m.Currency, other.Currency); err != nil {
		return Money{}, err
	}
	diff, err := checkedSubInt64(m.Amount, other.Amount)
	if err != nil {
		return Money{}, err
	}
	return Money{Amount: diff, Currency: m.Currency}, nil
}

// Mul returns m * factor, guarding against int64 overflow.
func (m Money) Mul(factor int64) (Money, error) {
	if !m.Currency.IsValid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, m.Currency.Code)
	}
	prod, err := checkedMulInt64(m.Amount, factor)
	if err != nil {
		return Money{}, err
	}
	return Money{Amount: prod, Currency: m.Currency}, nil
}

// Neg returns -m, returning ErrOverflow if m.Amount == math.MinInt64.
func (m Money) Neg() (Money, error) {
	if !m.Currency.IsValid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, m.Currency.Code)
	}
	if m.Amount == math.MinInt64 {
		return Money{}, ErrOverflow
	}
	return Money{Amount: -m.Amount, Currency: m.Currency}, nil
}

// Abs returns |m|, returning ErrOverflow if m.Amount == math.MinInt64.
func (m Money) Abs() (Money, error) {
	if !m.Currency.IsValid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, m.Currency.Code)
	}
	if m.Amount == math.MinInt64 {
		return Money{}, ErrOverflow
	}
	if m.Amount < 0 {
		return Money{Amount: -m.Amount, Currency: m.Currency}, nil
	}
	return m, nil
}

// Compare returns -1 if m < other, 0 if m == other, or +1 if m > other.
// Returns ErrCurrencyMismatch if currencies differ.
func (m Money) Compare(other Money) (int, error) {
	if err := sameCurrency(m.Currency, other.Currency); err != nil {
		return 0, err
	}
	return cmp.Compare(m.Amount, other.Amount), nil
}

// Equal reports whether m and other have identical amounts and currencies.
func (m Money) Equal(other Money) bool {
	return m.Amount == other.Amount && m.Currency == other.Currency
}

// IsZero reports whether m.Amount is zero.
func (m Money) IsZero() bool {
	return m.Amount == 0
}

// IsPositive reports whether m.Amount is strictly greater than zero.
func (m Money) IsPositive() bool {
	return m.Amount > 0
}

// IsNegative reports whether m.Amount is strictly less than zero.
func (m Money) IsNegative() bool {
	return m.Amount < 0
}

// ApplyBasisPoints computes (m * bps) / 10_000 using exact 128-bit intermediate
// integer math and deterministic half-up (half-away-from-zero) rounding.
//
// For example, bps=825 applies 8.25% tax, and bps=1000 computes a 10% discount.
// Negative amounts and negative basis points round symmetrically away from zero.
func (m Money) ApplyBasisPoints(bps int64) (Money, error) {
	if !m.Currency.IsValid() {
		return Money{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, m.Currency.Code)
	}
	if m.Amount == 0 || bps == 0 {
		return Money{Amount: 0, Currency: m.Currency}, nil
	}

	neg := (m.Amount < 0) != (bps < 0)
	hi, lo := bits.Mul64(absUint64(m.Amount), absUint64(bps))

	const denom uint64 = BasisPointsDenominator
	if hi >= denom {
		return Money{}, ErrOverflow
	}

	quo, rem := bits.Div64(hi, lo, denom)
	if rem >= bpsHalf {
		if quo == math.MaxUint64 {
			return Money{}, ErrOverflow
		}
		quo++
	}

	amount, err := signedFromMagnitude(neg, quo)
	if err != nil {
		return Money{}, err
	}
	return Money{Amount: amount, Currency: m.Currency}, nil
}

// Allocate distributes m across the given non-negative ratios with zero rounding
// drift, guaranteeing that the sum of all returned parts equals m exactly.
//
// Uses the largest-remainder (Hamilton) method with deterministic lowest-index
// tie-breaking so every bucket stays within 1 minor unit of its exact share and
// zero-ratio buckets always receive 0. Negative amounts are allocated
// symmetrically to their positive counterparts.
func (m Money) Allocate(ratios ...int64) ([]Money, error) {
	if !m.Currency.IsValid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidCurrency, m.Currency.Code)
	}
	if len(ratios) == 0 {
		return nil, fmt.Errorf("%w: at least one ratio is required", ErrInvalidAllocation)
	}

	var totalUint uint64
	overflowedUint := false
	for _, r := range ratios {
		if r < 0 {
			return nil, fmt.Errorf("%w: negative ratio %d", ErrInvalidAllocation, r)
		}
		if !overflowedUint {
			sum, carry := bits.Add64(totalUint, uint64(r), 0)
			if carry != 0 {
				overflowedUint = true
			} else {
				totalUint = sum
			}
		}
	}

	if !overflowedUint && totalUint == 0 {
		return nil, fmt.Errorf("%w: sum of ratios must be positive", ErrInvalidAllocation)
	}

	if overflowedUint {
		return m.allocateBig(ratios)
	}
	return m.allocateUint64(ratios, totalUint)
}

func (m Money) allocateUint64(ratios []int64, total uint64) ([]Money, error) {
	type remainderEntry struct {
		idx int
		rem uint64
	}

	neg := m.Amount < 0
	absAmt := absUint64(m.Amount)

	shares := make([]uint64, len(ratios))
	remainders := make([]remainderEntry, len(ratios))
	var allocated uint64

	for i, r := range ratios {
		// Because absAmt <= 2^63 and uint64(r) <= total, hi < total always holds,
		// so bits.Div64 is guaranteed never to overflow or panic.
		hi, lo := bits.Mul64(absAmt, uint64(r))
		quo, rem := bits.Div64(hi, lo, total)
		shares[i] = quo
		remainders[i] = remainderEntry{idx: i, rem: rem}
		allocated += quo
	}

	leftover := absAmt - allocated
	if leftover > 0 {
		slices.SortFunc(remainders, func(a, b remainderEntry) int {
			if c := cmp.Compare(b.rem, a.rem); c != 0 {
				return c
			}
			return cmp.Compare(a.idx, b.idx)
		})
		for i := range int(leftover) {
			shares[remainders[i].idx]++
		}
	}

	parts := make([]Money, len(ratios))
	for i, share := range shares {
		amt, err := signedFromMagnitude(neg, share)
		if err != nil {
			return nil, err
		}
		parts[i] = Money{Amount: amt, Currency: m.Currency}
	}
	return parts, nil
}

func (m Money) allocateBig(ratios []int64) ([]Money, error) {
	type bigRemainderEntry struct {
		idx int
		rem *big.Int
	}

	total := new(big.Int)
	for _, r := range ratios {
		total.Add(total, big.NewInt(r))
	}

	neg := m.Amount < 0
	absAmt := new(big.Int).SetUint64(absUint64(m.Amount))

	shares := make([]uint64, len(ratios))
	remainders := make([]bigRemainderEntry, len(ratios))
	var allocated uint64

	prod := new(big.Int)
	quo := new(big.Int)
	for i, r := range ratios {
		prod.Mul(absAmt, big.NewInt(r))
		rem := new(big.Int)
		quo.QuoRem(prod, total, rem)
		share := quo.Uint64()
		shares[i] = share
		remainders[i] = bigRemainderEntry{idx: i, rem: rem}
		allocated += share
	}

	leftover := absUint64(m.Amount) - allocated
	if leftover > 0 {
		slices.SortFunc(remainders, func(a, b bigRemainderEntry) int {
			if c := b.rem.Cmp(a.rem); c != 0 {
				return c
			}
			return cmp.Compare(a.idx, b.idx)
		})
		for i := range int(leftover) {
			shares[remainders[i].idx]++
		}
	}

	parts := make([]Money, len(ratios))
	for i, share := range shares {
		amt, err := signedFromMagnitude(neg, share)
		if err != nil {
			return nil, err
		}
		parts[i] = Money{Amount: amt, Currency: m.Currency}
	}
	return parts, nil
}

// Format returns a human-readable string representation of m using its currency
// symbol, comma-grouped major units, and exact decimal minor-unit padding
// (e.g., "$25.00", "-€12.50", "¥1,500", "KWD 1.500").
func (m Money) Format() string {
	scale := m.Currency.Scale
	if scale < 0 {
		scale = 0
	}
	if scale > MaxScale {
		scale = MaxScale
	}

	symbol := m.Currency.Symbol
	if symbol == "" && m.Currency.Code != "" {
		symbol = m.Currency.Code + " "
	}

	absAmt := absUint64(m.Amount)
	divisor := pow10Uint64(scale)
	major := absAmt / divisor
	minor := absAmt % divisor

	var b strings.Builder
	if m.Amount < 0 {
		b.WriteByte('-')
	}
	b.WriteString(symbol)
	b.WriteString(formatWithCommas(major))

	if scale > 0 {
		b.WriteByte('.')
		minorStr := strconv.FormatUint(minor, 10)
		for range scale - len(minorStr) {
			b.WriteByte('0')
		}
		b.WriteString(minorStr)
	}
	return b.String()
}

// String implements fmt.Stringer using Format.
func (m Money) String() string {
	return m.Format()
}

type moneyWireMarshal struct {
	Amount   int64  `json:"amount"`
	Currency string `json:"currency"`
}

type moneyWireUnmarshal struct {
	Amount   *json.RawMessage `json:"amount"`
	Currency *json.RawMessage `json:"currency"`
}

// MarshalJSON encodes Money strictly as {"amount":2500,"currency":"USD"}.
// Rejects invalid, unregistered, or scale-mismatched currencies.
func (m Money) MarshalJSON() ([]byte, error) {
	if !m.Currency.IsValid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidCurrency, m.Currency.Code)
	}
	registered, err := ParseCurrency(m.Currency.Code)
	if err != nil || registered.Scale != m.Currency.Scale {
		return nil, fmt.Errorf("%w: unregistered or mismatched currency %q", ErrInvalidCurrency, m.Currency.Code)
	}
	return json.Marshal(moneyWireMarshal{
		Amount:   m.Amount,
		Currency: m.Currency.Code,
	})
}

// UnmarshalJSON strictly decodes {"amount":2500,"currency":"USD"} into m.
// Rejects null, missing fields, unknown fields, non-integer amounts (floats,
// strings, booleans), int64 overflow, non-string currencies, and unknown
// currency codes without mutating m on error.
func (m *Money) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: money must be a json object", ErrInvalidJSON)
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()

	var wire moneyWireUnmarshal
	if err := dec.Decode(&wire); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: unexpected trailing data", ErrInvalidJSON)
	}

	if wire.Amount == nil {
		return fmt.Errorf("%w: missing amount field", ErrInvalidJSON)
	}
	if wire.Currency == nil {
		return fmt.Errorf("%w: missing currency field", ErrInvalidJSON)
	}

	amount, err := parseStrictJSONInt64(*wire.Amount)
	if err != nil {
		return err
	}

	var cur Currency
	if err := cur.UnmarshalJSON(*wire.Currency); err != nil {
		return err
	}

	m.Amount = amount
	m.Currency = cur
	return nil
}

func parseStrictJSONInt64(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, fmt.Errorf("%w: amount must be an integer", ErrInvalidJSON)
	}

	start := 0
	if trimmed[0] == '-' {
		start = 1
	}
	if start >= len(trimmed) {
		return 0, fmt.Errorf("%w: invalid integer amount", ErrInvalidJSON)
	}
	for i := start; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return 0, fmt.Errorf("%w: amount must be a base-10 integer, got %s", ErrInvalidJSON, string(trimmed))
		}
	}

	val, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("%w: amount out of int64 range: %w", ErrInvalidJSON, ErrOverflow)
		}
		return 0, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return val, nil
}

func sameCurrency(a, b Currency) error {
	if !a.IsValid() || !b.IsValid() {
		return ErrInvalidCurrency
	}
	if a.Code != b.Code || a.Scale != b.Scale {
		return fmt.Errorf("%w: %s vs %s", ErrCurrencyMismatch, a.Code, b.Code)
	}
	return nil
}

func checkedAddInt64(a, b int64) (int64, error) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, ErrOverflow
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, ErrOverflow
	}
	return a + b, nil
}

func checkedSubInt64(a, b int64) (int64, error) {
	if b < 0 && a > math.MaxInt64+b {
		return 0, ErrOverflow
	}
	if b > 0 && a < math.MinInt64+b {
		return 0, ErrOverflow
	}
	return a - b, nil
}

func checkedMulInt64(a, b int64) (int64, error) {
	if a == 0 || b == 0 {
		return 0, nil
	}
	neg := (a < 0) != (b < 0)
	hi, lo := bits.Mul64(absUint64(a), absUint64(b))
	if hi != 0 {
		return 0, ErrOverflow
	}
	return signedFromMagnitude(neg, lo)
}

func absUint64(v int64) uint64 {
	if v >= 0 {
		return uint64(v)
	}
	// Avoids signed overflow when v == math.MinInt64.
	return uint64(-(v + 1)) + 1
}

func signedFromMagnitude(neg bool, mag uint64) (int64, error) {
	if neg {
		const maxNegMag uint64 = math.MaxInt64 + 1
		if mag > maxNegMag {
			return 0, ErrOverflow
		}
		if mag == maxNegMag {
			return math.MinInt64, nil
		}
		return -int64(mag), nil
	}
	if mag > math.MaxInt64 {
		return 0, ErrOverflow
	}
	return int64(mag), nil
}

func pow10Uint64(scale int) uint64 {
	var p uint64 = 1
	for range scale {
		p *= 10
	}
	return p
}

func formatWithCommas(n uint64) string {
	digits := strconv.FormatUint(n, 10)
	if len(digits) <= 3 {
		return digits
	}

	var b strings.Builder
	rem := len(digits) % 3
	if rem == 0 {
		rem = 3
	}
	b.Grow(len(digits) + (len(digits)-1)/3)
	b.WriteString(digits[:rem])
	for i := rem; i < len(digits); i += 3 {
		b.WriteByte(',')
		b.WriteString(digits[i : i+3])
	}
	return b.String()
}
