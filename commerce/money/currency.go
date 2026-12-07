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

// Package money provides exact integer minor-unit monetary arithmetic,
// ISO-4217 currency validation, penny-exact allocation, human-readable
// formatting, and strict JSON serialization for Butterfly commerce starters.
package money

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

const (
	// MaxScale is the maximum supported number of decimal minor-unit places
	// for a currency (covers all ISO-4217 0/2/3/4-decimal currencies plus
	// custom micro-unit currencies without risking int64 scale overflow).
	MaxScale = 6

	minCurrencyCodeLen = 3
	maxCurrencyCodeLen = 8
)

// Sentinel errors returned by currency and money operations.
var (
	// ErrInvalidCurrency indicates a currency code is empty, unregistered,
	// malformed, or has an out-of-range minor-unit scale.
	ErrInvalidCurrency = errors.New("money: invalid currency")

	// ErrCurrencyMismatch indicates an operation attempted to combine or
	// compare amounts with different currencies.
	ErrCurrencyMismatch = errors.New("money: currency mismatch")

	// ErrOverflow indicates an integer arithmetic operation exceeded the
	// representable int64 minor-unit range.
	ErrOverflow = errors.New("money: arithmetic overflow")

	// ErrInvalidAllocation indicates Allocate was called with no ratios,
	// negative ratios, or a zero sum of ratios.
	ErrInvalidAllocation = errors.New("money: invalid allocation ratios")

	// ErrInvalidJSON indicates a JSON payload violated the strict Money or
	// Currency wire schema (missing fields, unknown fields, or mismatched types).
	ErrInvalidJSON = errors.New("money: invalid json")
)

// Currency describes an ISO-4217 (or custom registered) currency, including
// its canonical uppercase code, display symbol, and decimal minor-unit scale
// (e.g., 0 for JPY, 2 for USD, 3 for KWD).
type Currency struct {
	Code   string `json:"code"`
	Symbol string `json:"symbol"`
	Scale  int    `json:"scale"`
}

var (
	_ fmt.Stringer             = Currency{}
	_ json.Marshaler           = Currency{}
	_ json.Unmarshaler         = (*Currency)(nil)
	_ encoding.TextMarshaler   = Currency{}
	_ encoding.TextUnmarshaler = (*Currency)(nil)
)

// Built-in ISO-4217 currencies registered by default.
var (
	// 2-decimal currencies
	USD = Currency{Code: "USD", Symbol: "$", Scale: 2}
	EUR = Currency{Code: "EUR", Symbol: "€", Scale: 2}
	GBP = Currency{Code: "GBP", Symbol: "£", Scale: 2}
	CAD = Currency{Code: "CAD", Symbol: "CA$", Scale: 2}
	AUD = Currency{Code: "AUD", Symbol: "A$", Scale: 2}
	MXN = Currency{Code: "MXN", Symbol: "MX$", Scale: 2}
	BRL = Currency{Code: "BRL", Symbol: "R$", Scale: 2}
	INR = Currency{Code: "INR", Symbol: "₹", Scale: 2}
	CHF = Currency{Code: "CHF", Symbol: "CHF ", Scale: 2}
	CNY = Currency{Code: "CNY", Symbol: "¥", Scale: 2}
	NZD = Currency{Code: "NZD", Symbol: "NZ$", Scale: 2}
	SGD = Currency{Code: "SGD", Symbol: "S$", Scale: 2}
	HKD = Currency{Code: "HKD", Symbol: "HK$", Scale: 2}
	SEK = Currency{Code: "SEK", Symbol: "kr ", Scale: 2}
	NOK = Currency{Code: "NOK", Symbol: "kr ", Scale: 2}
	DKK = Currency{Code: "DKK", Symbol: "kr ", Scale: 2}
	ZAR = Currency{Code: "ZAR", Symbol: "R", Scale: 2}
	AED = Currency{Code: "AED", Symbol: "AED ", Scale: 2}
	SAR = Currency{Code: "SAR", Symbol: "SAR ", Scale: 2}

	// 0-decimal currencies
	JPY = Currency{Code: "JPY", Symbol: "¥", Scale: 0}
	KRW = Currency{Code: "KRW", Symbol: "₩", Scale: 0}
	VND = Currency{Code: "VND", Symbol: "₫", Scale: 0}
	CLP = Currency{Code: "CLP", Symbol: "CLP$", Scale: 0}

	// 3-decimal currencies
	KWD = Currency{Code: "KWD", Symbol: "KWD ", Scale: 3}
	BHD = Currency{Code: "BHD", Symbol: "BHD ", Scale: 3}
	OMR = Currency{Code: "OMR", Symbol: "OMR ", Scale: 3}
	JOD = Currency{Code: "JOD", Symbol: "JOD ", Scale: 3}
	TND = Currency{Code: "TND", Symbol: "TND ", Scale: 3}
)

type currencyRegistry struct {
	mu    sync.RWMutex
	items map[string]Currency
}

var defaultRegistry = newCurrencyRegistry(
	USD, EUR, GBP, CAD, AUD, MXN, BRL, INR, CHF, CNY,
	NZD, SGD, HKD, SEK, NOK, DKK, ZAR, AED, SAR,
	JPY, KRW, VND, CLP,
	KWD, BHD, OMR, JOD, TND,
)

func newCurrencyRegistry(builtins ...Currency) *currencyRegistry {
	items := make(map[string]Currency, len(builtins))
	for _, c := range builtins {
		items[c.Code] = c
	}
	return &currencyRegistry{items: items}
}

// ParseCurrency resolves an ISO-4217 or custom registered currency code
// (case-insensitive, without surrounding whitespace).
func ParseCurrency(code string) (Currency, error) {
	if !isValidRawCode(code) {
		return Currency{}, fmt.Errorf("%w: %q", ErrInvalidCurrency, code)
	}
	upper := strings.ToUpper(code)

	defaultRegistry.mu.RLock()
	cur, ok := defaultRegistry.items[upper]
	defaultRegistry.mu.RUnlock()

	if !ok {
		return Currency{}, fmt.Errorf("%w: unknown currency %q", ErrInvalidCurrency, code)
	}
	return cur, nil
}

// RegisterCurrency adds or updates a custom or regional currency in the global
// registry. Currency codes are normalized to uppercase ASCII letters (3–8
// characters) and scale must be in [0, MaxScale]. If Symbol is empty, it
// defaults to "<CODE> ".
func RegisterCurrency(c Currency) error {
	if !isValidRawCode(c.Code) {
		return fmt.Errorf("%w: invalid code %q", ErrInvalidCurrency, c.Code)
	}
	if c.Scale < 0 || c.Scale > MaxScale {
		return fmt.Errorf("%w: scale %d out of range [0,%d]", ErrInvalidCurrency, c.Scale, MaxScale)
	}

	c.Code = strings.ToUpper(c.Code)
	if c.Symbol == "" {
		c.Symbol = c.Code + " "
	}

	defaultRegistry.mu.Lock()
	defaultRegistry.items[c.Code] = c
	defaultRegistry.mu.Unlock()
	return nil
}

// String returns the currency's canonical uppercase code (implements fmt.Stringer).
func (c Currency) String() string {
	return c.Code
}

// IsZero reports whether the currency is the uninitialized zero value.
func (c Currency) IsZero() bool {
	return c.Code == ""
}

// IsValid reports whether the currency has a valid uppercase code and a
// minor-unit scale within [0, MaxScale].
func (c Currency) IsValid() bool {
	if !isValidCanonicalCode(c.Code) {
		return false
	}
	return c.Scale >= 0 && c.Scale <= MaxScale
}

// MarshalText encodes the currency as its canonical uppercase code.
func (c Currency) MarshalText() ([]byte, error) {
	if !c.IsValid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidCurrency, c.Code)
	}
	return []byte(c.Code), nil
}

// UnmarshalText parses a registered currency code into c.
func (c *Currency) UnmarshalText(text []byte) error {
	cur, err := ParseCurrency(string(text))
	if err != nil {
		return err
	}
	*c = cur
	return nil
}

// MarshalJSON encodes the currency as a JSON string (e.g., "USD").
func (c Currency) MarshalJSON() ([]byte, error) {
	if !c.IsValid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidCurrency, c.Code)
	}
	if registered, err := ParseCurrency(c.Code); err != nil || registered.Scale != c.Scale {
		return nil, fmt.Errorf("%w: unregistered or mismatched currency %q", ErrInvalidCurrency, c.Code)
	}
	return json.Marshal(c.Code)
}

// UnmarshalJSON strictly decodes a JSON string into a registered Currency,
// rejecting null, non-string types, and unknown currency codes.
func (c *Currency) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%w: currency must be a non-null string", ErrInvalidJSON)
	}
	if trimmed[0] != '"' {
		return fmt.Errorf("%w: currency must be a string", ErrInvalidJSON)
	}

	var code string
	if err := json.Unmarshal(trimmed, &code); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	cur, err := ParseCurrency(code)
	if err != nil {
		return err
	}
	*c = cur
	return nil
}

func isValidRawCode(code string) bool {
	if len(code) < minCurrencyCodeLen || len(code) > maxCurrencyCodeLen {
		return false
	}
	for i := range len(code) {
		ch := code[i]
		isUpper := ch >= 'A' && ch <= 'Z'
		isLower := ch >= 'a' && ch <= 'z'
		if !isUpper && !isLower {
			return false
		}
	}
	return true
}

func isValidCanonicalCode(code string) bool {
	if len(code) < minCurrencyCodeLen || len(code) > maxCurrencyCodeLen {
		return false
	}
	for i := range len(code) {
		if code[i] < 'A' || code[i] > 'Z' {
			return false
		}
	}
	return true
}
