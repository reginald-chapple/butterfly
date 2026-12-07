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

// Package dispatch provides pure-Go restaurant and local-delivery primitives
// for Butterfly commerce starters: menu daypart availability windows, modifier
// group validation and pricing, geofenced delivery zones, kitchen load
// throttling, tipping math, and mode-aware KDS ticket transitions.
package dispatch

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const minutesPerDay = 24 * 60

// Sentinel errors returned by dispatch validation and evaluation helpers.
var (
	// ErrInvalidInput indicates a missing or out-of-range dispatch parameter.
	ErrInvalidInput = errors.New("dispatch: invalid input")

	// ErrInvalidTimezone indicates a supplied IANA timezone name is empty or unknown.
	ErrInvalidTimezone = errors.New("dispatch: invalid timezone")

	// ErrInvalidDaypart indicates a Daypart definition has invalid weekdays or minute bounds.
	ErrInvalidDaypart = errors.New("dispatch: invalid daypart")
)

// Daypart models a recurring menu availability window (e.g., Breakfast
// 07:00–11:00, All-Day 00:00–24:00, or Late Night 22:00–02:00) evaluated in an
// IANA timezone.
//
// StartMinute and EndMinute are minutes since local midnight:
//   - Daytime / all-day window: 0 <= StartMinute < EndMinute <= 1440, active on
//     matched Weekdays during [StartMinute, EndMinute).
//   - Overnight window: 0 <= StartMinute < 1440 and 0 <= EndMinute < StartMinute,
//     active on matched Weekdays from [StartMinute, 1440) and on the following
//     local calendar day during [0, EndMinute).
//
// If Weekdays is empty, the daypart applies to every day of the week.
type Daypart struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Timezone    string         `json:"timezone"`
	Weekdays    []time.Weekday `json:"weekdays"`
	StartMinute int            `json:"start_minute"`
	EndMinute   int            `json:"end_minute"`
}

// Validate checks that d has a valid IANA timezone, valid weekdays, and
// well-formed minute bounds.
func (d Daypart) Validate() error {
	_, err := d.loadLocationAndValidate()
	return err
}

// IsOvernight reports whether d spans past local midnight into the next
// calendar day (StartMinute > EndMinute && EndMinute > 0).
func (d Daypart) IsOvernight() bool {
	return d.StartMinute > d.EndMinute && d.EndMinute > 0
}

// IsActiveAt reports whether d is active at instant t when evaluated in d's
// IANA timezone, handling daytime windows, overnight windows, and spring-forward
// or fall-back DST transitions cleanly.
func (d Daypart) IsActiveAt(t time.Time) (bool, error) {
	if t.IsZero() {
		return false, fmt.Errorf("%w: timestamp is required", ErrInvalidInput)
	}
	loc, err := d.loadLocationAndValidate()
	if err != nil {
		return false, err
	}

	local := t.In(loc)
	minuteOfDay := local.Hour()*60 + local.Minute()
	today := local.Weekday()

	if d.StartMinute < d.EndMinute {
		// Normal daytime or all-day window [StartMinute, EndMinute).
		if !d.matchesWeekday(today) {
			return false, nil
		}
		return minuteOfDay >= d.StartMinute && minuteOfDay < d.EndMinute, nil
	}

	// Overnight window: [StartMinute, 1440) on a matched weekday, plus
	// [0, EndMinute) on the immediately following local calendar day.
	if minuteOfDay >= d.StartMinute && d.matchesWeekday(today) {
		return true, nil
	}
	if minuteOfDay < d.EndMinute {
		// Computing the previous weekday via modulo arithmetic avoids 24h
		// subtraction pitfalls around 23h/25h DST transition days.
		prevWeekday := (today + 6) % 7
		if d.matchesWeekday(prevWeekday) {
			return true, nil
		}
	}
	return false, nil
}

func (d Daypart) loadLocationAndValidate() (*time.Location, error) {
	tz := strings.TrimSpace(d.Timezone)
	if tz == "" {
		return nil, fmt.Errorf("%w: timezone is required", ErrInvalidTimezone)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %v", ErrInvalidTimezone, tz, err)
	}
	for _, wd := range d.Weekdays {
		if wd < time.Sunday || wd > time.Saturday {
			return nil, fmt.Errorf("%w: invalid weekday %d", ErrInvalidDaypart, wd)
		}
	}
	if d.StartMinute < 0 || d.StartMinute >= minutesPerDay {
		return nil, fmt.Errorf("%w: start_minute %d out of range [0, 1439]", ErrInvalidDaypart, d.StartMinute)
	}
	if d.EndMinute < 0 || d.EndMinute > minutesPerDay {
		return nil, fmt.Errorf("%w: end_minute %d out of range [0, 1440]", ErrInvalidDaypart, d.EndMinute)
	}
	if d.StartMinute == d.EndMinute {
		return nil, fmt.Errorf("%w: start_minute and end_minute must differ (got %d)", ErrInvalidDaypart, d.StartMinute)
	}
	return loc, nil
}

func (d Daypart) matchesWeekday(wd time.Weekday) bool {
	if len(d.Weekdays) == 0 {
		return true
	}
	for _, allowed := range d.Weekdays {
		if allowed == wd {
			return true
		}
	}
	return false
}
