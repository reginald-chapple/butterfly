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

// Package scheduling provides a reusable, timezone- and DST-safe appointment
// slot generator, cancellation/reschedule fee policies, and dialect-safe
// concurrent booking interval exclusion for SQLite WAL and PostgreSQL.
package scheduling

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	minutesPerDay = 24 * 60
	dateLayout    = "2006-01-02"
)

// Sentinel errors returned by scheduling functions and Store operations.
var (
	// ErrInvalidInput indicates a missing or out-of-range scheduling parameter.
	ErrInvalidInput = errors.New("scheduling: invalid input")

	// ErrInvalidTimezone indicates the supplied IANA timezone name is empty or unknown.
	ErrInvalidTimezone = errors.New("scheduling: invalid timezone")

	// ErrInvalidPolicy indicates a CancellationPolicy contains invalid thresholds or fees.
	ErrInvalidPolicy = errors.New("scheduling: invalid cancellation policy")

	// ErrSlotConflict indicates the requested booking interval (including buffers)
	// overlaps an existing active lock for the same provider.
	ErrSlotConflict = errors.New("scheduling: slot conflict")

	// ErrLockNotFound indicates no booking lock exists for the specified identifier.
	ErrLockNotFound = errors.New("scheduling: booking lock not found")
)

// WeeklyRule defines a recurring local working window for a single day of the
// week in the provider's IANA timezone. StartMinute and EndMinute are minutes
// since local midnight (0..1440), with EndMinute > StartMinute.
type WeeklyRule struct {
	Weekday     time.Weekday `json:"weekday"`
	StartMinute int          `json:"start_minute"`
	EndMinute   int          `json:"end_minute"`
}

// Validate checks that r has a valid weekday and minute bounds (0 <= Start < End <= 1440).
func (r WeeklyRule) Validate() error {
	if r.Weekday < time.Sunday || r.Weekday > time.Saturday {
		return fmt.Errorf("%w: invalid weekday %d", ErrInvalidInput, r.Weekday)
	}
	if r.StartMinute < 0 || r.StartMinute >= minutesPerDay {
		return fmt.Errorf("%w: start_minute %d out of range [0, 1439]", ErrInvalidInput, r.StartMinute)
	}
	if r.EndMinute <= r.StartMinute || r.EndMinute > minutesPerDay {
		return fmt.Errorf("%w: end_minute %d must be in (%d, 1440]", ErrInvalidInput, r.EndMinute, r.StartMinute)
	}
	return nil
}

// DateOverride overrides weekly availability rules for a specific local date
// ("YYYY-MM-DD" in the provider's IANA timezone).
//
//   - Available == false with StartMinute == 0 && EndMinute == 0 blacks out the
//     entire local date.
//   - Available == false with EndMinute > StartMinute blacks out that specific
//     local window on that date while keeping other availability intact.
//   - One or more Available == true entries for a date replace the weekly rules
//     for that date with the specified windows.
type DateOverride struct {
	Date        string `json:"date"`
	Available   bool   `json:"available"`
	StartMinute int    `json:"start_minute"`
	EndMinute   int    `json:"end_minute"`
}

// Validate checks that o has a valid YYYY-MM-DD date and consistent minute bounds.
func (o DateOverride) Validate() error {
	dateStr := strings.TrimSpace(o.Date)
	if _, err := time.Parse(dateLayout, dateStr); err != nil {
		return fmt.Errorf("%w: invalid override date %q (expected YYYY-MM-DD)", ErrInvalidInput, o.Date)
	}
	if !o.Available && o.StartMinute == 0 && o.EndMinute == 0 {
		return nil
	}
	if o.StartMinute < 0 || o.StartMinute >= minutesPerDay {
		return fmt.Errorf("%w: override start_minute %d out of range [0, 1439]", ErrInvalidInput, o.StartMinute)
	}
	if o.EndMinute <= o.StartMinute || o.EndMinute > minutesPerDay {
		return fmt.Errorf("%w: override end_minute %d must be in (%d, 1440]", ErrInvalidInput, o.EndMinute, o.StartMinute)
	}
	return nil
}

// Interval represents a half-open UTC time interval [Start, End).
type Interval struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// IsValid reports whether i has non-zero bounds with Start strictly before End.
func (i Interval) IsValid() bool {
	return !i.Start.IsZero() && !i.End.IsZero() && i.Start.Before(i.End)
}

// Overlaps reports whether half-open intervals [i.Start, i.End) and
// [other.Start, other.End) share a non-empty intersection.
func (i Interval) Overlaps(other Interval) bool {
	return i.Start.Before(other.End) && other.Start.Before(i.End)
}

// Expand returns [i.Start - before, i.End + after) in UTC.
func (i Interval) Expand(before, after time.Duration) Interval {
	return Interval{
		Start: i.Start.UTC().Add(-before),
		End:   i.End.UTC().Add(after),
	}
}

// SlotRequest configures deterministic, DST-safe slot generation.
type SlotRequest struct {
	ProviderID   string        `json:"provider_id"`
	Timezone     string        `json:"timezone"`
	From         time.Time     `json:"from"`
	To           time.Time     `json:"to"`
	Duration     time.Duration `json:"duration"`
	Step         time.Duration `json:"step"`
	BufferBefore time.Duration `json:"buffer_before"`
	BufferAfter  time.Duration `json:"buffer_after"`
	MinLeadTime  time.Duration `json:"min_lead_time"`
	// Now overrides the reference clock used to enforce MinLeadTime.
	// When zero, time.Now().UTC() is used.
	Now time.Time `json:"-"`
}

// Slot represents a single bookable appointment slot in UTC along with its
// RFC3339 representation in the provider's IANA timezone.
type Slot struct {
	ProviderID string    `json:"provider_id"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	LocalStart string    `json:"local_start"`
	LocalEnd   string    `json:"local_end"`
}

// GenerateSlots computes all bookable slots for req from recurring weekly rules,
// date overrides/blackouts, and busy intervals.
//
// Availability windows are evaluated in time.LoadLocation(req.Timezone) across
// spring-forward (23h) and fall-back (25h) DST transitions and materialized
// into exact UTC instants. Candidate slots whose effective window
// [slot.Start - BufferBefore, slot.End + BufferAfter) overlaps any busy
// interval (or partial blackout) are excluded, and slots starting before
// max(req.From, now + req.MinLeadTime) are omitted.
func GenerateSlots(
	req SlotRequest,
	rules []WeeklyRule,
	overrides []DateOverride,
	busy []Interval,
) ([]Slot, error) {
	loc, step, err := validateSlotRequest(req)
	if err != nil {
		return nil, err
	}

	rulesByWeekday := make(map[time.Weekday][]WeeklyRule, 7)
	for _, r := range rules {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		rulesByWeekday[r.Weekday] = append(rulesByWeekday[r.Weekday], r)
	}

	type dayOverrides struct {
		fullBlackout bool
		openWindows  []DateOverride
		blackouts    []DateOverride
	}
	overridesByDate := make(map[string]*dayOverrides)
	for _, o := range overrides {
		if err := o.Validate(); err != nil {
			return nil, err
		}
		key := strings.TrimSpace(o.Date)
		entry := overridesByDate[key]
		if entry == nil {
			entry = &dayOverrides{}
			overridesByDate[key] = entry
		}
		if !o.Available {
			if o.StartMinute == 0 && o.EndMinute == 0 {
				entry.fullBlackout = true
			} else {
				entry.blackouts = append(entry.blackouts, o)
			}
		} else {
			entry.openWindows = append(entry.openWindows, o)
		}
	}

	blocked := make([]Interval, 0, len(busy))
	for _, b := range busy {
		if !b.IsValid() {
			return nil, fmt.Errorf("%w: busy interval must have start < end", ErrInvalidInput)
		}
		blocked = append(blocked, Interval{
			Start: b.Start.UTC(),
			End:   b.End.UTC(),
		})
	}

	fromUTC := req.From.UTC()
	toUTC := req.To.UTC()
	nowUTC := req.Now.UTC()
	if req.Now.IsZero() {
		nowUTC = time.Now().UTC()
	}
	earliestStart := fromUTC
	if leadCutoff := nowUTC.Add(req.MinLeadTime); leadCutoff.After(earliestStart) {
		earliestStart = leadCutoff
	}

	// Iterate local calendar dates covering [fromLocal - 1 day, toLocal] so
	// windows crossing UTC midnight or DST offsets are never missed.
	fromLocal := fromUTC.In(loc)
	toLocal := toUTC.In(loc)
	startDate := time.Date(fromLocal.Year(), fromLocal.Month(), fromLocal.Day()-1, 0, 0, 0, 0, loc)
	endDate := time.Date(toLocal.Year(), toLocal.Month(), toLocal.Day(), 0, 0, 0, 0, loc)

	type minuteRange struct {
		startMin int
		endMin   int
	}

	var openIntervals []Interval
	for day := startDate; !day.After(endDate); day = time.Date(day.Year(), day.Month(), day.Day()+1, 0, 0, 0, 0, loc) {
		y, m, d := day.Date()
		dateKey := fmt.Sprintf("%04d-%02d-%02d", y, int(m), d)

		ov := overridesByDate[dateKey]
		if ov != nil && ov.fullBlackout {
			continue
		}

		var ranges []minuteRange
		if ov != nil && len(ov.openWindows) > 0 {
			for _, w := range ov.openWindows {
				ranges = append(ranges, minuteRange{startMin: w.StartMinute, endMin: w.EndMinute})
			}
		} else {
			for _, r := range rulesByWeekday[day.Weekday()] {
				ranges = append(ranges, minuteRange{startMin: r.StartMinute, endMin: r.EndMinute})
			}
		}
		if len(ranges) == 0 {
			continue
		}

		// Convert any partial-day blackout overrides for this date into blocked UTC intervals.
		if ov != nil && len(ov.blackouts) > 0 {
			for _, bo := range ov.blackouts {
				if iv, ok := materializeLocalWindow(y, m, d, bo.StartMinute, bo.EndMinute, loc); ok {
					blocked = append(blocked, iv)
				}
			}
		}

		for _, mr := range ranges {
			iv, ok := materializeLocalWindow(y, m, d, mr.startMin, mr.endMin, loc)
			if !ok {
				continue
			}
			// Clip open interval to [fromUTC, toUTC] while preserving rule origin
			// alignment for stepping.
			if !iv.End.After(fromUTC) || !iv.Start.Before(toUTC) {
				continue
			}
			openIntervals = append(openIntervals, iv)
		}
	}

	if len(openIntervals) == 0 {
		return []Slot{}, nil
	}

	openIntervals = mergeIntervals(openIntervals)
	blocked = mergeIntervals(blocked)

	slots := []Slot{}
	seenStarts := make(map[int64]struct{})
	providerID := strings.TrimSpace(req.ProviderID)

	for _, win := range openIntervals {
		// Step in exact UTC instants from the window start so spring-forward (23h)
		// and fall-back (25h) days never produce phantom or duplicate UTC slots.
		cur := win.Start
		if earliestStart.After(cur) {
			// Advance cur by whole multiples of step so slot grid stays aligned to win.Start.
			delta := earliestStart.Sub(cur)
			steps := delta / step
			if delta%step != 0 {
				steps++
			}
			cur = cur.Add(steps * step)
		}

		maxEnd := win.End
		if toUTC.Before(maxEnd) {
			maxEnd = toUTC
		}

		for !cur.Add(req.Duration).After(maxEnd) {
			slotStart := cur
			slotEnd := cur.Add(req.Duration)
			cur = cur.Add(step)

			if slotStart.Before(earliestStart) || slotEnd.After(toUTC) {
				continue
			}

			key := slotStart.UnixNano()
			if _, dup := seenStarts[key]; dup {
				continue
			}

			candidateEffective := Interval{Start: slotStart, End: slotEnd}.Expand(req.BufferBefore, req.BufferAfter)
			if overlapsAny(candidateEffective, blocked) {
				continue
			}

			seenStarts[key] = struct{}{}
			slots = append(slots, Slot{
				ProviderID: providerID,
				Start:      slotStart,
				End:        slotEnd,
				LocalStart: slotStart.In(loc).Format(time.RFC3339),
				LocalEnd:   slotEnd.In(loc).Format(time.RFC3339),
			})
		}
	}

	slices.SortFunc(slots, func(a, b Slot) int {
		return a.Start.Compare(b.Start)
	})
	return slots, nil
}

func validateSlotRequest(req SlotRequest) (*time.Location, time.Duration, error) {
	tz := strings.TrimSpace(req.Timezone)
	if tz == "" {
		return nil, 0, fmt.Errorf("%w: timezone is required", ErrInvalidTimezone)
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %q: %v", ErrInvalidTimezone, tz, err)
	}
	if req.From.IsZero() || req.To.IsZero() || !req.From.Before(req.To) {
		return nil, 0, fmt.Errorf("%w: from must be strictly before to", ErrInvalidInput)
	}
	if req.Duration <= 0 {
		return nil, 0, fmt.Errorf("%w: duration must be positive", ErrInvalidInput)
	}
	if req.Step < 0 {
		return nil, 0, fmt.Errorf("%w: step must be non-negative", ErrInvalidInput)
	}
	step := req.Step
	if step == 0 {
		step = req.Duration
	}
	if req.BufferBefore < 0 || req.BufferAfter < 0 {
		return nil, 0, fmt.Errorf("%w: buffers must be non-negative", ErrInvalidInput)
	}
	if req.MinLeadTime < 0 {
		return nil, 0, fmt.Errorf("%w: min_lead_time must be non-negative", ErrInvalidInput)
	}
	return loc, step, nil
}

func materializeLocalWindow(
	year int,
	month time.Month,
	day int,
	startMin int,
	endMin int,
	loc *time.Location,
) (Interval, bool) {
	startLocal := localMinuteTime(year, month, day, startMin, loc)
	endLocal := localMinuteTime(year, month, day, endMin, loc)
	startUTC := startLocal.UTC()
	endUTC := endLocal.UTC()
	if !startUTC.Before(endUTC) {
		return Interval{}, false
	}
	return Interval{Start: startUTC, End: endUTC}, true
}

func localMinuteTime(year int, month time.Month, day, minute int, loc *time.Location) time.Time {
	if minute == minutesPerDay {
		return time.Date(year, month, day+1, 0, 0, 0, 0, loc)
	}
	return time.Date(year, month, day, minute/60, minute%60, 0, 0, loc)
}

func mergeIntervals(in []Interval) []Interval {
	if len(in) <= 1 {
		return in
	}
	sorted := slices.Clone(in)
	slices.SortFunc(sorted, func(a, b Interval) int {
		if c := a.Start.Compare(b.Start); c != 0 {
			return c
		}
		return cmp.Compare(a.End.UnixNano(), b.End.UnixNano())
	})

	merged := make([]Interval, 0, len(sorted))
	cur := sorted[0]
	for _, iv := range sorted[1:] {
		if !iv.Start.After(cur.End) {
			if iv.End.After(cur.End) {
				cur.End = iv.End
			}
			continue
		}
		merged = append(merged, cur)
		cur = iv
	}
	merged = append(merged, cur)
	return merged
}

func overlapsAny(candidate Interval, sortedBlocked []Interval) bool {
	for _, b := range sortedBlocked {
		if !b.Start.Before(candidate.End) {
			return false
		}
		if candidate.Overlaps(b) {
			return true
		}
	}
	return false
}
