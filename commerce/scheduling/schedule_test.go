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

package scheduling_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/money"
	"butterfly/commerce/scheduling"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	require.NoError(t, err)
	return loc
}

func TestGenerateSlots_Validation(t *testing.T) {
	t.Parallel()

	baseFrom := time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
	baseTo := baseFrom.Add(24 * time.Hour)

	tests := []struct {
		name      string
		req       scheduling.SlotRequest
		rules     []scheduling.WeeklyRule
		overrides []scheduling.DateOverride
		busy      []scheduling.Interval
		wantErr   error
	}{
		{
			name: "empty timezone",
			req: scheduling.SlotRequest{
				ProviderID: "prov-1",
				Timezone:   "",
				From:       baseFrom,
				To:         baseTo,
				Duration:   30 * time.Minute,
			},
			wantErr: scheduling.ErrInvalidTimezone,
		},
		{
			name: "invalid timezone",
			req: scheduling.SlotRequest{
				ProviderID: "prov-1",
				Timezone:   "Mars/Olympus_Mons",
				From:       baseFrom,
				To:         baseTo,
				Duration:   30 * time.Minute,
			},
			wantErr: scheduling.ErrInvalidTimezone,
		},
		{
			name: "from after to",
			req: scheduling.SlotRequest{
				ProviderID: "prov-1",
				Timezone:   "America/New_York",
				From:       baseTo,
				To:         baseFrom,
				Duration:   30 * time.Minute,
			},
			wantErr: scheduling.ErrInvalidInput,
		},
		{
			name: "non-positive duration",
			req: scheduling.SlotRequest{
				ProviderID: "prov-1",
				Timezone:   "America/New_York",
				From:       baseFrom,
				To:         baseTo,
				Duration:   0,
			},
			wantErr: scheduling.ErrInvalidInput,
		},
		{
			name: "negative buffer",
			req: scheduling.SlotRequest{
				ProviderID:   "prov-1",
				Timezone:     "America/New_York",
				From:         baseFrom,
				To:           baseTo,
				Duration:     30 * time.Minute,
				BufferBefore: -5 * time.Minute,
			},
			wantErr: scheduling.ErrInvalidInput,
		},
		{
			name: "invalid weekly rule bounds",
			req: scheduling.SlotRequest{
				ProviderID: "prov-1",
				Timezone:   "UTC",
				From:       baseFrom,
				To:         baseTo,
				Duration:   30 * time.Minute,
			},
			rules:   []scheduling.WeeklyRule{{Weekday: time.Monday, StartMinute: 600, EndMinute: 540}},
			wantErr: scheduling.ErrInvalidInput,
		},
		{
			name: "invalid override date",
			req: scheduling.SlotRequest{
				ProviderID: "prov-1",
				Timezone:   "UTC",
				From:       baseFrom,
				To:         baseTo,
				Duration:   30 * time.Minute,
			},
			overrides: []scheduling.DateOverride{{Date: "05/04/2026", Available: false}},
			wantErr:   scheduling.ErrInvalidInput,
		},
		{
			name: "invalid busy interval",
			req: scheduling.SlotRequest{
				ProviderID: "prov-1",
				Timezone:   "UTC",
				From:       baseFrom,
				To:         baseTo,
				Duration:   30 * time.Minute,
			},
			busy:    []scheduling.Interval{{Start: baseTo, End: baseFrom}},
			wantErr: scheduling.ErrInvalidInput,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := scheduling.GenerateSlots(tt.req, tt.rules, tt.overrides, tt.busy)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestGenerateSlots_DSTTransitions(t *testing.T) {
	t.Parallel()

	ny := mustLoc(t, "America/New_York")

	t.Run("spring forward 23h day skips missing 02:00 hour cleanly", func(t *testing.T) {
		t.Parallel()
		// Sunday 2026-03-08 in America/New_York: 01:59:59 EST (-05:00) -> 03:00:00 EDT (-04:00).
		// Window 01:00..05:00 local has exactly 3 real hours:
		//   06:00Z..07:00Z (01:00 EST -> 03:00 EDT)
		//   07:00Z..08:00Z (03:00 EDT -> 04:00 EDT)
		//   08:00Z..09:00Z (04:00 EDT -> 05:00 EDT)
		from := time.Date(2026, 3, 8, 0, 0, 0, 0, ny)
		to := time.Date(2026, 3, 9, 0, 0, 0, 0, ny)

		slots, err := scheduling.GenerateSlots(
			scheduling.SlotRequest{
				ProviderID: "prov-dst",
				Timezone:   "America/New_York",
				From:       from,
				To:         to,
				Duration:   time.Hour,
				Step:       time.Hour,
				Now:        from.Add(-24 * time.Hour),
			},
			[]scheduling.WeeklyRule{
				{Weekday: time.Sunday, StartMinute: 60, EndMinute: 300}, // 01:00..05:00
			},
			nil,
			nil,
		)
		require.NoError(t, err)
		require.Len(t, slots, 3)

		assert.Equal(t, time.Date(2026, 3, 8, 6, 0, 0, 0, time.UTC), slots[0].Start)
		assert.Equal(t, time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), slots[0].End)
		assert.Equal(t, "2026-03-08T01:00:00-05:00", slots[0].LocalStart)

		assert.Equal(t, time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), slots[1].Start)
		assert.Equal(t, "2026-03-08T03:00:00-04:00", slots[1].LocalStart)

		assert.Equal(t, time.Date(2026, 3, 8, 8, 0, 0, 0, time.UTC), slots[2].Start)
		assert.Equal(t, "2026-03-08T04:00:00-04:00", slots[2].LocalStart)
	})

	t.Run("fall back 25h day produces distinct UTC slots across repeated 01:00 hour", func(t *testing.T) {
		t.Parallel()
		// Sunday 2026-11-01 in America/New_York: 01:59:59 EDT (-04:00) -> 01:00:00 EST (-05:00).
		// Window 00:00..04:00 local has 5 real hours:
		//   04:00Z (00:00 EDT), 05:00Z (01:00 EDT), 06:00Z (01:00 EST), 07:00Z (02:00 EST), 08:00Z (03:00 EST)
		from := time.Date(2026, 11, 1, 0, 0, 0, 0, ny)
		to := time.Date(2026, 11, 2, 0, 0, 0, 0, ny)

		slots, err := scheduling.GenerateSlots(
			scheduling.SlotRequest{
				ProviderID: "prov-dst",
				Timezone:   "America/New_York",
				From:       from,
				To:         to,
				Duration:   time.Hour,
				Step:       time.Hour,
				Now:        from.Add(-24 * time.Hour),
			},
			[]scheduling.WeeklyRule{
				{Weekday: time.Sunday, StartMinute: 0, EndMinute: 240}, // 00:00..04:00
			},
			nil,
			nil,
		)
		require.NoError(t, err)
		require.Len(t, slots, 5)

		for i := range slots {
			assert.Equal(t, time.Hour, slots[i].End.Sub(slots[i].Start))
			if i > 0 {
				assert.True(t, slots[i].Start.After(slots[i-1].Start), "slots must be strictly monotonic in UTC")
			}
		}
		assert.Equal(t, "2026-11-01T01:00:00-04:00", slots[1].LocalStart)
		assert.Equal(t, "2026-11-01T01:00:00-05:00", slots[2].LocalStart)
	})
}

func TestGenerateSlots_BuffersOverridesLeadTimeAndMultiDay(t *testing.T) {
	t.Parallel()

	t.Run("buffers exclude adjacent overlapping slots", func(t *testing.T) {
		t.Parallel()
		// Monday 2026-05-04 in UTC, working 09:00..12:00, 30m duration, 30m step,
		// 15m prep buffer before, 15m cleanup buffer after.
		// Busy interval is [10:00, 10:30).
		// Candidate effective windows:
		//   09:00..09:30 -> eff [08:45, 09:45) -> OK
		//   09:30..10:00 -> eff [09:15, 10:15) -> overlaps [10:00, 10:30) -> BLOCKED
		//   10:00..10:30 -> eff [09:45, 10:45) -> overlaps -> BLOCKED
		//   10:30..11:00 -> eff [10:15, 11:15) -> overlaps [10:00, 10:30) -> BLOCKED
		//   11:00..11:30 -> eff [10:45, 11:45) -> OK
		//   11:30..12:00 -> eff [11:15, 12:15) -> OK
		day := time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
		slots, err := scheduling.GenerateSlots(
			scheduling.SlotRequest{
				ProviderID:   "prov-1",
				Timezone:     "UTC",
				From:         day,
				To:           day.Add(24 * time.Hour),
				Duration:     30 * time.Minute,
				Step:         30 * time.Minute,
				BufferBefore: 15 * time.Minute,
				BufferAfter:  15 * time.Minute,
				Now:          day.Add(-24 * time.Hour),
			},
			[]scheduling.WeeklyRule{
				{Weekday: time.Monday, StartMinute: 9 * 60, EndMinute: 12 * 60},
			},
			nil,
			[]scheduling.Interval{
				{
					Start: time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC),
					End:   time.Date(2026, 5, 4, 10, 30, 0, 0, time.UTC),
				},
			},
		)
		require.NoError(t, err)
		require.Len(t, slots, 3)
		assert.Equal(t, time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC), slots[0].Start)
		assert.Equal(t, time.Date(2026, 5, 4, 11, 0, 0, 0, time.UTC), slots[1].Start)
		assert.Equal(t, time.Date(2026, 5, 4, 11, 30, 0, 0, time.UTC), slots[2].Start)
	})

	t.Run("multi-day window with blackout override, custom hours override, and lead time", func(t *testing.T) {
		t.Parallel()
		// Mon 2026-05-04 .. Wed 2026-05-06 (3 days) in UTC.
		// Weekly: Mon/Tue/Wed 09:00..11:00.
		// Overrides:
		//   - Tue 2026-05-05: full blackout (Available: false)
		//   - Wed 2026-05-06: custom hours 14:00..16:00 (Available: true)
		// Now: Mon 08:30, MinLeadTime: 1h -> earliest slot is Mon 09:30 -> Mon 10:00..11:00 only!
		from := time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC)
		to := time.Date(2026, 5, 7, 0, 0, 0, 0, time.UTC)

		slots, err := scheduling.GenerateSlots(
			scheduling.SlotRequest{
				ProviderID:  "prov-1",
				Timezone:    "UTC",
				From:        from,
				To:          to,
				Duration:    time.Hour,
				Step:        time.Hour,
				MinLeadTime: time.Hour,
				Now:         time.Date(2026, 5, 4, 8, 30, 0, 0, time.UTC),
			},
			[]scheduling.WeeklyRule{
				{Weekday: time.Monday, StartMinute: 9 * 60, EndMinute: 11 * 60},
				{Weekday: time.Tuesday, StartMinute: 9 * 60, EndMinute: 11 * 60},
				{Weekday: time.Wednesday, StartMinute: 9 * 60, EndMinute: 11 * 60},
			},
			[]scheduling.DateOverride{
				{Date: "2026-05-05", Available: false},
				{Date: "2026-05-06", Available: true, StartMinute: 14 * 60, EndMinute: 16 * 60},
			},
			nil,
		)
		require.NoError(t, err)
		require.Len(t, slots, 3)

		// Mon 09:00 skipped by MinLeadTime; Mon 10:00 kept.
		assert.Equal(t, time.Date(2026, 5, 4, 10, 0, 0, 0, time.UTC), slots[0].Start)
		// Tue completely blacked out.
		// Wed uses custom 14:00..16:00 override (14:00 and 15:00).
		assert.Equal(t, time.Date(2026, 5, 6, 14, 0, 0, 0, time.UTC), slots[1].Start)
		assert.Equal(t, time.Date(2026, 5, 6, 15, 0, 0, 0, time.UTC), slots[2].Start)
	})
}

func TestCancellationPolicy(t *testing.T) {
	t.Parallel()

	policy := scheduling.CancellationPolicy{
		FreeCancelBefore:      24 * time.Hour,
		LateFeeBps:            5000, // 50%
		AllowRescheduleBefore: 12 * time.Hour,
	}

	apptStart := time.Date(2026, 6, 10, 15, 0, 0, 0, time.UTC)
	paid := money.MustNew(8501, money.USD) // odd cent to verify zero rounding drift

	// Free cancel at exact 24h boundary.
	qFree, err := policy.EvaluateCancellation(paid, apptStart, apptStart.Add(-24*time.Hour))
	require.NoError(t, err)
	assert.False(t, qFree.IsLate)
	assert.Equal(t, int64(0), qFree.Fee.Amount)
	assert.Equal(t, int64(8501), qFree.Refund.Amount)

	// Late cancel inside 24h window: 50% of 8501 -> 4251 fee + 4250 refund == 8501.
	qLate, err := policy.EvaluateCancellation(paid, apptStart, apptStart.Add(-6*time.Hour))
	require.NoError(t, err)
	assert.True(t, qLate.IsLate)
	assert.Equal(t, int64(4251), qLate.Fee.Amount)
	assert.Equal(t, int64(4250), qLate.Refund.Amount)

	sum, err := qLate.Fee.Add(qLate.Refund)
	require.NoError(t, err)
	assert.True(t, sum.Equal(paid))

	// Reschedule cutoff check.
	assert.True(t, policy.CanReschedule(apptStart, apptStart.Add(-12*time.Hour)))
	assert.False(t, policy.CanReschedule(apptStart, apptStart.Add(-11*time.Hour)))

	// Invalid policies rejected.
	bad := scheduling.CancellationPolicy{LateFeeBps: 10001}
	_, err = bad.EvaluateCancellation(paid, apptStart, apptStart.Add(-time.Hour))
	require.ErrorIs(t, err, scheduling.ErrInvalidPolicy)
}
