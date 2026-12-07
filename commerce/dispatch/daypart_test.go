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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/dispatch"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	require.NoError(t, err)
	return loc
}

func TestDaypart_Validate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		daypart dispatch.Daypart
		wantErr error
	}{
		{
			name: "valid daytime window",
			daypart: dispatch.Daypart{
				ID:          "breakfast",
				Name:        "Breakfast",
				Timezone:    "America/New_York",
				Weekdays:    []time.Weekday{time.Monday, time.Tuesday},
				StartMinute: 7 * 60,
				EndMinute:   11 * 60,
			},
		},
		{
			name: "valid all-day window with empty weekdays",
			daypart: dispatch.Daypart{
				ID:          "all-day",
				Name:        "All Day",
				Timezone:    "UTC",
				StartMinute: 0,
				EndMinute:   24 * 60,
			},
		},
		{
			name: "valid overnight window",
			daypart: dispatch.Daypart{
				ID:          "late-night",
				Name:        "Late Night",
				Timezone:    "America/Los_Angeles",
				Weekdays:    []time.Weekday{time.Friday, time.Saturday},
				StartMinute: 22 * 60,
				EndMinute:   2 * 60,
			},
		},
		{
			name: "empty timezone rejected",
			daypart: dispatch.Daypart{
				ID:          "bad-tz",
				Timezone:    "",
				StartMinute: 420,
				EndMinute:   660,
			},
			wantErr: dispatch.ErrInvalidTimezone,
		},
		{
			name: "unknown timezone rejected",
			daypart: dispatch.Daypart{
				ID:          "bad-tz",
				Timezone:    "Mars/Phobos",
				StartMinute: 420,
				EndMinute:   660,
			},
			wantErr: dispatch.ErrInvalidTimezone,
		},
		{
			name: "invalid weekday rejected",
			daypart: dispatch.Daypart{
				ID:          "bad-wd",
				Timezone:    "UTC",
				Weekdays:    []time.Weekday{time.Weekday(7)},
				StartMinute: 420,
				EndMinute:   660,
			},
			wantErr: dispatch.ErrInvalidDaypart,
		},
		{
			name: "negative start minute rejected",
			daypart: dispatch.Daypart{
				ID:          "neg-start",
				Timezone:    "UTC",
				StartMinute: -1,
				EndMinute:   600,
			},
			wantErr: dispatch.ErrInvalidDaypart,
		},
		{
			name: "start minute 1440 rejected",
			daypart: dispatch.Daypart{
				ID:          "start-1440",
				Timezone:    "UTC",
				StartMinute: 1440,
				EndMinute:   1440,
			},
			wantErr: dispatch.ErrInvalidDaypart,
		},
		{
			name: "end minute above 1440 rejected",
			daypart: dispatch.Daypart{
				ID:          "end-1441",
				Timezone:    "UTC",
				StartMinute: 600,
				EndMinute:   1441,
			},
			wantErr: dispatch.ErrInvalidDaypart,
		},
		{
			name: "zero-width window rejected",
			daypart: dispatch.Daypart{
				ID:          "zero-width",
				Timezone:    "UTC",
				StartMinute: 600,
				EndMinute:   600,
			},
			wantErr: dispatch.ErrInvalidDaypart,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.daypart.Validate()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestDaypart_IsOvernight(t *testing.T) {
	t.Parallel()

	assert.False(t, dispatch.Daypart{StartMinute: 7 * 60, EndMinute: 11 * 60}.IsOvernight())
	assert.False(t, dispatch.Daypart{StartMinute: 0, EndMinute: 24 * 60}.IsOvernight())
	assert.False(t, dispatch.Daypart{StartMinute: 22 * 60, EndMinute: 0}.IsOvernight())
	assert.True(t, dispatch.Daypart{StartMinute: 22 * 60, EndMinute: 2 * 60}.IsOvernight())
}

func TestDaypart_IsActiveAt_DaytimeAndAllDay(t *testing.T) {
	t.Parallel()

	ny := mustLoc(t, "America/New_York")

	breakfast := dispatch.Daypart{
		ID:          "breakfast",
		Name:        "Weekday Breakfast",
		Timezone:    "America/New_York",
		Weekdays:    []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday},
		StartMinute: 7 * 60,  // 07:00
		EndMinute:   11 * 60, // 11:00
	}

	allDay := dispatch.Daypart{
		ID:          "all-day",
		Name:        "All Day",
		Timezone:    "America/New_York",
		StartMinute: 0,
		EndMinute:   24 * 60,
	}

	tests := []struct {
		name    string
		daypart dispatch.Daypart
		at      time.Time
		want    bool
	}{
		{
			name:    "one second before breakfast opens",
			daypart: breakfast,
			at:      time.Date(2026, 5, 4, 6, 59, 59, 0, ny), // Monday
			want:    false,
		},
		{
			name:    "exact breakfast opening minute inclusive",
			daypart: breakfast,
			at:      time.Date(2026, 5, 4, 7, 0, 0, 0, ny), // Monday
			want:    true,
		},
		{
			name:    "last second of breakfast window inclusive",
			daypart: breakfast,
			at:      time.Date(2026, 5, 4, 10, 59, 59, 999_999_999, ny), // Monday
			want:    true,
		},
		{
			name:    "exact breakfast closing minute exclusive",
			daypart: breakfast,
			at:      time.Date(2026, 5, 4, 11, 0, 0, 0, ny), // Monday
			want:    false,
		},
		{
			name:    "same clock time in UTC converted to NY timezone",
			daypart: breakfast,
			at:      time.Date(2026, 5, 4, 12, 30, 0, 0, time.UTC), // 08:30 EDT Monday
			want:    true,
		},
		{
			name:    "weekend excluded from weekday breakfast",
			daypart: breakfast,
			at:      time.Date(2026, 5, 9, 8, 30, 0, 0, ny), // Saturday
			want:    false,
		},
		{
			name:    "all-day active at midnight",
			daypart: allDay,
			at:      time.Date(2026, 5, 9, 0, 0, 0, 0, ny),
			want:    true,
		},
		{
			name:    "all-day active at 23:59:59",
			daypart: allDay,
			at:      time.Date(2026, 5, 9, 23, 59, 59, 0, ny),
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.daypart.IsActiveAt(tt.at)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDaypart_IsActiveAt_Overnight(t *testing.T) {
	t.Parallel()

	ny := mustLoc(t, "America/New_York")

	// Late night menu: Friday & Saturday 22:00–02:00 local time.
	// Active Fri 22:00 -> Sat 02:00 and Sat 22:00 -> Sun 02:00.
	lateNight := dispatch.Daypart{
		ID:          "late-night",
		Name:        "Weekend Late Night",
		Timezone:    "America/New_York",
		Weekdays:    []time.Weekday{time.Friday, time.Saturday},
		StartMinute: 22 * 60, // 22:00
		EndMinute:   2 * 60,  // 02:00
	}

	tests := []struct {
		name string
		at   time.Time
		want bool
	}{
		{
			name: "Friday 21:59 before open",
			at:   time.Date(2026, 5, 8, 21, 59, 59, 0, ny),
			want: false,
		},
		{
			name: "Friday 22:00 exact open",
			at:   time.Date(2026, 5, 8, 22, 0, 0, 0, ny),
			want: true,
		},
		{
			name: "Saturday 00:00 midnight continuation of Friday shift",
			at:   time.Date(2026, 5, 9, 0, 0, 0, 0, ny),
			want: true,
		},
		{
			name: "Saturday 01:59:59 still active from Friday shift",
			at:   time.Date(2026, 5, 9, 1, 59, 59, 0, ny),
			want: true,
		},
		{
			name: "Saturday 02:00 exact close",
			at:   time.Date(2026, 5, 9, 2, 0, 0, 0, ny),
			want: false,
		},
		{
			name: "Sunday 01:30 continuation of Saturday shift",
			at:   time.Date(2026, 5, 10, 1, 30, 0, 0, ny),
			want: true,
		},
		{
			name: "Sunday 02:00 exact close of Saturday shift",
			at:   time.Date(2026, 5, 10, 2, 0, 0, 0, ny),
			want: false,
		},
		{
			name: "Sunday 22:30 not active because Sunday is not in weekdays",
			at:   time.Date(2026, 5, 10, 22, 30, 0, 0, ny),
			want: false,
		},
		{
			name: "Monday 01:00 not active because Sunday is not in weekdays",
			at:   time.Date(2026, 5, 11, 1, 0, 0, 0, ny),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := lateNight.IsActiveAt(tt.at)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDaypart_IsActiveAt_DSTTransitions(t *testing.T) {
	t.Parallel()

	// America/New_York 2026 DST transitions:
	//   - Spring forward: Sunday 2026-03-08, 01:59:59 EST (06:59:59Z) -> 03:00:00 EDT (07:00:00Z)
	//   - Fall back:      Sunday 2026-11-01, 01:59:59 EDT (05:59:59Z) -> 01:00:00 EST (06:00:00Z)
	satLateNight := dispatch.Daypart{
		ID:          "sat-late",
		Name:        "Saturday Late Night",
		Timezone:    "America/New_York",
		Weekdays:    []time.Weekday{time.Saturday},
		StartMinute: 22 * 60, // 22:00
		EndMinute:   2 * 60,  // 02:00
	}

	satExtendedNight := dispatch.Daypart{
		ID:          "sat-extended",
		Name:        "Saturday Extended Night",
		Timezone:    "America/New_York",
		Weekdays:    []time.Weekday{time.Saturday},
		StartMinute: 22 * 60,      // 22:00
		EndMinute:   3*60 + 30,    // 03:30
	}

	sunEarly := dispatch.Daypart{
		ID:          "sun-early",
		Name:        "Sunday Early Prep",
		Timezone:    "America/New_York",
		Weekdays:    []time.Weekday{time.Sunday},
		StartMinute: 1 * 60, // 01:00
		EndMinute:   4 * 60, // 04:00
	}

	tests := []struct {
		name    string
		daypart dispatch.Daypart
		utcAt   time.Time
		want    bool
	}{
		// Spring forward: 2026-03-08 (23h day)
		{
			name:    "spring-forward overnight 22:00-02:00 active at 01:59:59 EST",
			daypart: satLateNight,
			utcAt:   time.Date(2026, 3, 8, 6, 59, 59, 0, time.UTC), // Sun 01:59:59 EST
			want:    true,
		},
		{
			name:    "spring-forward overnight 22:00-02:00 ends at 03:00:00 EDT jump",
			daypart: satLateNight,
			utcAt:   time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), // Sun 03:00:00 EDT
			want:    false,
		},
		{
			name:    "spring-forward overnight 22:00-03:30 stays active across 02:00 gap at 03:00 EDT",
			daypart: satExtendedNight,
			utcAt:   time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), // Sun 03:00:00 EDT
			want:    true,
		},
		{
			name:    "spring-forward overnight 22:00-03:30 closes at 03:30 EDT",
			daypart: satExtendedNight,
			utcAt:   time.Date(2026, 3, 8, 7, 30, 0, 0, time.UTC), // Sun 03:30:00 EDT
			want:    false,
		},
		{
			name:    "spring-forward daytime 01:00-04:00 active before gap at 01:30 EST",
			daypart: sunEarly,
			utcAt:   time.Date(2026, 3, 8, 6, 30, 0, 0, time.UTC), // Sun 01:30:00 EST
			want:    true,
		},
		{
			name:    "spring-forward daytime 01:00-04:00 active immediately after gap at 03:00 EDT",
			daypart: sunEarly,
			utcAt:   time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC), // Sun 03:00:00 EDT
			want:    true,
		},
		{
			name:    "spring-forward daytime 01:00-04:00 closes at 04:00 EDT",
			daypart: sunEarly,
			utcAt:   time.Date(2026, 3, 8, 8, 0, 0, 0, time.UTC), // Sun 04:00:00 EDT
			want:    false,
		},

		// Fall back: 2026-11-01 (25h day)
		{
			name:    "fall-back overnight 22:00-02:00 active during first 01:30 EDT",
			daypart: satLateNight,
			utcAt:   time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC), // Sun 01:30:00 EDT (-04:00)
			want:    true,
		},
		{
			name:    "fall-back overnight 22:00-02:00 active during repeated 01:30 EST",
			daypart: satLateNight,
			utcAt:   time.Date(2026, 11, 1, 6, 30, 0, 0, time.UTC), // Sun 01:30:00 EST (-05:00)
			want:    true,
		},
		{
			name:    "fall-back overnight 22:00-02:00 closes at 02:00 EST",
			daypart: satLateNight,
			utcAt:   time.Date(2026, 11, 1, 7, 0, 0, 0, time.UTC), // Sun 02:00:00 EST (-05:00)
			want:    false,
		},
		{
			name:    "fall-back daytime 01:00-04:00 active during first 01:00 EDT",
			daypart: sunEarly,
			utcAt:   time.Date(2026, 11, 1, 5, 0, 0, 0, time.UTC), // Sun 01:00:00 EDT
			want:    true,
		},
		{
			name:    "fall-back daytime 01:00-04:00 active during repeated 01:00 EST",
			daypart: sunEarly,
			utcAt:   time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC), // Sun 01:00:00 EST
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.daypart.IsActiveAt(tt.utcAt)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDaypart_IsActiveAt_Errors(t *testing.T) {
	t.Parallel()

	dp := dispatch.Daypart{
		ID:          "lunch",
		Timezone:    "America/New_York",
		StartMinute: 11 * 60,
		EndMinute:   15 * 60,
	}
	_, err := dp.IsActiveAt(time.Time{})
	require.ErrorIs(t, err, dispatch.ErrInvalidInput)

	badTZ := dispatch.Daypart{
		ID:          "bad",
		Timezone:    "Not/A_Zone",
		StartMinute: 11 * 60,
		EndMinute:   15 * 60,
	}
	_, err = badTZ.IsActiveAt(time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC))
	require.ErrorIs(t, err, dispatch.ErrInvalidTimezone)
}
