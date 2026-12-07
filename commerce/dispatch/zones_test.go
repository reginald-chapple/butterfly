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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/commerce/dispatch"
	"butterfly/commerce/money"
)

func TestPoint_Validate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		point   dispatch.Point
		wantErr bool
	}{
		{name: "valid SF coordinate", point: dispatch.Point{Lat: 37.7749, Lng: -122.4194}},
		{name: "valid poles and antimeridian", point: dispatch.Point{Lat: -90, Lng: 180}},
		{name: "lat above 90", point: dispatch.Point{Lat: 90.001, Lng: 0}, wantErr: true},
		{name: "lat below -90", point: dispatch.Point{Lat: -90.001, Lng: 0}, wantErr: true},
		{name: "lng above 180", point: dispatch.Point{Lat: 0, Lng: 180.001}, wantErr: true},
		{name: "lng below -180", point: dispatch.Point{Lat: 0, Lng: -180.001}, wantErr: true},
		{name: "NaN latitude", point: dispatch.Point{Lat: math.NaN(), Lng: 0}, wantErr: true},
		{name: "Inf longitude", point: dispatch.Point{Lat: 0, Lng: math.Inf(1)}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.point.Validate()
			if tt.wantErr {
				require.ErrorIs(t, err, dispatch.ErrInvalidCoordinate)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestDeliveryZone_Validate(t *testing.T) {
	t.Parallel()

	validSquare := []dispatch.Point{
		{Lat: 37.77, Lng: -122.43},
		{Lat: 37.77, Lng: -122.41},
		{Lat: 37.79, Lng: -122.41},
		{Lat: 37.79, Lng: -122.43},
	}

	tests := []struct {
		name    string
		zone    dispatch.DeliveryZone
		wantErr error
	}{
		{
			name: "valid radius zone",
			zone: dispatch.DeliveryZone{
				ID:           "inner",
				Name:         "Inner Radius",
				Center:       dispatch.Point{Lat: 37.7749, Lng: -122.4194},
				RadiusMeters: 2500,
				DeliveryFee:  money.MustNew(399, money.USD),
				MinOrder:     money.MustNew(1500, money.USD),
				ExtraETA:     5 * time.Minute,
			},
		},
		{
			name: "valid polygon zone",
			zone: dispatch.DeliveryZone{
				ID:          "poly",
				Name:        "Downtown Polygon",
				Polygon:     validSquare,
				DeliveryFee: money.MustNew(599, money.USD),
				MinOrder:    money.MustNew(2500, money.USD),
			},
		},
		{
			name: "neither radius nor polygon rejected",
			zone: dispatch.DeliveryZone{
				ID: "empty",
			},
			wantErr: dispatch.ErrInvalidZone,
		},
		{
			name: "both radius and polygon rejected",
			zone: dispatch.DeliveryZone{
				ID:           "both",
				Center:       dispatch.Point{Lat: 37.78, Lng: -122.42},
				RadiusMeters: 1000,
				Polygon:      validSquare,
			},
			wantErr: dispatch.ErrInvalidZone,
		},
		{
			name: "negative radius rejected",
			zone: dispatch.DeliveryZone{
				ID:           "neg-r",
				Center:       dispatch.Point{Lat: 37.78, Lng: -122.42},
				RadiusMeters: -10,
			},
			wantErr: dispatch.ErrInvalidZone,
		},
		{
			name: "polygon with fewer than 3 vertices rejected",
			zone: dispatch.DeliveryZone{
				ID: "line",
				Polygon: []dispatch.Point{
					{Lat: 37.77, Lng: -122.43},
					{Lat: 37.78, Lng: -122.42},
				},
			},
			wantErr: dispatch.ErrInvalidZone,
		},
		{
			name: "closed degenerate 2-vertex polygon rejected",
			zone: dispatch.DeliveryZone{
				ID: "degenerate",
				Polygon: []dispatch.Point{
					{Lat: 37.77, Lng: -122.43},
					{Lat: 37.78, Lng: -122.42},
					{Lat: 37.77, Lng: -122.43},
				},
			},
			wantErr: dispatch.ErrInvalidZone,
		},
		{
			name: "negative extra ETA rejected",
			zone: dispatch.DeliveryZone{
				ID:           "neg-eta",
				Center:       dispatch.Point{Lat: 37.78, Lng: -122.42},
				RadiusMeters: 1000,
				ExtraETA:     -time.Minute,
			},
			wantErr: dispatch.ErrInvalidZone,
		},
		{
			name: "mismatched delivery fee and min order currency rejected",
			zone: dispatch.DeliveryZone{
				ID:           "cur-mismatch",
				Center:       dispatch.Point{Lat: 37.78, Lng: -122.42},
				RadiusMeters: 1000,
				DeliveryFee:  money.MustNew(399, money.USD),
				MinOrder:     money.MustNew(1500, money.EUR),
			},
			wantErr: money.ErrCurrencyMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.zone.Validate()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestHaversineMeters(t *testing.T) {
	t.Parallel()

	sf := dispatch.Point{Lat: 37.7749, Lng: -122.4194}
	la := dispatch.Point{Lat: 34.0522, Lng: -118.2437}

	assert.InDelta(t, 0.0, dispatch.HaversineMeters(sf, sf), 1e-9)
	// Great-circle distance from SF to LA is ~559.1 km.
	assert.InDelta(t, 559_120.0, dispatch.HaversineMeters(sf, la), 500.0)
	// 1 degree of latitude along a meridian is ~111,195 m.
	assert.InDelta(t, 111_195.0, dispatch.HaversineMeters(dispatch.Point{Lat: 0, Lng: 0}, dispatch.Point{Lat: 1, Lng: 0}), 20.0)
}

func TestDeliveryZone_Contains_RadiusBoundaries(t *testing.T) {
	t.Parallel()

	center := dispatch.Point{Lat: 37.7749, Lng: -122.4194}
	// Reference point due north of center; compute exact Haversine distance for boundary checks.
	edgePoint := dispatch.Point{Lat: 37.7929, Lng: -122.4194}
	exactRadius := dispatch.HaversineMeters(center, edgePoint)

	zone := dispatch.DeliveryZone{
		ID:           "inner",
		Name:         "Inner Ring",
		Center:       center,
		RadiusMeters: exactRadius,
	}

	tests := []struct {
		name string
		dest dispatch.Point
		want bool
	}{
		{name: "exact center is inside", dest: center, want: true},
		{name: "interior point is inside", dest: dispatch.Point{Lat: 37.7840, Lng: -122.4194}, want: true},
		{name: "exact radius boundary is inside", dest: edgePoint, want: true},
		{name: "just outside boundary (~11m north) is outside", dest: dispatch.Point{Lat: 37.7930, Lng: -122.4194}, want: false},
		{name: "far away point is outside", dest: dispatch.Point{Lat: 37.8500, Lng: -122.4194}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := zone.Contains(tt.dest)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDeliveryZone_Contains_ConvexAndConcavePolygons(t *testing.T) {
	t.Parallel()

	// Convex rectangle (open ring).
	convex := dispatch.DeliveryZone{
		ID:   "convex",
		Name: "Downtown Box",
		Polygon: []dispatch.Point{
			{Lat: 0, Lng: 0},
			{Lat: 0, Lng: 10},
			{Lat: 10, Lng: 10},
			{Lat: 10, Lng: 0},
		},
	}

	// Concave C-shaped polygon (explicitly closed ring with last == first)
	// enclosing an exterior courtyard cutout at Lat in (2, 8), Lng in (4, 10]:
	//
	//   (10,0) -------- (10,10)
	//     |               |
	//     |   (8,4) ---- (8,10)
	//     |     |
	//     |   (2,4) ---- (2,10)
	//     |               |
	//   (0,0) --------- (0,10)
	concave := dispatch.DeliveryZone{
		ID:   "concave",
		Name: "Waterfront C-Shape",
		Polygon: []dispatch.Point{
			{Lat: 0, Lng: 0},
			{Lat: 0, Lng: 10},
			{Lat: 2, Lng: 10},
			{Lat: 2, Lng: 4},
			{Lat: 8, Lng: 4},
			{Lat: 8, Lng: 10},
			{Lat: 10, Lng: 10},
			{Lat: 10, Lng: 0},
			{Lat: 0, Lng: 0},
		},
	}

	tests := []struct {
		name string
		zone dispatch.DeliveryZone
		dest dispatch.Point
		want bool
	}{
		// Convex tests
		{name: "convex interior", zone: convex, dest: dispatch.Point{Lat: 5, Lng: 5}, want: true},
		{name: "convex bottom edge", zone: convex, dest: dispatch.Point{Lat: 0, Lng: 5}, want: true},
		{name: "convex top edge", zone: convex, dest: dispatch.Point{Lat: 10, Lng: 5}, want: true},
		{name: "convex right edge", zone: convex, dest: dispatch.Point{Lat: 5, Lng: 10}, want: true},
		{name: "convex corner vertex", zone: convex, dest: dispatch.Point{Lat: 10, Lng: 10}, want: true},
		{name: "convex exterior", zone: convex, dest: dispatch.Point{Lat: 10.1, Lng: 5}, want: false},

		// Concave C-shape tests
		{name: "concave spine interior", zone: concave, dest: dispatch.Point{Lat: 5, Lng: 2}, want: true},
		{name: "concave bottom arm interior", zone: concave, dest: dispatch.Point{Lat: 1, Lng: 8}, want: true},
		{name: "concave top arm interior", zone: concave, dest: dispatch.Point{Lat: 9, Lng: 8}, want: true},
		{name: "concave courtyard notch is OUTSIDE despite being in bounding box", zone: concave, dest: dispatch.Point{Lat: 5, Lng: 7}, want: false},
		{name: "concave ray aligned with reflex vertex height (Lat=2) inside spine", zone: concave, dest: dispatch.Point{Lat: 2, Lng: 2}, want: true},
		{name: "concave ray aligned with reflex vertex height (Lat=8) inside spine", zone: concave, dest: dispatch.Point{Lat: 8, Lng: 2}, want: true},
		{name: "concave point on reflex vertex is inside", zone: concave, dest: dispatch.Point{Lat: 2, Lng: 4}, want: true},
		{name: "concave exterior east of opening", zone: concave, dest: dispatch.Point{Lat: 5, Lng: 11}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.zone.Contains(tt.dest)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMatchZone_PriorityAndOutsideRejection(t *testing.T) {
	t.Parallel()

	restaurant := dispatch.Point{Lat: 37.7749, Lng: -122.4194}

	extendedPolygon := dispatch.DeliveryZone{
		ID:       "extended",
		Name:     "Extended City Polygon",
		Priority: 20,
		Polygon: []dispatch.Point{
			{Lat: 37.74, Lng: -122.46},
			{Lat: 37.74, Lng: -122.38},
			{Lat: 37.81, Lng: -122.38},
			{Lat: 37.81, Lng: -122.46},
		},
		DeliveryFee: money.MustNew(699, money.USD),
		MinOrder:    money.MustNew(2500, money.USD),
		ExtraETA:    15 * time.Minute,
	}

	innerRadius := dispatch.DeliveryZone{
		ID:           "inner",
		Name:         "Inner 2km Radius",
		Priority:     10,
		Center:       restaurant,
		RadiusMeters: 2000,
		DeliveryFee:  money.MustNew(299, money.USD),
		MinOrder:     money.MustNew(1200, money.USD),
		ExtraETA:     5 * time.Minute,
	}

	// Pass lower-priority extended zone BEFORE higher-priority inner zone
	// to verify MatchZone sorts by Priority without mutating the caller's slice.
	zones := []dispatch.DeliveryZone{extendedPolygon, innerRadius}

	t.Run("matches higher-priority inner radius when destination is in both zones", func(t *testing.T) {
		t.Parallel()
		z, err := dispatch.MatchZone(dispatch.Point{Lat: 37.7800, Lng: -122.4194}, zones)
		require.NoError(t, err)
		assert.Equal(t, "inner", z.ID)
		assert.Equal(t, int64(299), z.DeliveryFee.Amount)
		assert.Equal(t, int64(1200), z.MinOrder.Amount)
		assert.Equal(t, 5*time.Minute, z.ExtraETA)
		// Input slice order must remain untouched.
		assert.Equal(t, "extended", zones[0].ID)
	})

	t.Run("falls through to extended polygon outside inner radius", func(t *testing.T) {
		t.Parallel()
		z, err := dispatch.MatchZone(dispatch.Point{Lat: 37.8050, Lng: -122.4194}, zones)
		require.NoError(t, err)
		assert.Equal(t, "extended", z.ID)
		assert.Equal(t, int64(699), z.DeliveryFee.Amount)
		assert.Equal(t, int64(2500), z.MinOrder.Amount)
		assert.Equal(t, 15*time.Minute, z.ExtraETA)

		// Defensive copy check: mutating returned Polygon must not mutate input.
		z.Polygon[0].Lat = 0
		assert.Equal(t, 37.74, extendedPolygon.Polygon[0].Lat)
	})

	t.Run("rejects destination outside all zones", func(t *testing.T) {
		t.Parallel()
		_, err := dispatch.MatchZone(dispatch.Point{Lat: 37.8500, Lng: -122.4194}, zones)
		require.ErrorIs(t, err, dispatch.ErrOutsideDeliveryZone)
	})

	t.Run("empty zones returns ErrOutsideDeliveryZone", func(t *testing.T) {
		t.Parallel()
		_, err := dispatch.MatchZone(restaurant, nil)
		require.ErrorIs(t, err, dispatch.ErrOutsideDeliveryZone)
	})

	t.Run("invalid destination coordinate rejected", func(t *testing.T) {
		t.Parallel()
		_, err := dispatch.MatchZone(dispatch.Point{Lat: 95, Lng: 0}, zones)
		require.ErrorIs(t, err, dispatch.ErrInvalidCoordinate)
	})

	t.Run("malformed lower-priority zone still fails validation", func(t *testing.T) {
		t.Parallel()
		withBadZone := []dispatch.DeliveryZone{innerRadius, {ID: "broken", Priority: 99}}
		_, err := dispatch.MatchZone(restaurant, withBadZone)
		require.ErrorIs(t, err, dispatch.ErrInvalidZone)
	})

	t.Run("equal priority preserves input order deterministically", func(t *testing.T) {
		t.Parallel()
		z1 := innerRadius
		z1.ID = "first"
		z1.Priority = 5
		z2 := innerRadius
		z2.ID = "second"
		z2.Priority = 5

		matched, err := dispatch.MatchZone(restaurant, []dispatch.DeliveryZone{z1, z2})
		require.NoError(t, err)
		assert.Equal(t, "first", matched.ID)
	})
}
