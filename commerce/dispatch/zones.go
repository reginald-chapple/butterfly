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

package dispatch

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"butterfly/commerce/money"
)

const (
	// earthRadiusMeters is the WGS84/IUGG mean Earth radius in meters.
	earthRadiusMeters = 6_371_008.8

	// distanceEpsilonMeters absorbs IEEE 754 trig rounding at exact radius boundaries (1 micron).
	distanceEpsilonMeters = 1e-6

	// segmentEpsilonDegrees absorbs floating-point rounding on polygon edges/vertices (~0.1 mm).
	segmentEpsilonDegrees = 1e-9
)

// Sentinel errors returned by delivery zone validation and matching.
var (
	// ErrInvalidCoordinate indicates a Point has NaN, infinite, or out-of-range WGS84 coordinates.
	ErrInvalidCoordinate = errors.New("dispatch: invalid coordinate")

	// ErrInvalidZone indicates a DeliveryZone has malformed geometry, fees, or ETA settings.
	ErrInvalidZone = errors.New("dispatch: invalid delivery zone")

	// ErrOutsideDeliveryZone indicates a destination does not fall within any configured DeliveryZone.
	ErrOutsideDeliveryZone = errors.New("dispatch: outside delivery zone")
)

// Point represents a WGS84 geographic coordinate in decimal degrees.
type Point struct {
	Lat float64 `json:"lat"`
	Lng float64 `json:"lng"`
}

// Validate checks that p is a finite WGS84 coordinate with Lat in [-90, 90]
// and Lng in [-180, 180].
func (p Point) Validate() error {
	if math.IsNaN(p.Lat) || math.IsInf(p.Lat, 0) || p.Lat < -90 || p.Lat > 90 {
		return fmt.Errorf("%w: latitude %v out of range [-90, 90]", ErrInvalidCoordinate, p.Lat)
	}
	if math.IsNaN(p.Lng) || math.IsInf(p.Lng, 0) || p.Lng < -180 || p.Lng > 180 {
		return fmt.Errorf("%w: longitude %v out of range [-180, 180]", ErrInvalidCoordinate, p.Lng)
	}
	return nil
}

// DeliveryZone defines a geofenced local delivery area backed by either a
// circular radius (Center + RadiusMeters) or a polygon (Polygon with >= 3
// vertices). Lower Priority values take precedence during MatchZone; zones with
// identical Priority preserve their input order.
type DeliveryZone struct {
	ID           string        `json:"id"`
	Name         string        `json:"name"`
	Priority     int           `json:"priority"`
	Center       Point         `json:"center"`
	RadiusMeters float64       `json:"radius_meters,omitempty"`
	Polygon      []Point       `json:"polygon,omitempty"`
	DeliveryFee  money.Money   `json:"delivery_fee"`
	MinOrder     money.Money   `json:"min_order"`
	ExtraETA     time.Duration `json:"extra_eta"`
}

// Validate checks that z specifies exactly one valid geometry (radius OR
// polygon), valid coordinates, non-negative ExtraETA, and consistent non-negative
// monetary values when supplied.
func (z DeliveryZone) Validate() error {
	if math.IsNaN(z.RadiusMeters) || math.IsInf(z.RadiusMeters, 0) || z.RadiusMeters < 0 {
		return fmt.Errorf("%w: zone %q radius_meters %v must be finite and non-negative", ErrInvalidZone, z.ID, z.RadiusMeters)
	}

	hasRadius := z.RadiusMeters > 0
	hasPolygon := len(z.Polygon) > 0

	switch {
	case hasRadius && hasPolygon:
		return fmt.Errorf("%w: zone %q cannot specify both radius and polygon", ErrInvalidZone, z.ID)
	case !hasRadius && !hasPolygon:
		return fmt.Errorf("%w: zone %q must specify either radius_meters > 0 or a polygon", ErrInvalidZone, z.ID)
	case hasRadius:
		if err := z.Center.Validate(); err != nil {
			return fmt.Errorf("%w: zone %q center: %w", ErrInvalidZone, z.ID, err)
		}
	case hasPolygon:
		for i, pt := range z.Polygon {
			if err := pt.Validate(); err != nil {
				return fmt.Errorf("%w: zone %q polygon vertex %d: %w", ErrInvalidZone, z.ID, i, err)
			}
		}
		vertices := openPolygonRing(z.Polygon)
		if len(vertices) < 3 {
			return fmt.Errorf("%w: zone %q polygon requires at least 3 distinct vertices", ErrInvalidZone, z.ID)
		}
	}

	if z.ExtraETA < 0 {
		return fmt.Errorf("%w: zone %q extra_eta must be non-negative", ErrInvalidZone, z.ID)
	}

	zeroMoney := money.Money{}
	if z.DeliveryFee != zeroMoney {
		if !z.DeliveryFee.Currency.IsValid() {
			return fmt.Errorf("%w: zone %q delivery_fee: %w", ErrInvalidZone, z.ID, money.ErrInvalidCurrency)
		}
		if z.DeliveryFee.IsNegative() {
			return fmt.Errorf("%w: zone %q delivery_fee must be non-negative", ErrInvalidZone, z.ID)
		}
	}
	if z.MinOrder != zeroMoney {
		if !z.MinOrder.Currency.IsValid() {
			return fmt.Errorf("%w: zone %q min_order: %w", ErrInvalidZone, z.ID, money.ErrInvalidCurrency)
		}
		if z.MinOrder.IsNegative() {
			return fmt.Errorf("%w: zone %q min_order must be non-negative", ErrInvalidZone, z.ID)
		}
	}
	if z.DeliveryFee != zeroMoney && z.MinOrder != zeroMoney {
		if _, err := z.DeliveryFee.Compare(z.MinOrder); err != nil {
			return fmt.Errorf("%w: zone %q currency mismatch between delivery_fee and min_order: %w", ErrInvalidZone, z.ID, err)
		}
	}
	return nil
}

// Contains reports whether dest lies inside or on the boundary of z.
func (z DeliveryZone) Contains(dest Point) (bool, error) {
	if err := dest.Validate(); err != nil {
		return false, err
	}
	if err := z.Validate(); err != nil {
		return false, err
	}
	return z.containsValidated(dest), nil
}

func (z DeliveryZone) containsValidated(dest Point) bool {
	if z.RadiusMeters > 0 {
		return HaversineMeters(z.Center, dest) <= z.RadiusMeters+distanceEpsilonMeters
	}
	return pointInPolygon(dest, openPolygonRing(z.Polygon))
}

// MatchZone returns the highest-priority (lowest Priority value, tie-breaking
// by input order) DeliveryZone containing dest, or ErrOutsideDeliveryZone if
// none match.
//
// Validates dest and every zone in zones before matching so malformed zone
// definitions are never silently masked by higher-priority zones. The returned
// DeliveryZone contains a defensive copy of its Polygon slice.
func MatchZone(dest Point, zones []DeliveryZone) (DeliveryZone, error) {
	if err := dest.Validate(); err != nil {
		return DeliveryZone{}, err
	}
	for _, z := range zones {
		if err := z.Validate(); err != nil {
			return DeliveryZone{}, err
		}
	}
	if len(zones) == 0 {
		return DeliveryZone{}, ErrOutsideDeliveryZone
	}

	ordered := slices.Clone(zones)
	slices.SortStableFunc(ordered, func(a, b DeliveryZone) int {
		return cmp.Compare(a.Priority, b.Priority)
	})

	for _, z := range ordered {
		if z.containsValidated(dest) {
			matched := z
			if len(z.Polygon) > 0 {
				matched.Polygon = slices.Clone(z.Polygon)
			}
			return matched, nil
		}
	}
	return DeliveryZone{}, ErrOutsideDeliveryZone
}

// HaversineMeters computes the great-circle distance in meters between WGS84
// points a and b using the Haversine formula.
func HaversineMeters(a, b Point) float64 {
	const degToRad = math.Pi / 180.0

	lat1 := a.Lat * degToRad
	lat2 := b.Lat * degToRad
	dLat := (b.Lat - a.Lat) * degToRad
	dLng := (b.Lng - a.Lng) * degToRad

	sinHalfLat := math.Sin(dLat / 2)
	sinHalfLng := math.Sin(dLng / 2)
	h := sinHalfLat*sinHalfLat + math.Cos(lat1)*math.Cos(lat2)*sinHalfLng*sinHalfLng
	if h > 1 {
		h = 1
	} else if h < 0 {
		h = 0
	}
	return 2 * earthRadiusMeters * math.Asin(math.Sqrt(h))
}

func openPolygonRing(poly []Point) []Point {
	if len(poly) > 1 && poly[0] == poly[len(poly)-1] {
		return poly[:len(poly)-1]
	}
	return poly
}

// pointInPolygon determines whether p lies inside or on the boundary of poly
// using exact edge/vertex inclusion followed by horizontal ray casting.
func pointInPolygon(p Point, poly []Point) bool {
	if len(poly) < 3 {
		return false
	}

	inside := false
	j := len(poly) - 1
	for i := range poly {
		vi := poly[i]
		vj := poly[j]

		if pointOnSegment(p, vi, vj, segmentEpsilonDegrees) {
			return true
		}

		// Half-open vertical range handles horizontal edges and ray-vertex hits
		// cleanly without double-counting or division by zero.
		if (vi.Lat > p.Lat) != (vj.Lat > p.Lat) {
			intersectLng := vi.Lng + (p.Lat-vi.Lat)*(vj.Lng-vi.Lng)/(vj.Lat-vi.Lat)
			if p.Lng < intersectLng {
				inside = !inside
			}
		}
		j = i
	}
	return inside
}

func pointOnSegment(p, a, b Point, eps float64) bool {
	dx := b.Lng - a.Lng
	dy := b.Lat - a.Lat
	lenSq := dx*dx + dy*dy
	if lenSq == 0 {
		return math.Hypot(p.Lng-a.Lng, p.Lat-a.Lat) <= eps
	}

	t := ((p.Lng-a.Lng)*dx + (p.Lat-a.Lat)*dy) / lenSq
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	closestLng := a.Lng + t*dx
	closestLat := a.Lat + t*dy
	return math.Hypot(p.Lng-closestLng, p.Lat-closestLat) <= eps
}
