package shaper

import (
	"math/rand"
	"sort"
	"time"
)

// SampleIAT draws a value from the empirical distribution described by
// quantilesMS taken at probability levels (ascending, in [0,1]). It inverts
// the piecewise-linear CDF through those points: a uniform u maps to the
// segment levels[i] <= u < levels[i+1] and is interpolated between the two
// quantiles. Probability mass below levels[0] or above levels[n-1] is
// clamped to the end quantiles (the profile carries no data past them).
//
// levels == nil means the quantiles are equidistant over 0..1 — the format
// of hand-written uniform grids. Profiles from research/profile.py carry
// explicit levels; reading them as uniform would misplace every quantile.
//
// A single-element slice yields a constant interval. The slices must be
// valid (NewTemplate checks); SampleIAT does not re-check.
func SampleIAT(quantilesMS, levels []float64, rng *rand.Rand) time.Duration {
	n := len(quantilesMS)
	switch n {
	case 0:
		return 0
	case 1:
		return msToDuration(quantilesMS[0])
	}
	u := rng.Float64() // [0, 1)
	if levels == nil {
		pos := u * float64(n-1)
		i := int(pos)
		if i >= n-1 {
			return msToDuration(quantilesMS[n-1])
		}
		frac := pos - float64(i)
		return msToDuration(quantilesMS[i] + frac*(quantilesMS[i+1]-quantilesMS[i]))
	}
	if u <= levels[0] {
		return msToDuration(quantilesMS[0])
	}
	if u >= levels[n-1] {
		return msToDuration(quantilesMS[n-1])
	}
	// First index with levels[j] > u; the segment is [j-1, j].
	j := sort.SearchFloat64s(levels, u)
	if j < n && levels[j] == u {
		return msToDuration(quantilesMS[j])
	}
	i := j - 1
	frac := (u - levels[i]) / (levels[j] - levels[i])
	return msToDuration(quantilesMS[i] + frac*(quantilesMS[j]-quantilesMS[i]))
}

func msToDuration(ms float64) time.Duration {
	return time.Duration(ms * float64(time.Millisecond))
}
