package shaper

import (
	"math/rand"
	"time"
)

// SampleIAT draws a value from the empirical distribution described by
// quantilesMS, which holds quantile values at equidistant levels
// 0, 1/(n-1), …, 1. The distribution is reconstructed by linear
// interpolation between neighbouring quantiles, clamped at both ends.
//
// A single-element slice yields a constant interval. The slice must be
// non-empty and sorted; NewTemplate checks this, SampleIAT does not.
func SampleIAT(quantilesMS []float64, rng *rand.Rand) time.Duration {
	n := len(quantilesMS)
	switch n {
	case 0:
		return 0
	case 1:
		return msToDuration(quantilesMS[0])
	}
	u := rng.Float64() // [0, 1)
	pos := u * float64(n-1)
	i := int(pos)
	if i >= n-1 {
		return msToDuration(quantilesMS[n-1])
	}
	frac := pos - float64(i)
	v := quantilesMS[i] + frac*(quantilesMS[i+1]-quantilesMS[i])
	return msToDuration(v)
}

func msToDuration(ms float64) time.Duration {
	return time.Duration(ms * float64(time.Millisecond))
}
