// Package profile loads a traffic-shape profile: a compact, data-only
// description of the packet-size and inter-arrival distribution of a cover
// service. Obfuscation modules (padding, timing shaper) read a profile as
// their target — "make traffic look like this" — but the profile itself
// carries no obfuscation logic. Keeping it pure data means a new cover
// service is a new file, not new code.
//
// Decoding is strict, exactly like package config: a key the program does
// not know (a typo, an option from a newer version) is an error, not a
// silently ignored line.
//
// The companion research/profile.py distills such a profile out of a
// capture CSV, so the measurement harness and the modules speak the same
// format and closeness can be measured back against the same cover.
package profile

import (
	"fmt"
	"math"
	"sort"

	"github.com/BurntSushi/toml"
)

// DefaultMTU matches the tunnel default elsewhere in marevo.
const DefaultMTU = 1360

// Mode selects how a size target is chosen for a packet.
const (
	// ModeNearest pads a packet up to the smallest bucket whose upper
	// bound is >= the packet's current size. Deterministic: the same
	// input always yields the same target, which keeps the ablation
	// (Г6) and netns-e2e reproducible. This is the v1 default.
	ModeNearest = "nearest"
	// ModeSample draws a target from the bucket weights (>= current
	// size). Stochastic; reserved for later experiments. It is a valid
	// value but Load/Decode reject it until it is implemented, so an
	// ablation never silently runs as nearest while labelled "sample".
	ModeSample = "sample"
)

// Bucket is one entry of a size histogram: a weight placed at an upper
// bound in bytes. A packet is padded up to the nearest UpTo >= its size.
type Bucket struct {
	UpTo   int     `toml:"upto"`   // upper bound in bytes (wire size target)
	Weight float64 `toml:"weight"` // relative weight, used by ModeSample
}

// SizeDist is the packet-size distribution for one direction.
type SizeDist struct {
	Bucket []Bucket `toml:"bucket"`
}

// IATDist is the inter-arrival distribution for one direction, given as
// empirical quantiles in milliseconds (ascending). Consumed by a timing
// shaper; ignored by the padding path.
type IATDist struct {
	QuantilesMs []float64 `toml:"quantiles_ms"`
}

// Directions groups the two per-direction distributions.
//
//	c2s = client -> node, s2c = node -> client.
type sizeDirs struct {
	C2S SizeDist `toml:"c2s"`
	S2C SizeDist `toml:"s2c"`
}

type iatDirs struct {
	C2S IATDist `toml:"c2s"`
	S2C IATDist `toml:"s2c"`
}

// Profile is a whole traffic-shape profile.
type Profile struct {
	Name string   `toml:"name"`
	MTU  int      `toml:"mtu"`
	Mode string   `toml:"mode"`
	Size sizeDirs `toml:"size"`
	IAT  iatDirs  `toml:"iat"`
}

// Load reads and validates a profile from a TOML file. Unknown keys are an
// error. Defaults are applied before validation.
func Load(path string) (*Profile, error) {
	var p Profile
	md, err := toml.DecodeFile(path, &p)
	if err != nil {
		return nil, fmt.Errorf("profile %s: %w", path, err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("profile %s: unknown keys: %v", path, u)
	}
	p.applyDefaults()
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("profile %s: %w", path, err)
	}
	if err := p.checkSupported(); err != nil {
		return nil, fmt.Errorf("profile %s: %w", path, err)
	}
	return &p, nil
}

// Decode parses a profile from raw TOML bytes (same rules as Load). Useful
// for tests and for profiles embedded in a larger config.
func Decode(data []byte) (*Profile, error) {
	var p Profile
	md, err := toml.Decode(string(data), &p)
	if err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("decode: unknown keys: %v", u)
	}
	p.applyDefaults()
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if err := p.checkSupported(); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &p, nil
}

// checkSupported rejects a profile whose mode is valid but not yet
// implemented, so a mislabelled ablation fails loudly instead of running
// as nearest. Removed for a mode once its logic lands.
func (p *Profile) checkSupported() error {
	if p.Mode == ModeSample {
		return fmt.Errorf("mode %q is not implemented yet (use %q)", ModeSample, ModeNearest)
	}
	return nil
}

func (p *Profile) applyDefaults() {
	if p.MTU == 0 {
		p.MTU = DefaultMTU
	}
	if p.Mode == "" {
		p.Mode = ModeNearest
	}
	// Canonicalize bucket order (ascending by UpTo). PadTarget does not
	// depend on order, but a sorted list reads better and is what a future
	// ModeSample will want. Done explicitly, not silently relied upon.
	sortBuckets(p.Size.C2S.Bucket)
	sortBuckets(p.Size.S2C.Bucket)
}

func sortBuckets(bs []Bucket) {
	sort.SliceStable(bs, func(i, j int) bool { return bs[i].UpTo < bs[j].UpTo })
}

// Validate checks that the profile is internally consistent and safe to
// hand to a module: a known mode, a positive MTU, bucket bounds within
// 1..MTU, non-negative weights with a positive sum, and ascending
// non-negative IAT quantiles.
func (p *Profile) Validate() error {
	switch p.Mode {
	case ModeNearest, ModeSample:
	default:
		return fmt.Errorf("unknown mode %q (want %q or %q)", p.Mode, ModeNearest, ModeSample)
	}
	if p.MTU <= 0 {
		return fmt.Errorf("mtu must be positive, got %d", p.MTU)
	}
	if err := p.Size.C2S.validate("size.c2s", p.MTU); err != nil {
		return err
	}
	if err := p.Size.S2C.validate("size.s2c", p.MTU); err != nil {
		return err
	}
	if err := p.IAT.C2S.validate("iat.c2s"); err != nil {
		return err
	}
	if err := p.IAT.S2C.validate("iat.s2c"); err != nil {
		return err
	}
	return nil
}

func (d SizeDist) validate(where string, mtu int) error {
	if len(d.Bucket) == 0 {
		// An empty distribution means "do not shape this direction".
		return nil
	}
	var sum float64
	for i, b := range d.Bucket {
		if b.UpTo <= 0 || b.UpTo > mtu {
			return fmt.Errorf("%s bucket %d: upto=%d out of range 1..%d", where, i, b.UpTo, mtu)
		}
		if math.IsNaN(b.Weight) || math.IsInf(b.Weight, 0) {
			return fmt.Errorf("%s bucket %d: weight must be finite, got %g", where, i, b.Weight)
		}
		if b.Weight < 0 {
			return fmt.Errorf("%s bucket %d: negative weight %g", where, i, b.Weight)
		}
		sum += b.Weight
	}
	if sum <= 0 {
		return fmt.Errorf("%s: bucket weights sum to %g, must be > 0", where, sum)
	}
	// ModeNearest ignores weights, so sum > 0 is enough here. When
	// ModeSample lands it must additionally require the weights to be
	// normalized (|sum-1| <= 1e-6) or normalize them, else the drawn
	// distribution is skewed; that check belongs with the sample logic.
	return nil
}

func (d IATDist) validate(where string) error {
	prev := 0.0
	for i, q := range d.QuantilesMs {
		if math.IsNaN(q) || math.IsInf(q, 0) {
			return fmt.Errorf("%s quantile %d: must be finite, got %g", where, i, q)
		}
		if q < 0 {
			return fmt.Errorf("%s quantile %d: negative value %g", where, i, q)
		}
		if q < prev {
			return fmt.Errorf("%s quantile %d: %g < previous %g (must ascend)", where, i, q, prev)
		}
		prev = q
	}
	return nil
}

// PadTarget returns the plaintext/wire size a packet of current size n
// should be padded up to, under ModeNearest: the smallest bucket upper
// bound >= n. Padding never shrinks a packet, so if n already exceeds
// every bucket (or the distribution is empty), n is returned unchanged.
func (d SizeDist) PadTarget(n int) int {
	best := -1
	for _, b := range d.Bucket {
		if b.UpTo >= n && (best == -1 || b.UpTo < best) {
			best = b.UpTo
		}
	}
	if best == -1 {
		return n
	}
	return best
}

// Dir names a traffic direction for lookups.
type Dir int

const (
	C2S Dir = iota // client -> node
	S2C            // node -> client
)

// SizeFor returns the size distribution for a direction.
func (p *Profile) SizeFor(d Dir) SizeDist {
	if d == S2C {
		return p.Size.S2C
	}
	return p.Size.C2S
}

// IATFor returns the inter-arrival distribution for a direction.
func (p *Profile) IATFor(d Dir) IATDist {
	if d == S2C {
		return p.IAT.S2C
	}
	return p.IAT.C2S
}

// String renders a one-line summary for logs.
func (p *Profile) String() string {
	return fmt.Sprintf("profile %q mode=%s mtu=%d size[c2s=%d s2c=%d] iat[c2s=%d s2c=%d]",
		p.Name, p.Mode, p.MTU,
		len(p.Size.C2S.Bucket), len(p.Size.S2C.Bucket),
		len(p.IAT.C2S.QuantilesMs), len(p.IAT.S2C.QuantilesMs))
}
