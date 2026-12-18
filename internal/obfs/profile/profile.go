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
	"math/rand/v2"
	"sort"

	"github.com/BurntSushi/toml"
)

// DefaultMTU is the default largest bucket bound for UnitPlaintext; it
// matches the tunnel default elsewhere in marevo.
const DefaultMTU = 1360

// DefaultIPMTU is the default largest bucket bound for UnitIP: an Ethernet
// path MTU, i.e. the largest IP packet a capture usually shows.
const DefaultIPMTU = 1500

// Mode selects how a size target is chosen for a packet.
const (
	// ModeNearest pads a packet up to the smallest bucket whose upper
	// bound is >= the packet's current size. Deterministic: the same
	// input always yields the same target, which keeps the ablation
	// (Г6) and netns-e2e reproducible. This is the v1 default.
	ModeNearest = "nearest"
	// ModeSample draws a target from the bucket weights, restricted to
	// buckets >= the packet's current size (the cover's size distribution
	// conditioned on "at least this big"). Stochastic, so the weights
	// actually shape the output; not reproducible run to run.
	ModeSample = "sample"
)

// Size units: what a bucket bound measures.
const (
	// UnitPlaintext: bounds are plaintext frame bytes inside a marevo
	// packet. The legacy meaning, kept as the default so hand-written
	// profiles behave exactly as before.
	UnitPlaintext = "plaintext"
	// UnitIP: bounds are IP total length (header + payload), the
	// encapsulation-independent size a network observer sees and the one
	// research/profile.py emits (ip_len). Converted to plaintext per link
	// using the link's real header overhead.
	UnitIP = "ip"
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
//
// Levels are the probability levels (0..1, strictly ascending) the
// quantiles were taken at, e.g. [0.1, 0.25, 0.5, 0.75, 0.9, 0.99]. When
// omitted the quantiles are taken to be equidistant over 0..1 — only right
// for a hand-written uniform grid. research/profile.py always writes them.
type IATDist struct {
	QuantilesMs []float64 `toml:"quantiles_ms"`
	Levels      []float64 `toml:"levels"`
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
	MTU  int      `toml:"mtu"` // largest bucket bound, in Unit
	Mode string   `toml:"mode"`
	Unit string   `toml:"unit"` // "plaintext" (default) or "ip"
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
	return &p, nil
}

func (p *Profile) applyDefaults() {
	if p.Unit == "" {
		p.Unit = UnitPlaintext
	}
	if p.MTU == 0 {
		p.MTU = DefaultMTU
		if p.Unit == UnitIP {
			p.MTU = DefaultIPMTU
		}
	}
	if p.Mode == "" {
		p.Mode = ModeNearest
	}
	// Canonicalize bucket order (ascending by UpTo). Neither PadTarget nor
	// PadTargetSample depends on order, but a sorted list reads better.
	sortBuckets(p.Size.C2S.Bucket)
	sortBuckets(p.Size.S2C.Bucket)
}

func sortBuckets(bs []Bucket) {
	sort.SliceStable(bs, func(i, j int) bool { return bs[i].UpTo < bs[j].UpTo })
}

// Validate checks that the profile is internally consistent and safe to
// hand to a module: a known mode and unit, a positive MTU, bucket bounds
// within 1..MTU, non-negative finite weights with a positive sum, ascending
// non-negative IAT quantiles and, if given, strictly ascending levels in
// [0,1] matching them one to one.
func (p *Profile) Validate() error {
	switch p.Mode {
	case ModeNearest, ModeSample:
	default:
		return fmt.Errorf("unknown mode %q (want %q or %q)", p.Mode, ModeNearest, ModeSample)
	}
	switch p.Unit {
	case UnitPlaintext, UnitIP:
	default:
		return fmt.Errorf("unknown unit %q (want %q or %q)", p.Unit, UnitPlaintext, UnitIP)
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
	// ModeSample normalizes by the weight of the eligible buckets at draw
	// time, so weights need not sum to 1; sum > 0 is enough.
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
	if len(d.Levels) > 0 {
		if len(d.Levels) != len(d.QuantilesMs) {
			return fmt.Errorf("%s: %d levels for %d quantiles", where, len(d.Levels), len(d.QuantilesMs))
		}
		for i, l := range d.Levels {
			if math.IsNaN(l) || l < 0 || l > 1 {
				return fmt.Errorf("%s level %d: %g not in [0,1]", where, i, l)
			}
			if i > 0 && l <= d.Levels[i-1] {
				return fmt.Errorf("%s level %d: %g not above previous %g (must strictly ascend)", where, i, l, d.Levels[i-1])
			}
		}
	}
	return nil
}

// PadTarget returns the size (in the profile's unit) a packet of current
// size n should be padded up to, under ModeNearest: the smallest bucket
// upper bound >= n. Padding never shrinks a packet, so if n already exceeds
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

// PadTargetSample is the ModeSample counterpart of PadTarget: among buckets
// with an upper bound >= n it picks one with probability proportional to
// its weight. With no eligible bucket, or zero eligible weight, it falls
// back to PadTarget. Safe for concurrent use (math/rand/v2's global source).
func (d SizeDist) PadTargetSample(n int) int {
	var total float64
	for _, b := range d.Bucket {
		if b.UpTo >= n {
			total += b.Weight
		}
	}
	if total <= 0 {
		return d.PadTarget(n)
	}
	r := rand.Float64() * total
	for _, b := range d.Bucket {
		if b.UpTo < n {
			continue
		}
		if r < b.Weight {
			return b.UpTo
		}
		r -= b.Weight
	}
	return d.PadTarget(n) // float rounding at the top end
}

// PadFunc returns the per-packet padding function for direction d, in the
// shape session.PadFunc expects: plaintext length and the link's
// plaintext-to-IP overhead in, target plaintext length out. For UnitIP
// profiles it converts plaintext to IP length, picks a target with the
// profile's mode, and converts back; for UnitPlaintext the overhead is
// ignored.
func (p *Profile) PadFunc(d Dir) func(ptLen, overhead int) int {
	dist := p.SizeFor(d)
	ip := p.Unit == UnitIP
	sample := p.Mode == ModeSample
	return func(ptLen, overhead int) int {
		off := 0
		if ip {
			off = overhead
		}
		n := ptLen + off
		var t int
		if sample {
			t = dist.PadTargetSample(n)
		} else {
			t = dist.PadTarget(n)
		}
		return t - off
	}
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
	return fmt.Sprintf("profile %q mode=%s unit=%s mtu=%d size[c2s=%d s2c=%d] iat[c2s=%d s2c=%d]",
		p.Name, p.Mode, p.Unit, p.MTU,
		len(p.Size.C2S.Bucket), len(p.Size.S2C.Bucket),
		len(p.IAT.C2S.QuantilesMs), len(p.IAT.S2C.QuantilesMs))
}
