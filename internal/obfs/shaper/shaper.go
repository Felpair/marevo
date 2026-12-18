// Package shaper implements an obfs.ObfsModule that delays outgoing
// writes so that inter-packet gaps follow the empirical distribution
// captured in a profile. It shapes the sending side only, and it never
// delays a write by more than Config.MaxDelay, so session keepalive and
// handshake timings are preserved.
//
// Granularity: one IAT sample per write call. A batched WritePackets
// (the data path) is delayed as a whole, and packets inside the batch
// are not spaced. This preserves sendmmsg/GSO and matches the "burst"
// semantics of session.SendBatch; a per-packet shaper would live at the
// session layer, not at Link.
package shaper

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sync"
	"time"

	"github.com/Felpair/marevo/internal/transport"
)

// DefaultMaxDelay caps the per-write delay when Config.MaxDelay is zero.
// The session treats 1 s of silence as a probe and 10 s as dead; 100 ms
// never interferes, but still lets IAT quantiles in the 1–40 ms range
// dominate the actual timing.
const DefaultMaxDelay = 100 * time.Millisecond

// MaxDelayLimit is the hard upper bound NewTemplate enforces on
// Config.MaxDelay, independent of what config.validate allows. The session
// probes with PING every second once a link falls silent and closes after
// 10s of silence; a per-write sleep of up to half a probe interval (500ms)
// leaves both the write deadline and the probe cadence intact.
// config.validate may be stricter if it knows the actual timers, but cannot
// be looser: anything above this bound is rejected at construction time.
const MaxDelayLimit = 500 * time.Millisecond

// Config configures a shaper.
type Config struct {
	// MaxDelay caps the delay inserted before any single write. Zero
	// means DefaultMaxDelay. Negative is rejected by NewTemplate.
	MaxDelay time.Duration
	// Seed initialises the PRNG. Zero (the default) draws a fresh random
	// seed for every link, so a client's IAT sequence differs across
	// connections and between clients. A non-zero seed is deterministic —
	// two shapers with the same seed and call sequence produce the same
	// samples — which is for tests and ablations, not for deployment: a
	// fixed sequence is itself a fingerprint.
	Seed uint64
	// Levels are the probability levels of the quantiles (see
	// profile.IATDist.Levels); nil means a uniform grid over 0..1.
	Levels []float64
}

// Template is an immutable, per-session factory for a shaper. It is the
// obfs.ObfsModule implementation: NewTemplate validates the configuration
// once, and Wrap returns a fresh shaper for each link.
type Template struct {
	quantiles []float64
	levels    []float64 // nil = uniform grid
	maxDelay  time.Duration
	seed      uint64 // 0 = random per link
}

// NewTemplate validates quantilesMS and cfg. quantilesMS holds empirical
// inter-packet interval quantiles in milliseconds, at equidistant levels
// 0, 1/(n-1), …, 1. It must be non-empty, non-negative, and non-decreasing.
func NewTemplate(quantilesMS []float64, cfg Config) (*Template, error) {
	if err := validateQuantiles(quantilesMS); err != nil {
		return nil, fmt.Errorf("shaper: %w", err)
	}
	if err := validateLevels(cfg.Levels, len(quantilesMS)); err != nil {
		return nil, fmt.Errorf("shaper: %w", err)
	}
	if cfg.MaxDelay < 0 {
		return nil, fmt.Errorf("shaper: negative MaxDelay %v", cfg.MaxDelay)
	}
	if cfg.MaxDelay == 0 {
		cfg.MaxDelay = DefaultMaxDelay
	}
	if cfg.MaxDelay > MaxDelayLimit {
		return nil, fmt.Errorf("shaper: MaxDelay %v exceeds hard limit %v", cfg.MaxDelay, MaxDelayLimit)
	}
	return &Template{
		quantiles: quantilesMS,
		levels:    cfg.Levels,
		maxDelay:  cfg.MaxDelay,
		seed:      cfg.Seed,
	}, nil
}

// Name implements obfs.ObfsModule.
func (*Template) Name() string { return "shaper" }

// Wrap implements obfs.ObfsModule. It uses the template seed: random per
// link by default, fixed if Config.Seed was set (tests/ablation). The
// returned link must not fail: the configuration was already validated by
// NewTemplate.
func (t *Template) Wrap(next transport.Link) transport.Link {
	return t.WrapWithSeed(next, 0)
}

// WrapWithSeed is Wrap with an explicit per-link seed. The node should use
// it to decorrelate clients that share one Template: identical seeds give
// every client on the node the same IAT rhythm, which is itself a
// fingerprint. Mix in a per-client value (index, remote-address hash) and
// keep the template seed as the base. seed == 0 means "use the template
// seed", so Wrap(next) and WrapWithSeed(next, 0) are equivalent. The
// template is immutable; WrapWithSeed is safe for concurrent use.
func (t *Template) WrapWithSeed(next transport.Link, seed uint64) transport.Link {
	if seed == 0 {
		seed = t.seed
	}
	if seed == 0 {
		seed = randomSeed()
	}
	return &shaper{
		next:      next,
		quantiles: t.quantiles,
		levels:    t.levels,
		maxDelay:  t.maxDelay,
		rng:       rand.New(rand.NewSource(int64(seed))),
		now:       time.Now,
		sleep:     sleepContext,
	}
}

type shaper struct {
	next      transport.Link
	quantiles []float64
	levels    []float64
	maxDelay  time.Duration

	mu       sync.Mutex
	lastSend time.Time
	rng      *rand.Rand

	// Testing hooks; Wrap always sets them, so the zero value is unusable.
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
}

func (s *shaper) WritePacket(ctx context.Context, p []byte) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	return s.next.WritePacket(ctx, p)
}

func (s *shaper) WritePackets(ctx context.Context, ps [][]byte) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	return s.next.WritePackets(ctx, ps)
}

func (s *shaper) ReadPacket(ctx context.Context) ([]byte, error) {
	return s.next.ReadPacket(ctx)
}

func (s *shaper) ReadPackets(ctx context.Context) ([][]byte, error) {
	return s.next.ReadPackets(ctx)
}

func (s *shaper) Props() transport.LinkProps { return s.next.Props() }
func (s *shaper) Close() error               { return s.next.Close() }

// wait delays so that the gap since the previous write is at least one
// IAT sample, clamped by maxDelay. The first write is not delayed: the
// "previous packet" before a fresh session belongs to a different flow.
//
// wait holds mu across the sleep so that concurrent writes are serialised
// into a single stream of IAT-shaped gaps rather than racing; the Link
// contract allows concurrent WritePacket callers.
func (s *shaper) wait(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	var d time.Duration
	if !s.lastSend.IsZero() {
		iat := SampleIAT(s.quantiles, s.levels, s.rng)
		if iat > s.maxDelay {
			iat = s.maxDelay
		}
		if elapsed := now.Sub(s.lastSend); elapsed < iat {
			d = iat - elapsed
		}
	}
	if d > 0 {
		if err := s.sleep(ctx, d); err != nil {
			return err
		}
	}
	s.lastSend = s.now()
	return nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// randomSeed draws a non-zero seed from crypto/rand. The PRNG it seeds is
// not a secret-keeping generator; the point is only that sequences differ
// across links and restarts.
func randomSeed() uint64 {
	var b [8]byte
	for {
		if _, err := cryptorand.Read(b[:]); err != nil {
			return uint64(time.Now().UnixNano()) | 1
		}
		if v := binary.LittleEndian.Uint64(b[:]); v != 0 {
			return v
		}
	}
}

func validateLevels(l []float64, n int) error {
	if l == nil {
		return nil
	}
	if len(l) != n {
		return fmt.Errorf("%d levels for %d quantiles", len(l), n)
	}
	for i, v := range l {
		switch {
		case math.IsNaN(v) || v < 0 || v > 1:
			return fmt.Errorf("level[%d]=%v not in [0,1]", i, v)
		case i > 0 && v <= l[i-1]:
			return fmt.Errorf("level[%d]=%v not above level[%d]=%v", i, v, i-1, l[i-1])
		}
	}
	return nil
}

func validateQuantiles(q []float64) error {
	if len(q) == 0 {
		return errors.New("empty IAT quantiles")
	}
	prev := 0.0
	for i, v := range q {
		switch {
		case math.IsNaN(v):
			return fmt.Errorf("quantile[%d] is NaN", i)
		case math.IsInf(v, 0):
			return fmt.Errorf("quantile[%d] is Inf", i)
		case v < 0:
			return fmt.Errorf("quantile[%d]=%v is negative", i, v)
		case i > 0 && v < prev:
			return fmt.Errorf("quantile[%d]=%v < quantile[%d]=%v (not sorted)", i, v, i-1, prev)
		}
		prev = v
	}
	return nil
}
