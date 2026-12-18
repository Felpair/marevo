// Package shaper implements an obfs.ObfsModule that shapes the timing of
// outgoing packets after the inter-arrival distribution captured in a
// profile. It shapes the sending side only, and it never delays a write by
// more than Config.MaxDelay, so session keepalive and handshake timings are
// preserved.
//
// Model: after every emission the shaper draws the gap to the next one from
// the profile. A real write that comes earlier is held until that moment.
// If nothing comes by then and cover is on (Config.Cover), a cover packet —
// a sealed padding-only data packet built by the session — goes out at that
// moment instead. With cover, while traffic is active, the gaps on the wire
// follow the profile; without cover the shaper can only stretch gaps, and
// what an observer sees is max(natural gap, sampled gap).
//
// Pacing: in "burst" mode (default) a batched WritePackets is one emission:
// the whole batch waits for one gap and leaves together, which keeps
// sendmmsg/GSO and throughput. In "paced" mode every packet of a batch is
// its own emission with its own gap: closest to the profile, but throughput
// is capped at one packet per sampled gap.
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
	"sync/atomic"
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
	// Pacing is PacingBurst (default, "") or PacingPaced.
	Pacing string
	// Cover, if positive, fills gaps with cover packets for this long after
	// the last real packet; after that the link falls silent until the next
	// real write. Zero (default) sends no cover: the shaper only delays.
	// Cover costs bandwidth (on average one packet per mean profile gap)
	// and needs a link whose session provides cover packets
	// (transport.CoverSink); on other links it has no effect.
	Cover time.Duration
}

// Pacing modes.
const (
	PacingBurst = "burst"
	PacingPaced = "paced"
)

// MaxCover bounds Config.Cover. Cover is meant to bridge pauses inside an
// active flow, not to keep an idle link busy.
const MaxCover = time.Minute

// MinCoverGap is the shortest gap before a cover packet. Profiles often
// carry near-zero quantiles (back-to-back packets in the capture); taken
// literally they would turn the cover loop into a flood. Real bursts still
// produce short gaps; only cover is held to this floor (at most 5000 cover
// packets per second, and only within Config.Cover of real traffic).
const MinCoverGap = 200 * time.Microsecond

// Template is an immutable, per-session factory for a shaper. It is the
// obfs.ObfsModule implementation: NewTemplate validates the configuration
// once, and Wrap returns a fresh shaper for each link.
type Template struct {
	quantiles []float64
	levels    []float64 // nil = uniform grid
	maxDelay  time.Duration
	seed      uint64 // 0 = random per link
	paced     bool
	cover     time.Duration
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
	switch cfg.Pacing {
	case "", PacingBurst, PacingPaced:
	default:
		return nil, fmt.Errorf("shaper: pacing %q: want %q or %q", cfg.Pacing, PacingBurst, PacingPaced)
	}
	if cfg.Cover < 0 || cfg.Cover > MaxCover {
		return nil, fmt.Errorf("shaper: cover %v out of range 0..%v", cfg.Cover, MaxCover)
	}
	return &Template{
		quantiles: quantilesMS,
		levels:    cfg.Levels,
		maxDelay:  cfg.MaxDelay,
		seed:      cfg.Seed,
		paced:     cfg.Pacing == PacingPaced,
		cover:     cfg.Cover,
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
		paced:     t.paced,
		coverFor:  t.cover,
		rng:       rand.New(rand.NewSource(int64(seed))),
		now:       time.Now,
		sleep:     sleepContext,
		kick:      make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
}

type shaper struct {
	next      transport.Link
	quantiles []float64
	levels    []float64
	maxDelay  time.Duration
	paced     bool
	coverFor  time.Duration

	// mu serialises emissions (real writes and cover) into one stream of
	// shaped gaps; the Link contract allows concurrent writers. It is held
	// across the sleep and the write. It is never held while calling the
	// cover source, which takes session locks.
	mu       sync.Mutex
	lastEmit time.Time     // last packet (real or cover) handed to next
	lastReal time.Time     // last real write
	gap      time.Duration // drawn gap from lastEmit to the next emission
	emits    uint64        // emission counter, to detect a lost cover slot
	rng      *rand.Rand

	cover     atomic.Pointer[transport.CoverSource]
	coverRun  atomic.Bool
	kick      chan struct{} // wakes the cover loop after a real write
	done      chan struct{}
	closeOnce sync.Once

	// Testing hooks; Wrap always sets them, so the zero value is unusable.
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
}

func (s *shaper) WritePacket(ctx context.Context, p []byte) error {
	return s.emit(ctx, func() error { return s.next.WritePacket(ctx, p) })
}

func (s *shaper) WritePackets(ctx context.Context, ps [][]byte) error {
	if !s.paced || len(ps) <= 1 {
		return s.emit(ctx, func() error { return s.next.WritePackets(ctx, ps) })
	}
	for _, p := range ps {
		if err := s.emit(ctx, func() error { return s.next.WritePacket(ctx, p) }); err != nil {
			return err
		}
	}
	return nil
}

func (s *shaper) ReadPacket(ctx context.Context) ([]byte, error) {
	return s.next.ReadPacket(ctx)
}

func (s *shaper) ReadPackets(ctx context.Context) ([][]byte, error) {
	return s.next.ReadPackets(ctx)
}

func (s *shaper) Props() transport.LinkProps { return s.next.Props() }

func (s *shaper) Close() error {
	s.closeOnce.Do(func() { close(s.done) })
	return s.next.Close()
}

// SetCover implements transport.CoverSink. The session calls it with its
// cover source when it starts and with nil when it closes. Non-blocking.
func (s *shaper) SetCover(src transport.CoverSource) {
	if src == nil {
		s.cover.Store(nil)
		s.wake()
		return
	}
	s.cover.Store(&src)
	if s.coverFor > 0 && s.coverRun.CompareAndSwap(false, true) {
		go s.coverLoop()
	}
}

func (s *shaper) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// emit performs one real emission: it waits until the drawn gap since the
// previous emission has passed, writes, and draws the next gap. The first
// write is not delayed: the "previous packet" before a fresh session
// belongs to a different flow.
func (s *shaper) emit(ctx context.Context, write func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastEmit.IsZero() {
		if d := s.lastEmit.Add(s.gap).Sub(s.now()); d > 0 {
			if err := s.sleep(ctx, d); err != nil {
				return err
			}
		}
	}
	if err := write(); err != nil {
		return err
	}
	now := s.now()
	s.lastEmit, s.lastReal = now, now
	s.advance()
	s.wake()
	return nil
}

// advance draws the next gap; mu held.
func (s *shaper) advance() {
	iat := SampleIAT(s.quantiles, s.levels, s.rng)
	if iat > s.maxDelay {
		iat = s.maxDelay
	}
	s.gap = iat
	s.emits++
}

// coverLoop sends a cover packet whenever a drawn gap runs out with no real
// write, for coverFor after the last real write. It runs while a cover
// source is set and the link is open, one goroutine per link.
func (s *shaper) coverLoop() {
	defer s.coverRun.Store(false)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		srcp := s.cover.Load()
		if srcp == nil {
			return
		}
		s.mu.Lock()
		active := !s.lastReal.IsZero() && s.now().Sub(s.lastReal) < s.coverFor
		due := s.lastEmit.Add(max(s.gap, MinCoverGap))
		slot := s.emits
		s.mu.Unlock()

		if !active {
			// Idle: wait for the next real write (or shutdown).
			select {
			case <-s.kick:
				continue
			case <-s.done:
				return
			}
		}
		if d := due.Sub(s.now()); d > 0 {
			timer.Reset(d)
			select {
			case <-timer.C:
			case <-s.kick:
				if !timer.Stop() {
					<-timer.C
				}
				continue // a real write moved the schedule
			case <-s.done:
				return
			}
		}

		// Build outside mu: the source seals with session keys and may take
		// session locks that are also held around link writes.
		pkt, err := (*srcp)()
		if err != nil {
			s.cover.CompareAndSwap(srcp, nil)
			return // session closed
		}
		s.mu.Lock()
		if s.emits == slot { // nobody emitted meanwhile: the slot is ours
			if err := s.next.WritePacket(context.Background(), pkt); err == nil {
				s.lastEmit = s.now()
				s.advance()
			}
		}
		s.mu.Unlock()
	}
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
