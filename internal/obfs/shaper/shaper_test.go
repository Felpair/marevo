package shaper

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/transport"
)

type stubLink struct {
	mu     sync.Mutex
	writes [][]byte
	closed bool
}

func (l *stubLink) WritePacket(_ context.Context, p []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.writes = append(l.writes, append([]byte(nil), p...))
	return nil
}
func (l *stubLink) WritePackets(ctx context.Context, ps [][]byte) error {
	for _, p := range ps {
		if err := l.WritePacket(ctx, p); err != nil {
			return err
		}
	}
	return nil
}
func (l *stubLink) ReadPacket(context.Context) ([]byte, error)    { return nil, errors.New("stub") }
func (l *stubLink) ReadPackets(context.Context) ([][]byte, error) { return nil, errors.New("stub") }
func (l *stubLink) Props() transport.LinkProps                    { return transport.LinkProps{} }
func (l *stubLink) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	return nil
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	slept  time.Duration
	ctxErr error
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctxErr != nil {
		return c.ctxErr
	}
	c.now = c.now.Add(d)
	c.slept += d
	return nil
}

func (c *fakeClock) totalSlept() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.slept
}

func newShaperWithClock(t *testing.T, q []float64, cfg Config, clock *fakeClock) *shaper {
	t.Helper()
	tmpl, err := NewTemplate(q, cfg)
	if err != nil {
		t.Fatalf("NewTemplate: %v", err)
	}
	s := tmpl.Wrap(&stubLink{}).(*shaper)
	s.now = clock.Now
	s.sleep = clock.Sleep
	return s
}

func TestSampleIATConstant(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 100; i++ {
		if got := SampleIAT([]float64{5, 5, 5}, rng); got != 5*time.Millisecond {
			t.Fatalf("got %v, want 5ms", got)
		}
	}
}

func TestSampleIATBounds(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	q := []float64{0.2, 1.0, 4.0, 12.0, 40.0}
	for i := 0; i < 10_000; i++ {
		d := SampleIAT(q, rng)
		if d < 200*time.Microsecond || d > 40*time.Millisecond {
			t.Fatalf("sample %v out of [0.2ms, 40ms]", d)
		}
	}
}

func TestNewTemplateValidation(t *testing.T) {
	cases := []struct {
		name string
		q    []float64
		cfg  Config
	}{
		{"empty", nil, Config{}},
		{"negative maxdelay", []float64{1}, Config{MaxDelay: -time.Millisecond}},
		{"nan", []float64{1, mathNaN()}, Config{}},
		{"negative", []float64{-1, 1}, Config{}},
		{"unsorted", []float64{2, 1}, Config{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewTemplate(tc.q, tc.cfg); err == nil {
				t.Fatal("want error, got nil")
			}
		})
	}
}

// mathNaN avoids importing "math" just for one value.
func mathNaN() float64 {
	var f float64
	return f / f
}

func TestFirstWriteNoDelay(t *testing.T) {
	clock := newFakeClock()
	s := newShaperWithClock(t, []float64{5, 5, 5}, Config{}, clock)

	if err := s.WritePacket(context.Background(), []byte{1}); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	if got := clock.totalSlept(); got != 0 {
		t.Fatalf("first write slept %v, want 0", got)
	}
}

func TestSecondWriteDelayed(t *testing.T) {
	clock := newFakeClock()
	s := newShaperWithClock(t, []float64{5, 5, 5}, Config{}, clock)

	_ = s.WritePacket(context.Background(), []byte{1})
	_ = s.WritePacket(context.Background(), []byte{2})
	if got := clock.totalSlept(); got != 5*time.Millisecond {
		t.Fatalf("slept %v, want 5ms", got)
	}
}

func TestMaxDelayCaps(t *testing.T) {
	clock := newFakeClock()
	// Quantiles say 1s, MaxDelay caps at 10ms.
	s := newShaperWithClock(t, []float64{1000, 1000, 1000},
		Config{MaxDelay: 10 * time.Millisecond}, clock)

	_ = s.WritePacket(context.Background(), []byte{1})
	_ = s.WritePacket(context.Background(), []byte{2})
	if got := clock.totalSlept(); got != 10*time.Millisecond {
		t.Fatalf("slept %v, want 10ms", got)
	}
}

func TestContextCancelDuringSleep(t *testing.T) {
	clock := newFakeClock()
	s := newShaperWithClock(t, []float64{50, 50, 50}, Config{}, clock)

	_ = s.WritePacket(context.Background(), []byte{1})
	clock.ctxErr = context.Canceled
	if err := s.WritePacket(context.Background(), []byte{2}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestWritePacketsDelayedAsBatch(t *testing.T) {
	clock := newFakeClock()
	s := newShaperWithClock(t, []float64{10, 10, 10}, Config{}, clock)

	_ = s.WritePackets(context.Background(), [][]byte{{1}, {2}, {3}})
	_ = s.WritePackets(context.Background(), [][]byte{{4}, {5}})
	if got := clock.totalSlept(); got != 10*time.Millisecond {
		t.Fatalf("slept %v, want 10ms (one delay per WritePackets call)", got)
	}
}

func TestSeedDeterministic(t *testing.T) {
	// Two shapers with the same seed and same call sequence must sleep
	// exactly the same amounts.
	run := func() []time.Duration {
		clock := newFakeClock()
		s := newShaperWithClock(t,
			[]float64{0.2, 1, 4, 12, 40}, Config{Seed: 42, MaxDelay: MaxDelayLimit}, clock)
		var sleeps []time.Duration
		var prev time.Duration
		for i := 0; i < 20; i++ {
			_ = s.WritePacket(context.Background(), []byte{byte(i)})
			sleeps = append(sleeps, clock.totalSlept()-prev)
			prev = clock.totalSlept()
		}
		return sleeps
	}
	a, b := run(), run()
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("i=%d: %v != %v", i, a[i], b[i])
		}
	}
}

func TestMaxDelayLimitRejected(t *testing.T) {
	_, err := NewTemplate([]float64{1}, Config{MaxDelay: MaxDelayLimit + time.Millisecond})
	if err == nil {
		t.Fatal("want error for MaxDelay > MaxDelayLimit, got nil")
	}
}

func TestMaxDelayAtLimitAccepted(t *testing.T) {
	if _, err := NewTemplate([]float64{1}, Config{MaxDelay: MaxDelayLimit}); err != nil {
		t.Fatalf("MaxDelay = MaxDelayLimit should be accepted: %v", err)
	}
}

func TestWrapWithSeedDeterministic(t *testing.T) {
	tmpl, err := NewTemplate([]float64{0.2, 1, 4, 12, 40}, Config{MaxDelay: MaxDelayLimit})
	if err != nil {
		t.Fatal(err)
	}
	seq := func(seed uint64) []time.Duration {
		s := tmpl.WrapWithSeed(&stubLink{}, seed).(*shaper)
		q := make([]time.Duration, 64)
		for i := range q {
			q[i] = SampleIAT(tmpl.quantiles, s.rng)
		}
		return q
	}
	a, b := seq(42), seq(42)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("seed=42 not deterministic at i=%d: %v != %v", i, a[i], b[i])
		}
	}
}

func TestWrapWithSeedDifferentSeeds(t *testing.T) {
	tmpl, err := NewTemplate([]float64{0.2, 1, 4, 12, 40}, Config{MaxDelay: MaxDelayLimit})
	if err != nil {
		t.Fatal(err)
	}
	seq := func(seed uint64) []time.Duration {
		s := tmpl.WrapWithSeed(&stubLink{}, seed).(*shaper)
		q := make([]time.Duration, 64)
		for i := range q {
			q[i] = SampleIAT(tmpl.quantiles, s.rng)
		}
		return q
	}
	a, b := seq(1), seq(2)
	same := 0
	for i := range a {
		if a[i] == b[i] {
			same++
		}
	}
	// 64 samples from a continuous distribution: coincident samples are
	// possible but rare. A handful is noise; a dozen would mean the seeds
	// did not diverge.
	if same > 4 {
		t.Fatalf("seeds 1 and 2 produced %d/64 equal samples; want sequences to diverge", same)
	}
}

func TestWrapWithSeedZeroUsesTemplateSeed(t *testing.T) {
	tmpl, err := NewTemplate([]float64{0.2, 1, 4, 12, 40}, Config{Seed: 7, MaxDelay: MaxDelayLimit})
	if err != nil {
		t.Fatal(err)
	}
	wrap := tmpl.Wrap(&stubLink{}).(*shaper)
	withZero := tmpl.WrapWithSeed(&stubLink{}, 0).(*shaper)
	for i := 0; i < 32; i++ {
		a := SampleIAT(tmpl.quantiles, wrap.rng)
		b := SampleIAT(tmpl.quantiles, withZero.rng)
		if a != b {
			t.Fatalf("i=%d: Wrap=%v, WrapWithSeed(0)=%v; want same", i, a, b)
		}
	}
}
