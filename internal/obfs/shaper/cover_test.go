package shaper

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/transport"
)

func TestPacedSpacesEveryPacket(t *testing.T) {
	clock := newFakeClock()
	s := newShaperWithClock(t, []float64{10, 10, 10}, Config{Pacing: PacingPaced}, clock)
	link := s.next.(*stubLink)

	_ = s.WritePackets(context.Background(), [][]byte{{1}, {2}, {3}})
	_ = s.WritePackets(context.Background(), [][]byte{{4}, {5}})
	// Burst would sleep once (10ms, before the second batch); paced sleeps
	// before every packet but the first: 4 x 10ms.
	if got := clock.totalSlept(); got != 40*time.Millisecond {
		t.Fatalf("slept %v, want 40ms (one gap per packet)", got)
	}
	if len(link.writes) != 5 {
		t.Fatalf("%d packets written, want 5", len(link.writes))
	}
}

func TestPacingValidated(t *testing.T) {
	if _, err := NewTemplate([]float64{1}, Config{Pacing: "smooth"}); err == nil {
		t.Error("unknown pacing accepted")
	}
	for _, c := range []time.Duration{-time.Millisecond, MaxCover + time.Millisecond} {
		if _, err := NewTemplate([]float64{1}, Config{Cover: c}); err == nil {
			t.Errorf("cover %v accepted", c)
		}
	}
}

// timedLink records the time of every packet written.
type timedLink struct {
	stubLink
	mu    sync.Mutex
	times []time.Time
	kinds []byte
}

func (l *timedLink) WritePacket(ctx context.Context, p []byte) error {
	l.mu.Lock()
	l.times = append(l.times, time.Now())
	l.kinds = append(l.kinds, p[0])
	l.mu.Unlock()
	return nil
}

func (l *timedLink) WritePackets(ctx context.Context, ps [][]byte) error {
	for _, p := range ps {
		_ = l.WritePacket(ctx, p)
	}
	return nil
}

func (l *timedLink) snapshot() ([]time.Time, []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.times...), append([]byte(nil), l.kinds...)
}

const (
	kindReal  = 'R'
	kindCover = 'C'
)

func coverSource(stop *atomic.Bool) transport.CoverSource {
	return func() ([]byte, error) {
		if stop != nil && stop.Load() {
			return nil, errors.New("closed")
		}
		return []byte{kindCover}, nil
	}
}

func newCoverShaper(t *testing.T, q []float64, cover time.Duration) (*shaper, *timedLink) {
	t.Helper()
	tmpl, err := NewTemplate(q, Config{Cover: cover, MaxDelay: MaxDelayLimit})
	if err != nil {
		t.Fatal(err)
	}
	l := &timedLink{}
	s := tmpl.Wrap(l).(*shaper)
	t.Cleanup(func() { s.Close() })
	return s, l
}

func gapsMS(ts []time.Time) []float64 {
	var g []float64
	for i := 1; i < len(ts); i++ {
		g = append(g, float64(ts[i].Sub(ts[i-1]))/float64(time.Millisecond))
	}
	sort.Float64s(g)
	return g
}

func TestCoverFillsGapsThenStops(t *testing.T) {
	// Constant 5ms gaps, cover for 150ms after the last real write.
	s, l := newCoverShaper(t, []float64{5, 5}, 150*time.Millisecond)
	s.SetCover(coverSource(nil))
	if err := s.WritePacket(context.Background(), []byte{kindReal}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	times, kinds := l.snapshot()
	covers := 0
	for _, k := range kinds {
		if k == kindCover {
			covers++
		}
	}
	// ~150ms / 5ms = 30 cover packets; timers on a loaded box are late, not
	// early, so allow fewer but never more than the window permits.
	if covers < 15 || covers > 31 {
		t.Fatalf("%d cover packets, want about 30 (150ms window / 5ms gaps)", covers)
	}
	if last := times[len(times)-1].Sub(times[0]); last > 200*time.Millisecond {
		t.Fatalf("cover went on for %v after the last real write, window is 150ms", last)
	}
	if g := gapsMS(times); g[0] < 4.5 {
		t.Fatalf("shortest gap %.2fms, below the profile's 5ms", g[0])
	}

	// A new real write restarts cover after the idle period.
	before := len(kinds)
	_ = s.WritePacket(context.Background(), []byte{kindReal})
	time.Sleep(60 * time.Millisecond)
	if _, k := l.snapshot(); len(k)-before < 5 {
		t.Fatalf("cover did not resume after a real write: %d new packets", len(k)-before)
	}
}

func TestCoverStopsWhenSourceRemovedOrFails(t *testing.T) {
	s, l := newCoverShaper(t, []float64{2, 2}, 10*time.Second)
	s.SetCover(coverSource(nil))
	_ = s.WritePacket(context.Background(), []byte{kindReal})
	time.Sleep(30 * time.Millisecond)
	s.SetCover(nil) // session closed
	waitUntil(t, func() bool { return !s.coverRun.Load() })
	_, k1 := l.snapshot()
	time.Sleep(30 * time.Millisecond)
	if _, k2 := l.snapshot(); len(k2) != len(k1) {
		t.Fatalf("cover kept going after SetCover(nil): %d -> %d", len(k1), len(k2))
	}

	// A source that starts failing (session closed under us) also ends it.
	var stop atomic.Bool
	s.SetCover(coverSource(&stop))
	_ = s.WritePacket(context.Background(), []byte{kindReal})
	time.Sleep(20 * time.Millisecond)
	stop.Store(true)
	waitUntil(t, func() bool { return !s.coverRun.Load() })
}

func TestCoverMatchesProfileWhereDelayOnlyCannot(t *testing.T) {
	// Profile gaps 2..10ms (median 6ms); real traffic only every 40ms. A
	// delay-only shaper can never produce gaps shorter than the traffic's
	// own; with cover the wire gaps follow the profile.
	q := []float64{2, 4, 6, 8, 10}
	run := func(cover time.Duration) []float64 {
		s, l := newCoverShaper(t, q, cover)
		s.SetCover(coverSource(nil))
		for i := 0; i < 15; i++ {
			_ = s.WritePacket(context.Background(), []byte{kindReal})
			time.Sleep(40 * time.Millisecond)
		}
		s.SetCover(nil)
		times, _ := l.snapshot()
		return gapsMS(times)
	}
	med := func(g []float64) float64 { return g[len(g)/2] }

	delayOnly := run(0)
	withCover := run(time.Second)
	t.Logf("median gap: delay-only %.1fms (n=%d), cover %.1fms (n=%d), profile 6ms",
		med(delayOnly), len(delayOnly), med(withCover), len(withCover))
	if med(delayOnly) < 35 {
		t.Errorf("delay-only median %.1fms, expected ~40ms (the traffic's own gaps)", med(delayOnly))
	}
	if m := med(withCover); m < 5 || m > 9 {
		t.Errorf("cover median %.1fms, want ~6ms (profile median)", m)
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(2 * time.Millisecond)
	}
}
