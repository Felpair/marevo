package session

import (
	"testing"
	"time"
)

func TestHSLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	clock := func() time.Time { return now }
	l := newHSLimiter(10, 5, clock) // 10/s, burst 5

	// Burst: first 5 allowed immediately, 6th throttled.
	for i := 0; i < 5; i++ {
		if !l.allow() {
			t.Fatalf("burst token %d denied", i)
		}
	}
	if l.allow() {
		t.Fatal("6th handshake allowed, burst should be exhausted")
	}

	// After 0.3s at 10/s, 3 more tokens refill.
	now = now.Add(300 * time.Millisecond)
	for i := 0; i < 3; i++ {
		if !l.allow() {
			t.Fatalf("refilled token %d denied", i)
		}
	}
	if l.allow() {
		t.Fatal("token allowed beyond refill")
	}

	// Refill never exceeds burst.
	now = now.Add(10 * time.Second)
	got := 0
	for l.allow() {
		got++
		if got > 100 {
			t.Fatal("tokens exceed burst cap")
		}
	}
	if got != 5 {
		t.Fatalf("refill capped at %d tokens, want burst 5", got)
	}
}

func TestHSLimiterDisabled(t *testing.T) {
	var nilLimiter *hsLimiter
	if !nilLimiter.allow() {
		t.Fatal("nil limiter must allow")
	}
	l := newHSLimiter(0, 0, time.Now) // rate 0 = disabled
	for i := 0; i < 1000; i++ {
		if !l.allow() {
			t.Fatal("rate-0 limiter should never throttle")
		}
	}
}
