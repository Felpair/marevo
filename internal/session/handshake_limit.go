package session

import (
	"math"
	"sync"
	"time"
)

// defaultHandshakeRate is handshakes/second allowed before the DH when the
// operator sets no limit. Generous: a handful of peers rekeying every few
// minutes is well under 1/s, so this never throttles legitimate use.
const defaultHandshakeRate = 100

// hsLimiter is a token-bucket rate limiter for handshake processing. The node
// reads all UDP packets in one goroutine and runs each init's X25519 work
// inline (two DHs before the client is even known), so a flood of init packets
// would starve the data path for every live session. The limiter caps how much
// of that work the reader will do per second: inits beyond the budget are
// dropped cheaply, before any DH, keeping the reader responsive (УС-04).
//
// This is a global budget, not per-source: with a single serial reader the
// goal is to bound total handshake CPU, and UDP source addresses can be
// spoofed anyway. A generous rate never throttles legitimate clients (a
// handful of peers rekey every few minutes); it only clips a flood.
type hsLimiter struct {
	mu     sync.Mutex
	rate   float64 // tokens per second; <= 0 disables the limiter
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newHSLimiter(rate float64, burst int, now func() time.Time) *hsLimiter {
	if now == nil {
		now = time.Now
	}
	return &hsLimiter{rate: rate, burst: float64(burst), tokens: float64(burst), last: now(), now: now}
}

// allow reports whether one handshake may be processed now, consuming a token.
// A nil or non-positive-rate limiter always allows.
func (l *hsLimiter) allow() bool {
	if l == nil || l.rate <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if elapsed := t.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens = math.Min(l.burst, l.tokens+elapsed*l.rate)
		l.last = t
	}
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	return false
}
