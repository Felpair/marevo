package session

import (
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
)

// AEAD (ChaCha20-Poly1305) dominates the data path once batching and TUN
// offload are in place (~35% of node CPU, ADR-0002), and it ran in the
// single reader/sender goroutine. Seal and Open are pure — they do not
// touch the CipherState's counter and the cipher itself is immutable — so
// a batch of packets can be encrypted or decrypted across cores. Only the
// AEAD is parallel; the replay window, counters and frame dispatch stay in
// one goroutine, in receive order, so nothing else needs locking.

// cryptoWorkers caps the fan-out. GOMAXPROCS is the natural limit; more
// goroutines than cores only add scheduling cost.
// cryptoWorkers: default 1 (serial). On the 2-core hardware available for
// testing, fanning AEAD across cores gave no throughput gain and a small
// regression (memory-bandwidth-bound cipher plus goroutine overhead at the
// batch size we use), so parallelism is opt-in and should be measured on
// the target node. MAREVO_CRYPTO_WORKERS=N pins N workers;
// MAREVO_CRYPTO_WORKERS=auto uses one per core (capped at 16).
var cryptoWorkers = func() int {
	v, ok := os.LookupEnv("MAREVO_CRYPTO_WORKERS")
	if !ok {
		return 1
	}
	if v == "auto" {
		n := runtime.GOMAXPROCS(0)
		if n > 16 {
			n = 16
		}
		if n < 1 {
			n = 1
		}
		return n
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 1 {
		return n
	}
	return 1
}()

// parallelMin is the batch size below which the work does not pay for the
// goroutines: small batches (and the low-latency interactive case) run
// inline, which also keeps single-core builds free of goroutine churn.
const parallelMin = 8

// parallelFor runs fn(i) for i in [0,n) across up to cryptoWorkers
// goroutines and waits. fn(i) and fn(j) must be independent (they are:
// each works on its own packet and buffer slot). Small n runs inline.
func parallelFor(n int, fn func(i int)) {
	w := cryptoWorkers
	if n < parallelMin || w <= 1 {
		for i := 0; i < n; i++ {
			fn(i)
		}
		return
	}
	if w > n {
		w = n
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(w)
	for k := 0; k < w; k++ {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1 // dynamic queue: balances uneven work
				if i >= n {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}
