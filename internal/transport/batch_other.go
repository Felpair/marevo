//go:build !(linux && (amd64 || arm64))

package transport

import (
	"sync/atomic"
	"syscall"
)

// Batching is implemented for 64-bit Linux only; elsewhere every datagram
// is its own system call.
type batchState struct{}

func newBatchState(syscall.RawConn, UDPOptions) (*batchState, UDPOptions) {
	return nil, UDPOptions{Batch: 1}
}

func (*batchState) gsoOn() bool { return false }

func (*batchState) read(syscall.RawConn, *atomic.Uint64) ([]Datagram, error) { return nil, nil }

func (*batchState) write(syscall.RawConn, []Datagram) error { return nil }
