// Package tun opens a layer-3 TUN interface and moves raw IP packets
// between it and the program. Only Linux is supported; on other systems
// Open returns ErrUnsupported so the rest of the code still builds.
package tun

import (
	"errors"
	"net/netip"
)

var ErrUnsupported = errors.New("tun: not supported on this OS")

// DefaultMTU fits one IP packet into one UDP datagram of
// transport.DefaultDatagramPayload (1400): 1400 − 32 (session header and
// AEAD tag) − 8 (frame header) = 1360.
const DefaultMTU = 1360

// Config describes the interface to create.
type Config struct {
	// Name of the interface, at most 15 bytes. Empty lets the kernel pick.
	Name string
	// MTU of the interface; 0 means DefaultMTU.
	MTU int
	// Addr is the interface address with its subnet, e.g. 10.77.0.2/24.
	// The kernel adds the route to the subnet. IPv4 only for now.
	Addr netip.Prefix
	// Offload enables IFF_VNET_HDR with checksum offload and TSO: the
	// kernel exchanges TCP superpackets of up to 64 KB with us.
	Offload bool
}

// Device is an open TUN interface. Each Read returns exactly one IP packet
// and each Write must contain exactly one. Read and Write may be used from
// different goroutines; Close unblocks a pending Read.
type Device interface {
	Name() string
	MTU() int
	Read(p []byte) (int, error)
	// ReadBatch blocks for the first packet, then takes every packet that
	// is already queued, up to len(bufs) — without waiting for more. It
	// returns how many it read; sizes[i] is the length of bufs[i].
	ReadBatch(bufs [][]byte, sizes []int) (int, error)
	Write(p []byte) (int, error)
	// WriteBatch writes several packets; with offload, consecutive TCP
	// segments of one flow are merged into one write.
	WriteBatch(pkts [][]byte) error
	// Offload reports whether TCP superpackets are in use.
	Offload() bool
	Close() error
}
