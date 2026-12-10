// Package route reads and changes the kernel routing table over rtnetlink.
// It is a small, self-contained rtnetlink client: just enough to ask "how
// would the kernel reach X" and to add or remove IPv4 routes.
package route

import (
	"errors"
	"net/netip"
)

var (
	ErrUnsupported = errors.New("route: not supported on this OS")
	ErrExists      = errors.New("route: route already exists")
	ErrNoRoute     = errors.New("route: no route to destination")
)

// Route is an IPv4 route in the main table.
type Route struct {
	Dst     netip.Prefix
	Gateway netip.Addr // zero value: directly connected (on-link)
	IfIndex int        // outgoing interface
}
