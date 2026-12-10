//go:build !linux

package route

import "net/netip"

func Get(netip.Addr) (Route, error) { return Route{}, ErrUnsupported }
func Add(Route) error               { return ErrUnsupported }
func Delete(Route) error            { return ErrUnsupported }
