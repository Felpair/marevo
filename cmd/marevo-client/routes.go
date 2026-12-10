package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"strings"

	"github.com/Felpair/marevo/internal/route"
	"github.com/Felpair/marevo/internal/tun"
)

// routeAll sends all IPv4 traffic into the tunnel.
//
// Instead of replacing the default route it adds 0.0.0.0/1 and 128.0.0.0/1
// through the TUN: together they cover everything and, being more specific
// than 0.0.0.0/0, win over the existing default route without removing
// it. The node's own address gets a /32 route through the original path,
// otherwise the tunnel's packets would try to enter the tunnel itself.
//
// While the client reconnects the routes stay in place, so traffic is
// dropped rather than leaking outside the tunnel. The /1 routes disappear
// with the TUN interface; the /32 is removed by the returned cleanup.
func routeAll(log *slog.Logger, dev tun.Device, server netip.Addr) (func(), error) {
	ifc, err := net.InterfaceByName(dev.Name())
	if err != nil {
		return nil, err
	}
	orig, err := route.Get(server)
	if err != nil {
		return nil, fmt.Errorf("no route to the node %v: %w", server, err)
	}
	if orig.IfIndex == ifc.Index {
		return nil, fmt.Errorf("the node %v is routed into the tunnel itself", server)
	}

	host := route.Route{Dst: netip.PrefixFrom(server, 32), Gateway: orig.Gateway, IfIndex: orig.IfIndex}
	created := false
	switch err := route.Add(host); {
	case err == nil:
		created = true
	case errors.Is(err, route.ErrExists):
		// Someone already pinned the node's address; keep theirs.
	default:
		return nil, fmt.Errorf("route to the node: %w", err)
	}
	cleanup := func() {
		if created {
			if err := route.Delete(host); err != nil && !errors.Is(err, route.ErrNoRoute) {
				log.Warn("remove route to the node", "err", err)
			}
		}
	}

	for _, p := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := route.Add(route.Route{Dst: netip.MustParsePrefix(p), IfIndex: ifc.Index}); err != nil {
			cleanup()
			return nil, fmt.Errorf("route %s: %w", p, err)
		}
	}
	via := "on-link"
	if orig.Gateway.IsValid() {
		via = orig.Gateway.String()
	}
	log.Info("all IPv4 traffic goes through the tunnel", "node_route_via", via)
	return cleanup, nil
}

// useDNS points systemd-resolved at the given servers for every domain
// ("~.") on the tunnel interface, so names are resolved through the tunnel
// and not by the local network's resolver.
func useDNS(ifname string, servers []string) (func(), error) {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return nil, errors.New("-dns needs systemd-resolved (resolvectl not found)")
	}
	for _, s := range servers {
		if _, err := netip.ParseAddr(s); err != nil {
			return nil, fmt.Errorf("-dns: %w", err)
		}
	}
	steps := [][]string{
		append([]string{"dns", ifname}, servers...),
		{"domain", ifname, "~."},
		{"default-route", ifname, "true"},
	}
	revert := func() { _ = runCmd("resolvectl", "revert", ifname) }
	for _, args := range steps {
		if err := runCmd("resolvectl", args...); err != nil {
			revert()
			return nil, err
		}
	}
	return revert, nil
}

func runCmd(name string, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
