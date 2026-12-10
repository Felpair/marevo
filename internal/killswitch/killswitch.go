// Package killswitch keeps a client's traffic inside the tunnel. It installs
// an nftables table on the client that rejects every outgoing packet except
// those through the TUN interface, the tunnel's own packets to the node,
// DHCP and (optionally) the directly connected local network. All IPv6
// except link-local is rejected, since the tunnel carries IPv4 only.
//
// The table outlives the process on purpose: if the client crashes, the
// machine stays offline instead of silently leaking. It is removed on a
// normal exit, by the next start (which replaces it) or by Remove.
package killswitch

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/Felpair/marevo/internal/nft"
)

const table = "marevo_client"

// Config describes what may leave the machine outside the tunnel.
type Config struct {
	Tun    string         // TUN interface: everything through it is allowed
	Server netip.AddrPort // the node: packets to it carry the tunnel
	Proto  string         // "udp" (default) or "tcp" (HTTP/2 transport)
	// LAN are directly connected networks that stay reachable (printers,
	// router admin page, SSH into the machine). Empty: no LAN access.
	LAN []netip.Prefix
}

// KillSwitch is an active kill switch; Close removes it.
type KillSwitch struct{}

// Enable installs (or atomically replaces) the kill switch table.
func Enable(cfg Config) (*KillSwitch, error) {
	if cfg.Tun == "" || !cfg.Server.IsValid() {
		return nil, errors.New("killswitch: Tun and Server are required")
	}
	if err := nft.Available(); err != nil {
		return nil, fmt.Errorf("killswitch: %w", err)
	}
	if err := nft.Apply(Ruleset(cfg)); err != nil {
		return nil, fmt.Errorf("killswitch: %w", err)
	}
	return &KillSwitch{}, nil
}

// Close removes the kill switch.
func (*KillSwitch) Close() error { return Remove() }

// Remove deletes the kill switch table, e.g. after a crash.
func Remove() error { return nft.DeleteTable("inet", table) }

// Ruleset renders the nftables script.
func Ruleset(cfg Config) string {
	var b strings.Builder
	b.WriteString(nft.ReplaceHeader("inet", table))
	fmt.Fprintf(&b, "table inet %s {\n", table)
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority filter; policy accept;\n")
	b.WriteString("\t\toifname \"lo\" accept\n")
	fmt.Fprintf(&b, "\t\toifname %s accept\n", nft.Quote(cfg.Tun))

	srv := cfg.Server.Addr().Unmap()
	family := "ip"
	if srv.Is6() {
		family = "ip6"
	}
	proto := cfg.Proto
	if proto != "tcp" {
		proto = "udp"
	}
	fmt.Fprintf(&b, "\t\t%s daddr %s %s dport %d accept\n", family, srv, proto, cfg.Server.Port())

	// DHCP keeps the physical interface's own address alive.
	b.WriteString("\t\tudp sport 68 udp dport 67 accept\n")
	// IPv6 neighbour discovery and other link-local traffic; nothing routed.
	b.WriteString("\t\tip6 daddr { fe80::/10, ff02::/16 } accept\n")

	var v4, v6 []string
	for _, p := range cfg.LAN {
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	if len(v4) > 0 {
		fmt.Fprintf(&b, "\t\tip daddr { %s } accept\n", strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "\t\tip6 daddr { %s } accept\n", strings.Join(v6, ", "))
	}

	// reject, not drop: programs fail at once instead of hanging on timeouts.
	b.WriteString("\t\tcounter reject with icmpx admin-prohibited\n")
	b.WriteString("\t}\n}\n")
	return b.String()
}

// ConnectedNetworks lists the IPv4 networks of the machine's interfaces
// that are up, except loopback and the excluded interface (the TUN).
func ConnectedNetworks(exclude string) ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if ifc.Name == exclude || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			p, err := netip.ParsePrefix(ipn.String())
			if err != nil || !p.Addr().Is4() {
				continue
			}
			out = append(out, p.Masked())
		}
	}
	return out, nil
}
