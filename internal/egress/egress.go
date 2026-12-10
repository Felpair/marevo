// Package egress lets tunnel clients reach the internet through the node:
// it turns on IPv4 forwarding and installs an nftables table with NAT
// (masquerade), MSS clamping and exit rules.
//
// Packet filtering and NAT stay in the kernel; this package only builds
// the ruleset and applies it atomically with `nft -f -`. Everything lives
// in one table, "inet marevo", which is replaced as a whole on start and
// deleted on Close, so the host's own firewall rules are never touched.
package egress

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/Felpair/marevo/internal/route"
)

const (
	tableName   = "marevo"
	forwardPath = "/proc/sys/net/ipv4/ip_forward"
)

// Config describes the exit.
type Config struct {
	// Tun is the node's TUN interface.
	Tun string
	// Subnet is the tunnel network; only these sources are forwarded.
	Subnet netip.Prefix
	// WAN is the interface towards the internet. Empty: the interface of
	// the default route.
	WAN string
	// BlockTCPPorts are destination ports clients may not reach (ТЗ, exit
	// rules: 25 against spam from the node's address).
	BlockTCPPorts []uint16
	// ClientToClient allows clients to reach each other through the node.
	ClientToClient bool
}

// Egress is an active exit; Close undoes it.
type Egress struct {
	cfg        Config
	oldForward []byte
}

// Enable applies the ruleset and turns on forwarding.
func Enable(cfg Config) (*Egress, error) {
	if cfg.Tun == "" || !cfg.Subnet.IsValid() {
		return nil, errors.New("egress: Tun and Subnet are required")
	}
	cfg.Subnet = cfg.Subnet.Masked()
	if cfg.WAN == "" {
		wan, err := defaultInterface()
		if err != nil {
			return nil, err
		}
		cfg.WAN = wan
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, errors.New("egress: nft not found (install nftables)")
	}

	if err := nft(Ruleset(cfg)); err != nil {
		return nil, err
	}
	old, err := os.ReadFile(forwardPath)
	if err != nil {
		_ = deleteTable()
		return nil, err
	}
	if err := os.WriteFile(forwardPath, []byte("1\n"), 0o644); err != nil {
		_ = deleteTable()
		return nil, fmt.Errorf("egress: enable forwarding: %w", err)
	}
	return &Egress{cfg: cfg, oldForward: old}, nil
}

// WAN is the interface traffic leaves through.
func (e *Egress) WAN() string { return e.cfg.WAN }

// Close removes the table and restores the previous forwarding setting.
func (e *Egress) Close() error {
	err := deleteTable()
	if werr := os.WriteFile(forwardPath, e.oldForward, 0o644); err == nil {
		err = werr
	}
	return err
}

// Ruleset renders the nftables script. It first creates and deletes the
// table so that applying it again replaces the old version atomically.
func Ruleset(cfg Config) string {
	var b strings.Builder
	q := func(s string) string { return `"` + s + `"` }
	tun, wan, subnet := q(cfg.Tun), q(cfg.WAN), cfg.Subnet.String()

	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", tableName, tableName)
	fmt.Fprintf(&b, "table inet %s {\n", tableName)

	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority filter; policy accept;\n")
	// A client may only send from the tunnel subnet (session layer already
	// pins each client to its address; this is the second line of defence).
	fmt.Fprintf(&b, "\t\tiifname %s ip saddr != %s drop\n", tun, subnet)
	if !cfg.ClientToClient {
		fmt.Fprintf(&b, "\t\tiifname %s oifname %s drop\n", tun, tun)
	}
	if ports := portSet(cfg.BlockTCPPorts); ports != "" {
		fmt.Fprintf(&b, "\t\tiifname %s tcp dport %s reject with tcp reset\n", tun, ports)
	}
	// TCP through the tunnel must not announce segments bigger than the
	// tunnel MTU allows, or large downloads stall on PMTU black holes.
	fmt.Fprintf(&b, "\t\tiifname %s tcp flags syn tcp option maxseg size set rt mtu\n", tun)
	fmt.Fprintf(&b, "\t\toifname %s tcp flags syn tcp option maxseg size set rt mtu\n", tun)
	b.WriteString("\t}\n")

	b.WriteString("\tchain postrouting {\n")
	b.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "\t\tip saddr %s oifname %s masquerade\n", subnet, wan)
	b.WriteString("\t}\n")

	b.WriteString("}\n")
	return b.String()
}

func portSet(ports []uint16) string {
	if len(ports) == 0 {
		return ""
	}
	p := append([]uint16(nil), ports...)
	sort.Slice(p, func(i, j int) bool { return p[i] < p[j] })
	s := make([]string, 0, len(p))
	for i, v := range p {
		if i > 0 && v == p[i-1] {
			continue
		}
		s = append(s, fmt.Sprint(v))
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

func nft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("egress: nft: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func deleteTable() error {
	return nft(fmt.Sprintf("table inet %s\ndelete table inet %s\n", tableName, tableName))
}

// defaultInterface finds the interface of the default route by asking the
// kernel how it would reach a public address.
func defaultInterface() (string, error) {
	r, err := route.Get(netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		return "", fmt.Errorf("egress: no default route, set the WAN interface: %w", err)
	}
	ifc, err := net.InterfaceByIndex(r.IfIndex)
	if err != nil {
		return "", err
	}
	return ifc.Name, nil
}
