// Package config loads the TOML configuration of a node and a client,
// fills in defaults and validates everything before anything starts.
//
// Decoding is strict: a key the program does not know (a typo, an option
// from a newer version) is an error, not a silently ignored line.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/Felpair/marevo/internal/keys"
)

// Tunnel describes the TUN interface.
type Tunnel struct {
	Name    string `toml:"name"`
	Address string `toml:"address"` // own address with prefix, e.g. 10.77.0.1/24
	MTU     int    `toml:"mtu"`
	Offload bool   `toml:"offload"`
}

// UDP controls batching on the UDP socket (see transport.UDPOptions).
type UDP struct {
	Batch int  `toml:"batch"`
	GSO   bool `toml:"gso"`
	GRO   bool `toml:"gro"`
}

// Egress is the node's exit to the internet.
type Egress struct {
	Enabled        bool   `toml:"enabled"`
	WAN            string `toml:"wan"`
	BlockTCP       []int  `toml:"block_tcp"`
	ClientToClient bool   `toml:"client_to_client"`
}

// Observability: metrics and profiling endpoints, both off when empty.
type Observability struct {
	MetricsListen string `toml:"metrics_listen"`
	PprofListen   string `toml:"pprof_listen"`
}

// Peer is one client allowed to connect to a node.
type Peer struct {
	Name      string `toml:"name"`
	PublicKey string `toml:"public_key"`
	Address   string `toml:"address"` // tunnel address, e.g. 10.77.0.2
}

// Node is the configuration of marevo-node.
type Node struct {
	Listen         string        `toml:"listen"`
	PrivateKeyFile string        `toml:"private_key_file"`
	Tunnel         Tunnel        `toml:"tunnel"`
	UDP            UDP           `toml:"udp"`
	Egress         Egress        `toml:"egress"`
	Observability  Observability `toml:"observability"`
	// PeersFile is an optional file in the old "<key> <ip> [name]" format;
	// its entries are added to Peers.
	PeersFile string `toml:"peers_file"`
	Peers     []Peer `toml:"peer"`
}

// Client is the configuration of marevo-client.
type Client struct {
	Server          string        `toml:"server"`
	ServerPublicKey string        `toml:"server_public_key"`
	PrivateKeyFile  string        `toml:"private_key_file"`
	Tunnel          Tunnel        `toml:"tunnel"`
	UDP             UDP           `toml:"udp"`
	Route           string        `toml:"route"` // all | subnet
	KillSwitch      bool          `toml:"kill_switch"`
	AllowLAN        bool          `toml:"allow_lan"`
	DNS             []string      `toml:"dns"`
	Observability   Observability `toml:"observability"`
}

// Defaults; they match the flags of the binaries.
const (
	DefaultListen = ":51820"
	DefaultTun    = "marevo0"
	DefaultMTU    = 1360
	DefaultBatch  = 32
)

func defaultTunnel(addr string) Tunnel {
	return Tunnel{Name: DefaultTun, Address: addr, MTU: DefaultMTU, Offload: true}
}

func defaultUDP() UDP { return UDP{Batch: DefaultBatch, GSO: true, GRO: true} }

// DefaultNode returns a node configuration with every default filled in.
func DefaultNode() Node {
	return Node{
		Listen:         DefaultListen,
		PrivateKeyFile: "node.key",
		Tunnel:         defaultTunnel("10.77.0.1/24"),
		UDP:            defaultUDP(),
		Egress:         Egress{Enabled: true, BlockTCP: []int{25}},
	}
}

// DefaultClient returns a client configuration with every default filled in.
func DefaultClient() Client {
	return Client{
		PrivateKeyFile: "client.key",
		Tunnel:         defaultTunnel("10.77.0.2/24"),
		UDP:            defaultUDP(),
		Route:          "all",
		KillSwitch:     true,
		AllowLAN:       true,
	}
}

// LoadNode reads a node configuration over the defaults. It does not
// validate; call Validate after applying command-line overrides.
func LoadNode(path string) (Node, error) {
	c := DefaultNode()
	err := decode(path, &c)
	return c, err
}

// LoadClient reads a client configuration over the defaults.
func LoadClient(path string) (Client, error) {
	c := DefaultClient()
	err := decode(path, &c)
	return c, err
}

func decode(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// Decoding from a string (not a stream) keeps the input, so syntax
	// errors can show the line and column.
	md, err := toml.Decode(string(raw), v)
	if err != nil {
		var perr toml.ParseError
		if errors.As(err, &perr) {
			return fmt.Errorf("%s: %s", path, perr.ErrorWithPosition())
		}
		return fmt.Errorf("%s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		names := make([]string, len(und))
		for i, k := range und {
			names[i] = k.String()
		}
		return fmt.Errorf("%s: unknown keys: %s", path, strings.Join(names, ", "))
	}
	return nil
}

// errs collects validation problems so the user sees all of them at once.
type errs []string

func (e *errs) add(format string, a ...any) { *e = append(*e, fmt.Sprintf(format, a...)) }

func (e errs) err() error {
	if len(e) == 0 {
		return nil
	}
	return errors.New("config:\n  - " + strings.Join(e, "\n  - "))
}

func (t Tunnel) validate(e *errs) netip.Prefix {
	if t.Name == "" || len(t.Name) > 15 {
		e.add("tunnel.name must be 1–15 characters, got %q", t.Name)
	}
	if t.MTU < 576 || t.MTU > 1360 {
		e.add("tunnel.mtu must be 576–1360 (one packet per UDP datagram), got %d", t.MTU)
	}
	p, err := netip.ParsePrefix(t.Address)
	if err != nil || !p.Addr().Is4() {
		e.add("tunnel.address must be an IPv4 address with prefix like 10.77.0.1/24, got %q", t.Address)
		return netip.Prefix{}
	}
	return p
}

func (u UDP) validate(e *errs) {
	if u.Batch < 1 || u.Batch > 256 {
		e.add("udp.batch must be 1–256, got %d", u.Batch)
	}
}

func validListen(addr string) bool {
	if addr == "" {
		return true
	}
	_, err := netip.ParseAddrPort(addr)
	if err == nil {
		return true
	}
	// ":port" form
	if strings.HasPrefix(addr, ":") {
		_, err = netip.ParseAddrPort("0.0.0.0" + addr)
		return err == nil
	}
	return false
}

func (o Observability) validate(e *errs) {
	if !validListen(o.MetricsListen) {
		e.add("observability.metrics_listen must be host:port, got %q", o.MetricsListen)
	}
	if !validListen(o.PprofListen) {
		e.add("observability.pprof_listen must be host:port, got %q", o.PprofListen)
	}
}

// PeerEntry is a validated peer.
type PeerEntry struct {
	Name string
	Key  [32]byte
	IP   netip.Addr
}

// Validate checks the node configuration and returns the tunnel prefix and
// the full list of peers (including those from PeersFile).
func (c Node) Validate() (netip.Prefix, []PeerEntry, error) {
	var e errs
	if !validListen(c.Listen) || c.Listen == "" {
		e.add("listen must be host:port or :port, got %q", c.Listen)
	}
	if c.PrivateKeyFile == "" {
		e.add("private_key_file is required")
	}
	prefix := c.Tunnel.validate(&e)
	c.UDP.validate(&e)
	c.Observability.validate(&e)
	for _, p := range c.Egress.BlockTCP {
		if p < 1 || p > 65535 {
			e.add("egress.block_tcp: port %d out of range", p)
		}
	}

	peers := append([]Peer(nil), c.Peers...)
	if c.PeersFile != "" {
		fromFile, err := readPeersFile(c.PeersFile)
		if err != nil {
			e.add("%v", err)
		}
		peers = append(peers, fromFile...)
	}
	entries := validatePeers(peers, prefix, &e)
	if len(entries) == 0 && len(e) == 0 {
		e.add("no peers: add [[peer]] sections or peers_file")
	}
	return prefix, entries, e.err()
}

func validatePeers(peers []Peer, prefix netip.Prefix, e *errs) []PeerEntry {
	var out []PeerEntry
	byKey := map[[32]byte]string{}
	byIP := map[netip.Addr]string{}
	if prefix.IsValid() {
		byIP[prefix.Addr()] = "the node itself"
	}
	byName := map[string]bool{}
	for i, p := range peers {
		where := fmt.Sprintf("peer %d (%q)", i+1, p.Name)
		k, err := keys.Decode(p.PublicKey)
		if err != nil {
			e.add("%s: public_key: %v", where, err)
			continue
		}
		ip, err := netip.ParseAddr(p.Address)
		if err != nil || !ip.Is4() {
			e.add("%s: address must be an IPv4 address, got %q", where, p.Address)
			continue
		}
		if prefix.IsValid() && !prefix.Masked().Contains(ip) {
			e.add("%s: address %v is outside the tunnel network %v", where, ip, prefix.Masked())
			continue
		}
		if other, dup := byIP[ip]; dup {
			e.add("%s: address %v is already used by %s", where, ip, other)
			continue
		}
		if other, dup := byKey[k]; dup {
			e.add("%s: public_key is already used by %s", where, other)
			continue
		}
		name := p.Name
		if name == "" {
			name = ip.String()
		}
		if byName[name] {
			e.add("%s: name %q is used twice", where, name)
			continue
		}
		byKey[k], byIP[ip], byName[name] = where, where, true
		out = append(out, PeerEntry{Name: name, Key: k, IP: ip})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out
}

// readPeersFile reads the old format: "<key> <ip> [name]" per line, '#'
// starts a comment.
func readPeersFile(path string) ([]Peer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("peers_file: %w", err)
	}
	defer f.Close()
	var out []Peer
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		fields := strings.Fields(text)
		switch len(fields) {
		case 0:
			continue
		case 2, 3:
		default:
			return nil, fmt.Errorf("%s:%d: want \"<key> <ip> [name]\"", path, line)
		}
		p := Peer{PublicKey: fields[0], Address: fields[1]}
		if len(fields) == 3 {
			p.Name = fields[2]
		}
		out = append(out, p)
	}
	return out, sc.Err()
}

// ClientResolved is a validated client configuration.
type ClientResolved struct {
	Server    netip.AddrPort
	ServerKey [32]byte
	Prefix    netip.Prefix
}

// Validate checks the client configuration.
func (c Client) Validate() (ClientResolved, error) {
	var e errs
	var r ClientResolved
	var err error
	if r.Server, err = netip.ParseAddrPort(c.Server); err != nil {
		e.add("server must be IP:port, got %q", c.Server)
	}
	if r.ServerKey, err = keys.Decode(c.ServerPublicKey); err != nil {
		e.add("server_public_key: %v", err)
	}
	if c.PrivateKeyFile == "" {
		e.add("private_key_file is required")
	}
	r.Prefix = c.Tunnel.validate(&e)
	c.UDP.validate(&e)
	c.Observability.validate(&e)
	if c.Route != "all" && c.Route != "subnet" {
		e.add("route must be \"all\" or \"subnet\", got %q", c.Route)
	}
	for _, d := range c.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			e.add("dns: %q is not an IP address", d)
		}
	}
	return r, e.err()
}
