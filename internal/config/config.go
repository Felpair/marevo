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
	"math"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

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
	// NodeID labels this process in the marevo_build_info metric, so a
	// multi-node Prometheus can tell instances apart. Empty: the hostname.
	NodeID string `toml:"node_id"`
}

// ID returns the configured node id, or the hostname when unset.
func (o Observability) ID() string {
	if o.NodeID != "" {
		return o.NodeID
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "unknown"
}

// NodeH2 is the node's HTTP/2 listener (ADR-0004). Empty Listen: off.
type NodeH2 struct {
	Listen     string `toml:"listen"`      // e.g. ":443"
	CertFile   string `toml:"cert_file"`   // PEM certificate chain
	KeyFile    string `toml:"key_file"`    // PEM private key
	Path       string `toml:"path"`        // tunnel path, default "/"
	CookieName string `toml:"cookie_name"` // knock cookie, default "sid"
	// KnockSecret is a shared passphrase (same on client and node) that keys
	// the knock token, hiding the H2 endpoint from scanners. Empty falls back
	// to a secret derived from the node's public key, which is NOT secret —
	// set this for the knock to actually hide the endpoint.
	KnockSecret string `toml:"knock_secret"`
	// Cover is the operator's own site that every non-tunnel request is
	// proxied to, e.g. "http://127.0.0.1:8080". Empty: plain 404.
	Cover string `toml:"cover"`
}

// NodeStream is the node's plain-TCP stream listener. Empty Listen: off.
// The connection-level obfuscator (obfs4, …) is selected by [obfs].stream;
// with none it is plain TCP carrying the Noise session.
type NodeStream struct {
	Listen string `toml:"listen"` // e.g. ":8443"
}

// ClientH2 is the client side of the HTTP/2 transport.
type ClientH2 struct {
	URL        string `toml:"url"`         // https://host[:port]/path
	CAFile     string `toml:"ca_file"`     // extra CA (self-signed node); empty: system roots
	ServerName string `toml:"server_name"` // TLS name, default: the URL's host
	CookieName string `toml:"cookie_name"` // default "sid"
	// KnockSecret must match the node's; empty falls back to the public-key
	// derived secret (not secret — see NodeH2.KnockSecret).
	KnockSecret string `toml:"knock_secret"`
	// Fingerprint is the browser whose TLS ClientHello the client sends:
	// "chrome" (default), "firefox", "safari", or "go" (Go's own TLS stack,
	// recognisable; for debugging only).
	Fingerprint string `toml:"fingerprint"`
}

// Peer is one client allowed to connect to a node.
type Peer struct {
	Name      string `toml:"name"`
	PublicKey string `toml:"public_key"`
	Address   string `toml:"address"` // tunnel address, e.g. 10.77.0.2
}

// Obfs configures obfuscation. Empty/disabled means exact passthrough: the
// wire stays byte-identical to a build without obfs. Modules and Stream are
// resolved by name against the obfs registry, so a ready-made obfuscator and
// a self-written one plug in the same way.
type Obfs struct {
	ProfileFile  string            `toml:"profile_file"`  // traffic-shape profile; required when pad = true
	Pad          bool              `toml:"pad"`           // per-datagram size padding
	Modules      []string          `toml:"modules"`       // datagram ObfsModule names, applied in order
	Params       map[string]string `toml:"params"`        // free-form params for the datagram modules
	Stream       string            `toml:"stream"`        // StreamObfuscator name (stream transports); "" / "none" = passthrough
	StreamParams map[string]string `toml:"stream_params"` // free-form params for the stream obfuscator
}

func (o Obfs) validate(e *errs) {
	if o.Pad && o.ProfileFile == "" {
		e.add("obfs.pad is on but obfs.profile_file is empty")
	}
	if len(o.Modules) > 0 && o.ProfileFile == "" {
		e.add("obfs.modules set but obfs.profile_file is empty (the built-in modules are profile-driven)")
	}
	// Catch malformed datagram-module params early with a clear message. The
	// semantic upper bound on max_delay_ms (relative to the session keepalive)
	// is enforced in the shaper's NewTemplate: the config layer does not carry
	// the session timers, so here we only check well-formedness.
	if v, ok := o.Params["max_delay_ms"]; ok && v != "" {
		if n, err := strconv.Atoi(v); err != nil || n < 0 {
			e.add("obfs.params.max_delay_ms must be a non-negative integer, got %q", v)
		}
	}
	if v, ok := o.Params["seed"]; ok && v != "" {
		if _, err := strconv.ParseUint(v, 10, 64); err != nil {
			e.add("obfs.params.seed must be a non-negative integer, got %q", v)
		}
	}
	if v, ok := o.Params["pacing"]; ok && v != "" && v != "burst" && v != "paced" {
		e.add("obfs.params.pacing must be \"burst\" or \"paced\", got %q", v)
	}
	if v, ok := o.Params["cover_ms"]; ok && v != "" {
		if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 60000 {
			e.add("obfs.params.cover_ms must be an integer in 0..60000, got %q", v)
		}
	}
}

// Rekey configures client-driven session rekeying (REKEY-SPEC.md §4). Durations
// are Go duration strings ("10m", "30s"); empty means off/default. All off by
// default, so rekey is opt-in until configured.
type Rekey struct {
	After      string `toml:"after"`       // rekey once the key is this old; empty = off
	Jitter     string `toml:"jitter"`      // random extra added to After, so peers desync
	AfterBytes uint64 `toml:"after_bytes"` // rekey after this many sent bytes; 0 = off
	Linger     string `toml:"linger"`      // old key keeps receiving this long; empty = 5s
	Backoff    string `toml:"backoff"`     // base wait after a failed attempt; empty = 5s
}

func (r Rekey) field(name, v string, e *errs) time.Duration {
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		e.add("rekey.%s must be a non-negative duration, got %q", name, v)
		return 0
	}
	return d
}

// Durations validates and returns the parsed durations (after, jitter, linger,
// backoff). Errors are collected into e.
func (r Rekey) Durations(e *errs) (after, jitter, linger, backoff time.Duration) {
	return r.field("after", r.After, e), r.field("jitter", r.Jitter, e),
		r.field("linger", r.Linger, e), r.field("backoff", r.Backoff, e)
}

// Resolve returns the parsed durations, assuming the config already passed
// validation (invalid strings resolve to 0).
func (r Rekey) Resolve() (after, jitter, linger, backoff time.Duration) {
	p := func(s string) time.Duration { d, _ := time.ParseDuration(s); return d }
	return p(r.After), p(r.Jitter), p(r.Linger), p(r.Backoff)
}

// Enabled reports whether any trigger is configured.
func (r Rekey) Enabled() bool { after, _, _, _ := r.Resolve(); return after > 0 || r.AfterBytes > 0 }

// Handshake tunes the node's UDP handshake admission limiter (УС-04).
type Handshake struct {
	Rate  float64 `toml:"rate"`  // max handshakes/sec before the DH; 0 = default (100)
	Burst int     `toml:"burst"` // bucket depth; 0 = 2×rate
}

// Node is the configuration of marevo-node.
type Node struct {
	Listen         string        `toml:"listen"`
	PrivateKeyFile string        `toml:"private_key_file"`
	Tunnel         Tunnel        `toml:"tunnel"`
	UDP            UDP           `toml:"udp"`
	Egress         Egress        `toml:"egress"`
	Observability  Observability `toml:"observability"`
	H2             NodeH2        `toml:"h2"`
	Stream         NodeStream    `toml:"stream"`
	Handshake      Handshake     `toml:"handshake"`
	// PeersFile is an optional file in the old "<key> <ip> [name]" format;
	// its entries are added to Peers.
	PeersFile string `toml:"peers_file"`
	Peers     []Peer `toml:"peer"`
	Obfs      Obfs   `toml:"obfs"`
}

// Client is the configuration of marevo-client.
type Client struct {
	Transport       string        `toml:"transport"` // udp | h2 | stream
	H2              ClientH2      `toml:"h2"`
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
	Obfs            Obfs          `toml:"obfs"`
	Rekey           Rekey         `toml:"rekey"`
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
		Transport:      "udp",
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
	if c.Listen == "" && c.H2.Listen == "" {
		e.add("nothing to listen on: set listen (UDP) and/or h2.listen")
	}
	if !validListen(c.Listen) {
		e.add("listen must be host:port or :port, got %q", c.Listen)
	}
	c.H2.validate(&e)
	if c.PrivateKeyFile == "" {
		e.add("private_key_file is required")
	}
	prefix := c.Tunnel.validate(&e)
	c.UDP.validate(&e)
	c.Observability.validate(&e)
	c.Obfs.validate(&e)
	if c.Handshake.Rate < 0 || math.IsNaN(c.Handshake.Rate) || math.IsInf(c.Handshake.Rate, 0) {
		e.add("handshake.rate must be a non-negative finite number, got %g", c.Handshake.Rate)
	}
	if c.Handshake.Burst < 0 {
		e.add("handshake.burst must be >= 0, got %d", c.Handshake.Burst)
	}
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

func (h NodeH2) validate(e *errs) {
	if h.Listen == "" {
		return
	}
	if !validListen(h.Listen) {
		e.add("h2.listen must be host:port or :port, got %q", h.Listen)
	}
	if h.CertFile == "" || h.KeyFile == "" {
		e.add("h2.cert_file and h2.key_file are required when h2.listen is set")
	}
	if h.Path != "" && !strings.HasPrefix(h.Path, "/") {
		e.add("h2.path must start with /, got %q", h.Path)
	}
	if h.Cover != "" {
		u, err := url.Parse(h.Cover)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			e.add("h2.cover must be an http(s) URL like http://127.0.0.1:8080, got %q", h.Cover)
		}
	}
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
	Server    netip.AddrPort // UDP transport only
	ServerKey [32]byte
	Prefix    netip.Prefix
	H2URL     *url.URL // h2 transport only
	H2Port    uint16   // port of H2URL, 443 if not given
}

// Validate checks the client configuration.
func (c Client) Validate() (ClientResolved, error) {
	var e errs
	var r ClientResolved
	var err error
	switch c.Transport {
	case "udp", "stream":
		if r.Server, err = netip.ParseAddrPort(c.Server); err != nil {
			e.add("server must be IP:port, got %q", c.Server)
		}
	case "h2":
		switch c.H2.Fingerprint {
		case "", "chrome", "firefox", "safari", "go":
		default:
			e.add("h2.fingerprint must be chrome, firefox, safari or go, got %q", c.H2.Fingerprint)
		}
		u, err := url.Parse(c.H2.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			e.add("h2.url must be https://host[:port]/path, got %q", c.H2.URL)
			break
		}
		r.H2URL, r.H2Port = u, 443
		if p := u.Port(); p != "" {
			var n int
			if _, err := fmt.Sscan(p, &n); err != nil || n < 1 || n > 65535 {
				e.add("h2.url: bad port %q", p)
			}
			r.H2Port = uint16(n)
		}
	default:
		e.add("transport must be \"udp\", \"h2\" or \"stream\", got %q", c.Transport)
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
	c.Obfs.validate(&e)
	c.Rekey.Durations(&e) // validates the duration strings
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
