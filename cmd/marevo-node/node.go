package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Felpair/marevo/internal/config"
	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/debugsrv"
	"github.com/Felpair/marevo/internal/egress"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/keys"
	"github.com/Felpair/marevo/internal/metrics"
	"github.com/Felpair/marevo/internal/obfs"
	_ "github.com/Felpair/marevo/internal/obfs/builtin"
	"github.com/Felpair/marevo/internal/obfs/profile"
	"github.com/Felpair/marevo/internal/session"
	"github.com/Felpair/marevo/internal/status"
	"github.com/Felpair/marevo/internal/transport"
	"github.com/Felpair/marevo/internal/tun"
)

// peerTable is the set of allowed clients. It is replaced as a whole on
// reload, so readers never see a half-updated list.
type peerTable struct {
	byKey map[session.PeerKey]config.PeerEntry
	list  []config.PeerEntry
}

func newPeerTable(peers []config.PeerEntry) *peerTable {
	t := &peerTable{byKey: make(map[session.PeerKey]config.PeerEntry, len(peers)), list: peers}
	for _, p := range peers {
		t.byKey[session.PeerKey(p.Key)] = p
	}
	return t
}

type node struct {
	log    *slog.Logger
	load   func() (config.Node, error)
	key    crypto.KeyPair
	peers  atomic.Pointer[peerTable]
	router router
	srv    *session.Server            // nil when UDP is off
	conn   *transport.UDPConn         // nil when UDP is off
	h2     *transport.H2Server        // nil when HTTP/2 is off
	stream *transport.TCPStreamServer // nil when the stream transport is off
	dev    tun.Device
	pad    session.PadFunc                     // obfs size padding for node->client; nil = off
	wrap   func(transport.Link) transport.Link // obfs module chain for node->client links; nil = off
	sobf   obfs.StreamObfuscator               // stream-transport obfuscator; set when stream is on

	reloadOK, reloadFailed atomic.Uint64
	h2OK, h2Failed         atomic.Uint64
	streamOK, streamFailed atomic.Uint64
	h2Rej, streamRej       rejReasons
}

// rejReasons counts rejected handshakes on one transport by reason, so a
// failing client is visible without reading logs. The UDP path keeps its own
// per-reason counters in session.Server; this covers h2 and stream, which
// otherwise only had a single error total.
type rejReasons struct {
	unknownKey, clockSkew, timeout, malformed, obfs atomic.Uint64
}

// note categorizes a Noise handshake error from session.Respond.
func (c *rejReasons) note(err error) {
	switch {
	case errors.Is(err, session.ErrNotAuthorized):
		c.unknownKey.Add(1)
	case errors.Is(err, session.ErrClockSkew):
		c.clockSkew.Add(1)
	case errors.Is(err, context.DeadlineExceeded):
		c.timeout.Add(1)
	default:
		c.malformed.Add(1)
	}
}

// emit writes the counters as labeled series for one transport.
func (c *rejReasons) emit(e metrics.Emit, transport string) {
	e(float64(c.unknownKey.Load()), "transport", transport, "reason", "unknown_key")
	e(float64(c.clockSkew.Load()), "transport", transport, "reason", "clock_skew")
	e(float64(c.timeout.Load()), "transport", transport, "reason", "timeout")
	e(float64(c.malformed.Load()), "transport", transport, "reason", "malformed")
	e(float64(c.obfs.Load()), "transport", transport, "reason", "obfs")
}

// totals sums the reasons into a reason→count map, skipping zeros.
func (c *rejReasons) totals(into map[string]uint64) {
	for reason, v := range map[string]uint64{
		"unknown_key": c.unknownKey.Load(), "clock_skew": c.clockSkew.Load(),
		"timeout": c.timeout.Load(), "malformed": c.malformed.Load(), "obfs": c.obfs.Load(),
	} {
		into[reason] += v
	}
}

func (n *node) authorize(k session.PeerKey) bool {
	_, ok := n.peers.Load().byKey[k]
	return ok
}

func run(log *slog.Logger, load func() (config.Node, error)) error {
	cfg, err := load()
	if err != nil {
		return err
	}
	subnet, peers, err := cfg.Validate()
	if err != nil {
		return err
	}
	if err := debugsrv.Start(log, cfg.Observability.PprofListen); err != nil {
		return fmt.Errorf("pprof: %w", err)
	}
	key, err := keys.LoadPrivate(cfg.PrivateKeyFile)
	if err != nil {
		return err
	}

	n := &node{log: log, load: load, key: key, router: router{routes: map[netip.Addr]route{}}}
	n.peers.Store(newPeerTable(peers))

	n.dev, err = tun.Open(tun.Config{Name: cfg.Tunnel.Name, MTU: cfg.Tunnel.MTU, Addr: subnet, Offload: cfg.Tunnel.Offload})
	if err != nil {
		return err
	}
	defer n.dev.Close()

	if cfg.Egress.Enabled {
		ports := make([]uint16, len(cfg.Egress.BlockTCP))
		for i, p := range cfg.Egress.BlockTCP {
			ports[i] = uint16(p)
		}
		ex := egress.Config{Tun: n.dev.Name(), Subnet: subnet, WAN: cfg.Egress.WAN,
			BlockTCPPorts: ports, ClientToClient: cfg.Egress.ClientToClient}
		e, err := egress.Enable(ex)
		if err != nil {
			return err
		}
		defer func() {
			if err := e.Close(); err != nil {
				log.Warn("egress cleanup", "err", err)
			}
		}()
		log.Info("egress enabled", "wan", e.WAN(), "blocked_tcp", ports, "client_to_client", ex.ClientToClient)
	}

	var prof *profile.Profile
	if cfg.Obfs.ProfileFile != "" {
		p, perr := profile.Load(cfg.Obfs.ProfileFile)
		if perr != nil {
			return fmt.Errorf("obfs profile: %w", perr)
		}
		prof = p
	}
	if cfg.Obfs.Pad {
		n.pad = prof.PadFunc(profile.S2C)
		log.Info("obfs padding on", "profile", prof.Name, "dir", "s2c")
	}
	if mods, merr := obfs.Modules(cfg.Obfs.Modules, obfs.Options{Profile: prof, Dir: profile.S2C, Params: cfg.Obfs.Params}); merr != nil {
		return fmt.Errorf("obfs modules: %w", merr)
	} else if len(mods) > 0 {
		n.wrap = func(l transport.Link) transport.Link { return obfs.Chain(l, mods...) }
		log.Info("obfs modules on", "modules", cfg.Obfs.Modules, "dir", "s2c")
	}

	udp := transport.UDPOptions{Batch: cfg.UDP.Batch, GSO: cfg.UDP.GSO, GRO: cfg.UDP.GRO}
	if cfg.Listen != "" {
		if n.conn, err = transport.ListenUDPWith(cfg.Listen, udp); err != nil {
			return err
		}
		n.srv, err = session.NewServer(n.conn, session.ServerConfig{
			Static: key, Authorize: n.authorize, Pad: n.pad, WrapLink: n.wrap,
			HandshakeRate: cfg.Handshake.Rate, HandshakeBurst: cfg.Handshake.Burst,
		})
		if err != nil {
			return err
		}
		defer n.srv.Close()
	}
	if cfg.H2.Listen != "" {
		if cfg.H2.KnockSecret == "" {
			log.Warn("h2 knock_secret not set: endpoint-hiding token is derived from the public key and offers no protection against a scanner that has it; set [h2] knock_secret on client and node")
		}
		if n.h2, err = listenH2(cfg.H2, key); err != nil {
			return fmt.Errorf("h2: %w", err)
		}
		defer n.h2.Close()
		cover := cfg.H2.Cover
		if cover == "" {
			cover = "404"
		}
		log.Info("h2 listening", "addr", n.h2.Addr(), "path", orDefault(cfg.H2.Path, transport.DefaultH2Path), "cover", cover)
	}
	if cfg.Stream.Listen != "" {
		so, serr := obfs.Stream(cfg.Obfs.Stream, obfs.Options{Profile: prof, Dir: profile.S2C, Params: cfg.Obfs.StreamParams})
		if serr != nil {
			return fmt.Errorf("obfs stream: %w", serr)
		}
		n.sobf = so
		if n.stream, err = transport.ListenTCPStream(cfg.Stream.Listen); err != nil {
			return fmt.Errorf("stream: %w", err)
		}
		defer n.stream.Close()
		log.Info("stream listening", "addr", n.stream.Addr(), "obfuscator", so.Name())
	}

	obsStart := time.Now()
	statusRoutes := []metrics.Route{
		{Path: "/status", Handler: status.Page()},
		{Path: "/status.json", Handler: status.JSON(func() status.Snapshot {
			return n.statusSnapshot(cfg.Observability.ID(), obsStart)
		})},
	}
	if err := metrics.Serve(log, cfg.Observability.MetricsListen, n.registry(udp, cfg.Observability.ID()), statusRoutes...); err != nil {
		return fmt.Errorf("metrics: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	attrs := []any{"version", version, "tun", n.dev.Name(), "addr", subnet, "mtu", cfg.Tunnel.MTU,
		"pubkey", keys.Encode(key.Public), "peers", len(peers), "tun_offload", n.dev.Offload()}
	if n.conn != nil {
		rcv, snd := n.conn.Buffers()
		attrs = append(attrs, "udp_listen", n.conn.LocalAddr(), "udp_rcvbuf", rcv, "udp_sndbuf", snd,
			"udp", n.conn.Options().String())
	}
	if n.h2 != nil {
		attrs = append(attrs, "h2_listen", n.h2.Addr())
	}
	if n.stream != nil {
		attrs = append(attrs, "stream_listen", n.stream.Addr())
	}
	log.Info("node started", attrs...)

	errc := make(chan error, 3)
	go func() { errc <- n.tunToSessions(ctx, udp.Batch) }()
	if n.srv != nil {
		go func() { errc <- n.srv.Serve(ctx) }()
		go n.acceptLoop(ctx)
	}
	if n.h2 != nil {
		go n.h2Loop(ctx)
	}
	if n.stream != nil {
		go n.streamLoop(ctx)
	}

	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return nil
		case err := <-errc:
			return err
		case <-hup:
			n.reload()
		}
	}
}

// reload re-reads the configuration and applies the peer list. Other
// settings need a restart. Clients that were removed or whose address
// changed are disconnected; a broken file keeps the old list.
func (n *node) reload() {
	cfg, err := n.load()
	var peers []config.PeerEntry
	if err == nil {
		_, peers, err = cfg.Validate()
	}
	if err != nil {
		n.reloadFailed.Add(1)
		n.log.Error("reload failed, keeping the current peers", "err", err)
		return
	}
	old := n.peers.Load()
	t := newPeerTable(peers)
	n.peers.Store(t)
	n.reloadOK.Add(1)

	var added, removed []string
	for k, p := range t.byKey {
		if _, ok := old.byKey[k]; !ok {
			added = append(added, p.Name)
		}
	}
	for k, p := range old.byKey {
		if np, ok := t.byKey[k]; !ok || np.IP != p.IP {
			removed = append(removed, p.Name)
		}
	}
	for _, r := range n.router.snapshot() {
		if np, ok := t.byKey[session.PeerKey(r.peer.Key)]; !ok || np.IP != r.peer.IP {
			n.log.Info("disconnecting client removed by reload", "peer", r.peer.Name)
			r.s.Close()
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	n.log.Info("peers reloaded", "peers", len(peers), "added", added, "removed_or_changed", removed,
		"note", "only the peer list is applied without restart")
}

// route is one connected client.
type route struct {
	s    *session.Session
	peer config.PeerEntry
	via  string // "udp" or "h2"
}

// router maps tunnel addresses to sessions.
type router struct {
	mu     sync.RWMutex
	routes map[netip.Addr]route
}

// set installs a route; a previous session for the same address (the
// client reconnected, possibly over the other transport) is closed.
func (r *router) set(rt route) {
	r.mu.Lock()
	old, had := r.routes[rt.peer.IP]
	r.routes[rt.peer.IP] = rt
	r.mu.Unlock()
	if had && old.s != rt.s {
		old.s.Close()
	}
}

func (r *router) removeIf(ip netip.Addr, s *session.Session) {
	r.mu.Lock()
	if r.routes[ip].s == s {
		delete(r.routes, ip)
	}
	r.mu.Unlock()
}

func (r *router) get(ip netip.Addr) *session.Session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.routes[ip].s
}

func (r *router) snapshot() []route {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]route, 0, len(r.routes))
	for _, rt := range r.routes {
		out = append(out, rt)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].peer.IP.Less(out[j].peer.IP) })
	return out
}

func (n *node) acceptLoop(ctx context.Context) {
	for {
		s, err := n.srv.Accept(ctx)
		if err != nil {
			return
		}
		n.attach(ctx, s, "udp")
	}
}

// attach routes a fresh session to its client's tunnel address.
func (n *node) attach(ctx context.Context, s *session.Session, via string) {
	p, ok := n.peers.Load().byKey[s.Peer()]
	if !ok { // removed by a reload between handshake and here
		s.Close()
		return
	}
	n.router.set(route{s: s, peer: p, via: via})
	n.log.Info("client connected", "peer", p.Name, "ip", p.IP, "transport", via)
	go n.sessionToTun(ctx, s, p)
}

// h2Loop accepts HTTP/2 tunnel streams; each runs its own handshake, so a
// slow or silent client cannot hold up the others.
func (n *node) h2Loop(ctx context.Context) {
	for {
		rwc, addr, err := n.h2.Accept(ctx)
		if err != nil {
			return
		}
		go func() {
			var link transport.Link = transport.NewStreamLink(rwc)
			if n.wrap != nil {
				link = n.wrap(link)
			}
			hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			// A stream does not observe ctx while blocked in Read: closing
			// it is what enforces the handshake deadline.
			stop := context.AfterFunc(hctx, func() { link.Close() })
			s, err := session.Respond(hctx, link, session.RespondConfig{Static: n.key, Authorize: n.authorize, Pad: n.pad})
			timedOut := !stop()
			cancel()
			if err == nil && timedOut {
				s.Close()
				err = context.DeadlineExceeded
			}
			if err != nil {
				n.h2Failed.Add(1)
				n.h2Rej.note(err)
				link.Close()
				n.log.Debug("h2 handshake failed", "from", addr, "err", err)
				return
			}
			n.h2OK.Add(1)
			n.attach(ctx, s, "h2")
		}()
	}
}

// streamLoop accepts plain-TCP stream connections; each runs the
// connection-level obfuscator handshake (if any) and then its own Noise
// handshake in its own goroutine, so a slow or silent client cannot hold up
// the others.
func (n *node) streamLoop(ctx context.Context) {
	for {
		conn, addr, err := n.stream.Accept(ctx)
		if err != nil {
			return
		}
		go func() {
			// Bound the obfuscator handshake with a deadline on the raw conn
			// (a blocked Read does not observe ctx). Passthrough returns at
			// once, so the deadline is harmless there.
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			wc, werr := n.sobf.Server(ctx, conn)
			if werr != nil {
				n.streamFailed.Add(1)
				n.streamRej.obfs.Add(1)
				conn.Close()
				n.log.Debug("stream obfs handshake failed", "from", addr, "err", werr)
				return
			}
			_ = conn.SetDeadline(time.Time{}) // cleared; the Noise handshake has its own deadline
			var link transport.Link = transport.NewStreamLink(wc)
			if n.wrap != nil {
				link = n.wrap(link)
			}
			hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			stop := context.AfterFunc(hctx, func() { link.Close() })
			s, err := session.Respond(hctx, link, session.RespondConfig{Static: n.key, Authorize: n.authorize, Pad: n.pad})
			timedOut := !stop()
			cancel()
			if err == nil && timedOut {
				s.Close()
				err = context.DeadlineExceeded
			}
			if err != nil {
				n.streamFailed.Add(1)
				n.streamRej.note(err)
				link.Close()
				n.log.Debug("stream handshake failed", "from", addr, "err", err)
				return
			}
			n.streamOK.Add(1)
			n.attach(ctx, s, "stream")
		}()
	}
}

// listenH2 loads the certificate and starts the HTTP/2 listener with the
// operator's cover site behind it.
func listenH2(c config.NodeH2, key crypto.KeyPair) (*transport.H2Server, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	var fallback http.Handler
	if c.Cover != "" {
		u, err := url.Parse(c.Cover)
		if err != nil {
			return nil, err
		}
		fallback = httputil.NewSingleHostReverseProxy(u)
	}
	var knock []byte
	if c.KnockSecret != "" {
		knock = transport.SecretFromPassphrase(c.KnockSecret)
	}
	return transport.ListenH2(c.Listen, transport.H2ServerConfig{
		TLS:        &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ServerKey:  key.Public[:],
		Secret:     knock,
		Path:       c.Path,
		CookieName: c.CookieName,
		Fallback:   fallback,
	})
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// sessionToTun writes the client's IP packets into the TUN interface.
// A packet whose source is not the client's assigned address is dropped:
// a client must not be able to spoof another client's address.
func (n *node) sessionToTun(ctx context.Context, s *session.Session, p config.PeerEntry) {
	defer n.router.removeIf(p.IP, s)
	var pkts [][]byte
	for {
		fs, err := s.RecvBatch(ctx)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				st := s.Stats()
				n.log.Info("client disconnected", "peer", p.Name, "reason", err,
					"rx_bytes", st.RxBytes, "tx_bytes", st.TxBytes, "dropped_frames", st.DroppedFrames)
			}
			return
		}
		pkts = pkts[:0]
		for _, f := range fs {
			if f.Type != frame.IPPacket {
				continue
			}
			if src, ok := tun.Src(f.Payload); !ok || src != p.IP {
				n.log.Debug("dropped spoofed packet", "peer", p.Name, "src", src)
				continue
			}
			pkts = append(pkts, f.Payload)
		}
		if err := n.dev.WriteBatch(pkts); err != nil {
			n.log.Debug("tun write", "err", err)
		}
		clear(pkts)
	}
}

// tunToSessions routes packets from the TUN interface to the clients that
// own their destination addresses. Packets read in one batch are grouped
// per client and sent with one SendBatch each.
func (n *node) tunToSessions(ctx context.Context, batch int) error {
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, n.dev.MTU()+64)
	}
	sizes := make([]int, batch)
	groups := map[*session.Session][]frame.Frame{}
	var order []*session.Session
	for {
		cnt, err := n.dev.ReadBatch(bufs, sizes)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tun read: %w", err)
		}
		for i := 0; i < cnt; i++ {
			pkt := bufs[i][:sizes[i]]
			dst, ok := tun.Dst(pkt)
			if !ok || len(pkt) < 20 {
				continue
			}
			s := n.router.get(dst)
			if s == nil {
				continue // no client with this address (yet)
			}
			if _, seen := groups[s]; !seen {
				order = append(order, s)
			}
			groups[s] = append(groups[s], frame.Frame{Type: frame.IPPacket, Payload: pkt})
		}
		for _, s := range order {
			if err := s.SendBatch(ctx, groups[s]); err != nil {
				n.log.Debug("send to client", "err", err)
			}
			delete(groups, s)
		}
		order = order[:0]
	}
}

// registry describes everything /metrics shows. All values are read at
// scrape time. Per-peer counters belong to the current session and start
// from zero when a client reconnects; Prometheus rate() handles that.
// statusSnapshot gathers the live sessions for the /status page.
func (n *node) statusSnapshot(nodeID string, start time.Time) status.Snapshot {
	snap := status.Snapshot{
		NodeID: nodeID, Role: "node", Version: version,
		UptimeSeconds: time.Since(start).Seconds(),
	}
	for _, rt := range n.router.snapshot() {
		st := rt.s.Stats()
		snap.Sessions = append(snap.Sessions, status.Peer{
			Name: rt.peer.Name, Transport: rt.via, AgeSeconds: st.Age.Seconds(),
			RxBytes: st.RxBytes, TxBytes: st.TxBytes,
			RxPackets: st.RxPackets, TxPackets: st.TxPackets,
			RTTMillis: float64(st.RTT.Microseconds()) / 1000,
			Lost:      st.Lost, Invalid: st.Invalid, Replayed: st.Replayed,
			KeyAgeSeconds: st.KeyAge.Seconds(), Generation: st.Generation, Rekeying: st.Rekeying,
		})
	}
	snap.Rejects = n.rejectTotals()
	return snap
}

// rejectTotals aggregates handshake rejects across all transports by reason,
// most frequent first, skipping zeros.
func (n *node) rejectTotals() []status.RejectStat {
	by := map[string]uint64{}
	if n.srv != nil {
		st := n.srv.Stats()
		by["malformed"] += st.HandshakesBad
		by["unknown_key"] += st.HandshakesUnknownKey
		by["clock_skew"] += st.HandshakesClockSkew
		by["replay"] += st.HandshakesReplay
	}
	n.h2Rej.totals(by)
	n.streamRej.totals(by)
	out := make([]status.RejectStat, 0, len(by))
	for reason, count := range by {
		if count > 0 {
			out = append(out, status.RejectStat{Reason: reason, Count: count})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

func (n *node) registry(udp transport.UDPOptions, nodeID string) *metrics.Registry {
	r := metrics.NewRegistry()
	start := float64(time.Now().Unix())
	r.GaugeVec("marevo_build_info", "Version and active data path features.", func(e metrics.Emit) {
		udpInfo := "off"
		if n.conn != nil {
			udpInfo = n.conn.Options().String()
		}
		e(1, "version", version, "role", "node", "node_id", nodeID, "udp", udpInfo, "h2", fmt.Sprint(n.h2 != nil),
			"tun_offload", fmt.Sprint(n.dev.Offload()))
	})
	r.Gauge("marevo_start_time_seconds", "Unix time the process started.", func() float64 { return start })
	r.Gauge("marevo_peers_configured", "Clients allowed by the configuration.", func() float64 {
		return float64(len(n.peers.Load().list))
	})
	r.Gauge("marevo_sessions", "Connected clients.", func() float64 { return float64(len(n.router.snapshot())) })
	r.CounterVec("marevo_h2_handshakes_total", "Handshakes over HTTP/2 by result.", func(e metrics.Emit) {
		e(float64(n.h2OK.Load()), "result", "ok")
		e(float64(n.h2Failed.Load()), "result", "error")
	})
	r.CounterVec("marevo_stream_handshakes_total", "Handshakes over the TCP stream transport by result.", func(e metrics.Emit) {
		e(float64(n.streamOK.Load()), "result", "ok")
		e(float64(n.streamFailed.Load()), "result", "error")
	})
	r.CounterVec("marevo_handshakes_total", "UDP handshakes by result; rejected ones get no answer.", func(e metrics.Emit) {
		var st session.ServerStats
		if n.srv != nil {
			st = n.srv.Stats()
		}
		e(float64(st.HandshakesOK), "result", "ok")
		e(float64(st.HandshakesBad), "result", "malformed")
		e(float64(st.HandshakesUnknownKey), "result", "unknown_key")
		e(float64(st.HandshakesClockSkew), "result", "clock_skew")
		e(float64(st.HandshakesReplay), "result", "replay")
		e(float64(st.HandshakesThrottled), "result", "throttled")
		e(float64(st.HandshakesRetransmitted), "result", "retransmit")
	})
	r.CounterVec("marevo_handshake_rejected_total", "Rejected handshakes by transport and reason, across udp, h2 and stream.", func(e metrics.Emit) {
		var st session.ServerStats
		if n.srv != nil {
			st = n.srv.Stats()
		}
		e(float64(st.HandshakesBad), "transport", "udp", "reason", "malformed")
		e(float64(st.HandshakesUnknownKey), "transport", "udp", "reason", "unknown_key")
		e(float64(st.HandshakesClockSkew), "transport", "udp", "reason", "clock_skew")
		e(float64(st.HandshakesReplay), "transport", "udp", "reason", "replay")
		n.h2Rej.emit(e, "h2")
		n.streamRej.emit(e, "stream")
	})
	r.Counter("marevo_rekey_handshakes_total", "UDP rekey handshakes answered (a new key pair attached to a live session); counted when the response is sent, not when the rotation completes — see marevo_peer_rekeys_total for completed rotations.", func() float64 {
		if n.srv == nil {
			return 0
		}
		return float64(n.srv.Stats().Rekeys)
	})
	r.Counter("marevo_unknown_session_packets_total", "UDP data packets for a session the node does not have.",
		func() float64 {
			if n.srv == nil {
				return 0
			}
			return float64(n.srv.Stats().UnknownSessionPackets)
		})
	r.CounterVec("marevo_config_reloads_total", "Configuration reloads (SIGHUP).", func(e metrics.Emit) {
		e(float64(n.reloadOK.Load()), "result", "ok")
		e(float64(n.reloadFailed.Load()), "result", "error")
	})
	r.GaugeVec("marevo_peer_connected", "1 if the client is connected; transport is udp, h2, stream or none.", func(e metrics.Emit) {
		via := map[netip.Addr]string{}
		for _, rt := range n.router.snapshot() {
			via[rt.peer.IP] = rt.via
		}
		for _, p := range n.peers.Load().list {
			t, on := via[p.IP]
			if !on {
				t = "none"
			}
			e(metrics.Bool(on), "peer", p.Name, "transport", t)
		}
	})
	perPeer := func(name, help string, v func(session.Stats) float64, gauge bool) {
		fn := func(e metrics.Emit) {
			for _, rt := range n.router.snapshot() {
				e(v(rt.s.Stats()), "peer", rt.peer.Name)
			}
		}
		if gauge {
			r.GaugeVec(name, help, fn)
		} else {
			r.CounterVec(name, help, fn)
		}
	}
	perPeer("marevo_peer_rx_bytes_total", "Bytes received from the client (on the wire).", func(s session.Stats) float64 { return float64(s.RxBytes) }, false)
	perPeer("marevo_peer_tx_bytes_total", "Bytes sent to the client (on the wire).", func(s session.Stats) float64 { return float64(s.TxBytes) }, false)
	perPeer("marevo_peer_rx_packets_total", "Packets received from the client.", func(s session.Stats) float64 { return float64(s.RxPackets) }, false)
	perPeer("marevo_peer_tx_packets_total", "Packets sent to the client.", func(s session.Stats) float64 { return float64(s.TxPackets) }, false)
	perPeer("marevo_peer_invalid_packets_total", "Packets that failed authentication.", func(s session.Stats) float64 { return float64(s.Invalid) }, false)
	perPeer("marevo_peer_replayed_packets_total", "Repeated or too old packets.", func(s session.Stats) float64 { return float64(s.Replayed) }, false)
	perPeer("marevo_peer_dropped_frames_total", "Frames dropped because the TUN writer was too slow.", func(s session.Stats) float64 { return float64(s.DroppedFrames) }, false)
	perPeer("marevo_peer_rtt_seconds", "Last measured round-trip time.", func(s session.Stats) float64 { return s.RTT.Seconds() }, true)
	perPeer("marevo_peer_rx_lost_packets_total", "Estimated packets never delivered from the client (gaps past the replay window).", func(s session.Stats) float64 { return float64(s.Lost) }, false)
	perPeer("marevo_peer_session_age_seconds", "How long the current session has been up.", func(s session.Stats) float64 { return s.Age.Seconds() }, true)
	perPeer("marevo_peer_key_age_seconds", "Age of the client's current session key (resets on rekey).", func(s session.Stats) float64 { return s.KeyAge.Seconds() }, true)
	perPeer("marevo_peer_rekeys_total", "Completed rekeys on the session.", func(s session.Stats) float64 { return float64(s.Rekeys) }, false)
	perPeer("marevo_peer_rekeying", "1 while a rekey handover is in progress.", func(s session.Stats) float64 { return metrics.Bool(s.Rekeying) }, true)

	if d, ok := n.dev.(interface{ Malformed() uint64 }); ok {
		r.Counter("marevo_tun_malformed_total", "Packets from the kernel that could not be parsed.",
			func() float64 { return float64(d.Malformed()) })
	}
	if n.conn != nil {
		r.Counter("marevo_udp_gro_coalesced_total", "Received UDP buffers that carried several datagrams.",
			func() float64 { return float64(n.conn.Coalesced()) })
	}
	return r
}
