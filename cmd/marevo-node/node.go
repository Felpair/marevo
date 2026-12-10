package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Felpair/marevo/internal/config"
	"github.com/Felpair/marevo/internal/debugsrv"
	"github.com/Felpair/marevo/internal/egress"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/keys"
	"github.com/Felpair/marevo/internal/metrics"
	"github.com/Felpair/marevo/internal/session"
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
	peers  atomic.Pointer[peerTable]
	router router
	srv    *session.Server
	conn   *transport.UDPConn
	dev    tun.Device

	reloadOK, reloadFailed atomic.Uint64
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

	n := &node{log: log, load: load, router: router{routes: map[netip.Addr]route{}}}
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

	udp := transport.UDPOptions{Batch: cfg.UDP.Batch, GSO: cfg.UDP.GSO, GRO: cfg.UDP.GRO}
	if n.conn, err = transport.ListenUDPWith(cfg.Listen, udp); err != nil {
		return err
	}
	n.srv, err = session.NewServer(n.conn, session.ServerConfig{
		Static: key,
		Authorize: func(k session.PeerKey) bool {
			_, ok := n.peers.Load().byKey[k]
			return ok
		},
	})
	if err != nil {
		return err
	}
	defer n.srv.Close()

	if err := metrics.Serve(log, cfg.Observability.MetricsListen, n.registry(udp)); err != nil {
		return fmt.Errorf("metrics: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	rcv, snd := n.conn.Buffers()
	log.Info("node started", "version", version, "listen", n.conn.LocalAddr(), "tun", n.dev.Name(),
		"addr", subnet, "mtu", cfg.Tunnel.MTU, "pubkey", keys.Encode(key.Public), "peers", len(peers),
		"udp_rcvbuf", rcv, "udp_sndbuf", snd, "udp", n.conn.Options().String(), "tun_offload", n.dev.Offload())

	errc := make(chan error, 2)
	go func() { errc <- n.srv.Serve(ctx) }()
	go func() { errc <- n.tunToSessions(ctx, udp.Batch) }()
	go n.acceptLoop(ctx)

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
}

// router maps tunnel addresses to sessions.
type router struct {
	mu     sync.RWMutex
	routes map[netip.Addr]route
}

func (r *router) set(rt route) {
	r.mu.Lock()
	r.routes[rt.peer.IP] = rt
	r.mu.Unlock()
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
		p, ok := n.peers.Load().byKey[s.Peer()]
		if !ok { // removed by a reload between handshake and here
			s.Close()
			continue
		}
		n.router.set(route{s: s, peer: p})
		n.log.Info("client connected", "peer", p.Name, "ip", p.IP)
		go n.sessionToTun(ctx, s, p)
	}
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
func (n *node) registry(udp transport.UDPOptions) *metrics.Registry {
	r := metrics.NewRegistry()
	start := float64(time.Now().Unix())
	r.GaugeVec("marevo_build_info", "Version and active data path features.", func(e metrics.Emit) {
		e(1, "version", version, "role", "node", "udp", n.conn.Options().String(),
			"tun_offload", fmt.Sprint(n.dev.Offload()))
	})
	r.Gauge("marevo_start_time_seconds", "Unix time the process started.", func() float64 { return start })
	r.Gauge("marevo_peers_configured", "Clients allowed by the configuration.", func() float64 {
		return float64(len(n.peers.Load().list))
	})
	r.Gauge("marevo_sessions", "Connected clients.", func() float64 { return float64(len(n.router.snapshot())) })
	r.CounterVec("marevo_handshakes_total", "Handshakes by result; rejected ones get no answer.", func(e metrics.Emit) {
		st := n.srv.Stats()
		e(float64(st.HandshakesOK), "result", "ok")
		e(float64(st.HandshakesBad), "result", "malformed")
		e(float64(st.HandshakesUnknownKey), "result", "unknown_key")
		e(float64(st.HandshakesClockSkew), "result", "clock_skew")
		e(float64(st.HandshakesReplay), "result", "replay")
	})
	r.Counter("marevo_unknown_session_packets_total", "Data packets for a session the node does not have.",
		func() float64 { return float64(n.srv.Stats().UnknownSessionPackets) })
	r.CounterVec("marevo_config_reloads_total", "Configuration reloads (SIGHUP).", func(e metrics.Emit) {
		e(float64(n.reloadOK.Load()), "result", "ok")
		e(float64(n.reloadFailed.Load()), "result", "error")
	})
	r.GaugeVec("marevo_peer_connected", "1 if the client is connected.", func(e metrics.Emit) {
		on := map[netip.Addr]bool{}
		for _, rt := range n.router.snapshot() {
			on[rt.peer.IP] = true
		}
		for _, p := range n.peers.Load().list {
			e(metrics.Bool(on[p.IP]), "peer", p.Name)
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

	if d, ok := n.dev.(interface{ Malformed() uint64 }); ok {
		r.Counter("marevo_tun_malformed_total", "Packets from the kernel that could not be parsed.",
			func() float64 { return float64(d.Malformed()) })
	}
	r.Counter("marevo_udp_gro_coalesced_total", "Received UDP buffers that carried several datagrams.",
		func() float64 { return float64(n.conn.Coalesced()) })
	return r
}
