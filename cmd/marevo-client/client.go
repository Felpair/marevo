package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Felpair/marevo/internal/config"
	"github.com/Felpair/marevo/internal/debugsrv"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/keys"
	"github.com/Felpair/marevo/internal/killswitch"
	"github.com/Felpair/marevo/internal/metrics"
	"github.com/Felpair/marevo/internal/obfs"
	_ "github.com/Felpair/marevo/internal/obfs/builtin"
	"github.com/Felpair/marevo/internal/obfs/profile"
	"github.com/Felpair/marevo/internal/session"
	"github.com/Felpair/marevo/internal/status"
	"github.com/Felpair/marevo/internal/transport"
	"github.com/Felpair/marevo/internal/tun"
)

type client struct {
	cur        atomic.Pointer[session.Session]
	udpOpts    atomic.Pointer[transport.UDPOptions] // what the socket really got
	connects   atomic.Uint64
	connectErr atomic.Uint64
}

func run(log *slog.Logger, cfg config.Client) error {
	res, err := cfg.Validate()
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

	// The node's address, fixed for the whole run: routes and the kill
	// switch are built for it, so with h2 the host is resolved once here,
	// before traffic is steered into the tunnel, and reconnects dial it.
	nodeAddr, proto := res.Server, "udp"
	var h2tls *tls.Config
	if cfg.Transport == "h2" {
		proto = "tcp"
		if nodeAddr, err = resolveNode(res.H2URL.Hostname(), res.H2Port); err != nil {
			return err
		}
		if h2tls, err = clientTLS(cfg.H2, res.H2URL.Hostname()); err != nil {
			return err
		}
	}

	dev, err := tun.Open(tun.Config{Name: cfg.Tunnel.Name, MTU: cfg.Tunnel.MTU, Addr: res.Prefix, Offload: cfg.Tunnel.Offload})
	if err != nil {
		return err
	}
	defer dev.Close()

	full := cfg.Route == "all"
	if full {
		cleanup, err := routeAll(log, dev, nodeAddr.Addr())
		if err != nil {
			return err
		}
		defer cleanup()
	}
	if full && cfg.KillSwitch {
		var lan []netip.Prefix
		if cfg.AllowLAN {
			if lan, err = killswitch.ConnectedNetworks(dev.Name()); err != nil {
				return err
			}
		}
		k, err := killswitch.Enable(killswitch.Config{Tun: dev.Name(), Server: nodeAddr, Proto: proto, LAN: lan})
		if err != nil {
			return err
		}
		defer func() {
			if err := k.Close(); err != nil {
				log.Warn("remove kill switch", "err", err)
			}
		}()
		log.Info("kill switch on", "lan", lan)
	}
	if full && len(cfg.DNS) == 0 {
		log.Warn("DNS is resolved outside the tunnel by the local network's resolver; set dns to send it through the tunnel")
	}
	if len(cfg.DNS) > 0 {
		cleanup, err := useDNS(dev.Name(), cfg.DNS)
		if err != nil {
			return err
		}
		defer cleanup()
		log.Info("DNS through the tunnel", "servers", cfg.DNS)
	}

	c := &client{}
	obsStart := time.Now()
	statusRoutes := []metrics.Route{
		{Path: "/status", Handler: status.Page()},
		{Path: "/status.json", Handler: status.JSON(func() status.Snapshot {
			return c.statusSnapshot(cfg.Observability.ID(), cfg.Server, cfg.Transport, obsStart)
		})},
	}
	if err := metrics.Serve(log, cfg.Observability.MetricsListen, c.registry(dev, cfg.Observability.ID()), statusRoutes...); err != nil {
		return fmt.Errorf("metrics: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Info("client started", "version", version, "transport", cfg.Transport, "node", nodeAddr, "tun", dev.Name(), "addr", res.Prefix,
		"tun_offload", dev.Offload(), "pubkey", keys.Encode(key.Public))

	udp := transport.UDPOptions{Batch: cfg.UDP.Batch, GSO: cfg.UDP.GSO, GRO: cfg.UDP.GRO}
	go tunToSession(ctx, log, dev, &c.cur, udp.Batch)

	scfg := session.ClientConfig{Static: key, ServerStatic: res.ServerKey[:]}
	scfg.RekeyAfter, scfg.RekeyJitter, scfg.RekeyLinger, scfg.RekeyBackoff = cfg.Rekey.Resolve()
	scfg.RekeyAfterBytes = cfg.Rekey.AfterBytes
	if cfg.Rekey.Enabled() {
		log.Info("rekey on", "after", cfg.Rekey.After, "jitter", cfg.Rekey.Jitter, "after_bytes", cfg.Rekey.AfterBytes)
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
		scfg.Pad = prof.PadFunc(profile.C2S)
		log.Info("obfs padding on", "profile", prof.Name, "dir", "c2s")
	}
	mods, merr := obfs.Modules(cfg.Obfs.Modules, obfs.Options{Profile: prof, Dir: profile.C2S, Params: cfg.Obfs.Params})
	if merr != nil {
		return fmt.Errorf("obfs modules: %w", merr)
	}
	if len(mods) > 0 {
		log.Info("obfs modules on", "modules", cfg.Obfs.Modules, "dir", "c2s")
	}
	var streamObf obfs.StreamObfuscator
	if cfg.Transport == "stream" {
		so, serr := obfs.Stream(cfg.Obfs.Stream, obfs.Options{Profile: prof, Dir: profile.C2S, Params: cfg.Obfs.StreamParams})
		if serr != nil {
			return fmt.Errorf("obfs stream: %w", serr)
		}
		streamObf = so
		log.Info("stream transport", "obfuscator", streamObf.Name())
	}
	dial := func() (transport.Link, error) {
		if cfg.Transport == "h2" {
			var knock []byte
			if cfg.H2.KnockSecret != "" {
				knock = transport.SecretFromPassphrase(cfg.H2.KnockSecret)
			}
			link, err := transport.DialH2(ctx, transport.H2ClientConfig{
				URL: res.H2URL.String(), TLS: h2tls, ServerKey: res.ServerKey[:],
				Secret:     knock,
				CookieName: cfg.H2.CookieName, DialAddr: nodeAddr.String(),
				Fingerprint: cfg.H2.Fingerprint,
			})
			if err != nil {
				return nil, err
			}
			return obfs.Chain(link, mods...), nil
		}
		if cfg.Transport == "stream" {
			conn, err := transport.DialTCPStream(ctx, nodeAddr.String())
			if err != nil {
				return nil, err
			}
			wc, err := obfs.ClientHandshake(ctx, streamObf, conn, nodeAddr.String())
			if err != nil {
				return nil, err // conn already closed
			}
			return obfs.Chain(transport.NewStreamLink(wc), mods...), nil
		}
		link, err := transport.DialUDP(nodeAddr.String(), transport.DatagramLinkConfig{UDP: &udp})
		if err != nil {
			return nil, err
		}
		if conn, ok := link.Conn().(*transport.UDPConn); ok && c.udpOpts.Load() == nil {
			o := conn.Options()
			c.udpOpts.Store(&o)
			log.Info("udp", "options", o.String())
		}
		return obfs.Chain(link, mods...), nil
	}
	backoff := time.Second
	for ctx.Err() == nil {
		link, err := dial()
		if err != nil {
			return err
		}
		start := time.Now()
		s, err := session.Dial(ctx, link, scfg)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			c.connectErr.Add(1)
			log.Warn("connect failed", "err", err, "retry_in", backoff)
			sleep(ctx, backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		c.connects.Add(1)
		log.Info("connected", "handshake", time.Since(start).Round(time.Millisecond))
		c.cur.Store(s)

		err = sessionToTun(ctx, log, s, dev)
		c.cur.CompareAndSwap(s, nil)
		st := s.Stats()
		s.Close()
		if ctx.Err() != nil {
			break
		}
		log.Warn("connection lost, reconnecting", "reason", err, "rx_bytes", st.RxBytes, "tx_bytes", st.TxBytes)
	}
	log.Info("shutting down")
	return nil
}

// resolveNode turns the node's host name into one address. An IP literal
// is used as is; a name is resolved now, through the normal (pre-tunnel)
// network, and IPv4 is preferred since the tunnel is IPv4.
func resolveNode(host string, port uint16) (netip.AddrPort, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), port), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve %s: %w", host, err)
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return netip.AddrPortFrom(ip.Unmap(), port), nil
		}
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, errors.New("resolve " + host + ": no addresses")
	}
	return netip.AddrPortFrom(ips[0], port), nil
}

// clientTLS builds the TLS config for h2: system roots plus an optional
// extra CA (for a node with a self-signed certificate).
func clientTLS(c config.ClientH2, host string) (*tls.Config, error) {
	tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if c.ServerName != "" {
		tc.ServerName = c.ServerName
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("h2.ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("h2.ca_file: no PEM certificates in %s", c.CAFile)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

// tunToSession sends packets from the TUN interface through the current
// session, a batch at a time: everything already queued in the TUN goes
// out together. While disconnected, packets are dropped.
func tunToSession(ctx context.Context, log *slog.Logger, dev tun.Device, cur *atomic.Pointer[session.Session], batch int) {
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, dev.MTU()+64)
	}
	sizes := make([]int, batch)
	frames := make([]frame.Frame, 0, batch)
	for {
		n, err := dev.ReadBatch(bufs, sizes)
		if err != nil {
			return
		}
		s := cur.Load()
		if s == nil {
			continue
		}
		frames = frames[:0]
		for i := 0; i < n; i++ {
			if sizes[i] >= 20 {
				frames = append(frames, frame.Frame{Type: frame.IPPacket, Payload: bufs[i][:sizes[i]]})
			}
		}
		if err := s.SendBatch(ctx, frames); err != nil {
			log.Debug("send", "err", err)
		}
	}
}

func sessionToTun(ctx context.Context, log *slog.Logger, s *session.Session, dev tun.Device) error {
	var pkts [][]byte
	for {
		fs, err := s.RecvBatch(ctx)
		if err != nil {
			return err
		}
		pkts = pkts[:0]
		for _, f := range fs {
			if f.Type == frame.IPPacket {
				pkts = append(pkts, f.Payload)
			}
		}
		if err := dev.WriteBatch(pkts); err != nil {
			log.Debug("tun write", "err", err)
		}
		clear(pkts)
	}
}

// registry: the session counters belong to the current connection and
// start from zero after a reconnect.
// statusSnapshot describes the current upstream session for the /status page.
func (c *client) statusSnapshot(nodeID, server, transport string, start time.Time) status.Snapshot {
	snap := status.Snapshot{
		NodeID: nodeID, Role: "client", Version: version,
		UptimeSeconds: time.Since(start).Seconds(),
	}
	if s := c.cur.Load(); s != nil {
		st := s.Stats()
		name := server
		if name == "" {
			name = "node"
		}
		snap.Sessions = append(snap.Sessions, status.Peer{
			Name: name, Transport: transport, AgeSeconds: st.Age.Seconds(),
			RxBytes: st.RxBytes, TxBytes: st.TxBytes,
			RxPackets: st.RxPackets, TxPackets: st.TxPackets,
			RTTMillis: float64(st.RTT.Microseconds()) / 1000,
			Lost:      st.Lost, Invalid: st.Invalid, Replayed: st.Replayed,
			KeyAgeSeconds: st.KeyAge.Seconds(), Generation: st.Generation, Rekeying: st.Rekeying,
		})
	}
	return snap
}

func (c *client) registry(dev tun.Device, nodeID string) *metrics.Registry {
	r := metrics.NewRegistry()
	start := float64(time.Now().Unix())
	stats := func() session.Stats {
		if s := c.cur.Load(); s != nil {
			return s.Stats()
		}
		return session.Stats{}
	}
	r.GaugeVec("marevo_build_info", "Version and active data path features.", func(e metrics.Emit) {
		udp := "unknown"
		if o := c.udpOpts.Load(); o != nil {
			udp = o.String()
		}
		e(1, "version", version, "role", "client", "node_id", nodeID, "udp", udp, "tun_offload", fmt.Sprint(dev.Offload()))
	})
	r.Gauge("marevo_start_time_seconds", "Unix time the process started.", func() float64 { return start })
	r.Gauge("marevo_client_connected", "1 while a session with the node is up.", func() float64 {
		return metrics.Bool(c.cur.Load() != nil)
	})
	r.Counter("marevo_client_connects_total", "Successful handshakes.", func() float64 { return float64(c.connects.Load()) })
	r.Counter("marevo_client_connect_failures_total", "Failed connection attempts.", func() float64 { return float64(c.connectErr.Load()) })
	r.Counter("marevo_rx_bytes_total", "Bytes received in the current session (on the wire).", func() float64 { return float64(stats().RxBytes) })
	r.Counter("marevo_tx_bytes_total", "Bytes sent in the current session (on the wire).", func() float64 { return float64(stats().TxBytes) })
	r.Counter("marevo_rx_packets_total", "Packets received in the current session.", func() float64 { return float64(stats().RxPackets) })
	r.Counter("marevo_tx_packets_total", "Packets sent in the current session.", func() float64 { return float64(stats().TxPackets) })
	r.Counter("marevo_invalid_packets_total", "Packets that failed authentication.", func() float64 { return float64(stats().Invalid) })
	r.Counter("marevo_replayed_packets_total", "Repeated or too old packets.", func() float64 { return float64(stats().Replayed) })
	r.Counter("marevo_dropped_frames_total", "Frames dropped because the TUN writer was too slow.", func() float64 { return float64(stats().DroppedFrames) })
	r.Gauge("marevo_rtt_seconds", "Last measured round-trip time to the node.", func() float64 { return stats().RTT.Seconds() })
	r.Counter("marevo_rx_lost_packets_total", "Estimated packets never delivered in the current session (gaps past the replay window).", func() float64 { return float64(stats().Lost) })
	r.Gauge("marevo_session_age_seconds", "How long the current session has been up.", func() float64 { return stats().Age.Seconds() })
	r.Counter("marevo_rekeys_total", "Completed session rekeys (key rotations).", func() float64 { return float64(stats().Rekeys) })
	r.Counter("marevo_rekey_failures_total", "Rekey attempts that failed or timed out.", func() float64 { return float64(stats().RekeyFailures) })
	r.Gauge("marevo_session_key_age_seconds", "Age of the current session key (resets on each rekey).", func() float64 { return stats().KeyAge.Seconds() })
	r.Gauge("marevo_key_generation", "Current key generation; increments on each rekey.", func() float64 { return float64(stats().Generation) })
	r.Gauge("marevo_rekeying", "1 while a rekey handover is in progress.", func() float64 { return metrics.Bool(stats().Rekeying) })
	if d, ok := dev.(interface{ Malformed() uint64 }); ok {
		r.Counter("marevo_tun_malformed_total", "Packets from the kernel that could not be parsed.",
			func() float64 { return float64(d.Malformed()) })
	}
	return r
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
