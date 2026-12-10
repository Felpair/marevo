package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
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
	"github.com/Felpair/marevo/internal/session"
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

	dev, err := tun.Open(tun.Config{Name: cfg.Tunnel.Name, MTU: cfg.Tunnel.MTU, Addr: res.Prefix, Offload: cfg.Tunnel.Offload})
	if err != nil {
		return err
	}
	defer dev.Close()

	full := cfg.Route == "all"
	if full {
		cleanup, err := routeAll(log, dev, res.Server.Addr())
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
		k, err := killswitch.Enable(killswitch.Config{Tun: dev.Name(), Server: res.Server, LAN: lan})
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
	if err := metrics.Serve(log, cfg.Observability.MetricsListen, c.registry(dev)); err != nil {
		return fmt.Errorf("metrics: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Info("client started", "version", version, "server", res.Server, "tun", dev.Name(), "addr", res.Prefix,
		"tun_offload", dev.Offload(), "pubkey", keys.Encode(key.Public))

	udp := transport.UDPOptions{Batch: cfg.UDP.Batch, GSO: cfg.UDP.GSO, GRO: cfg.UDP.GRO}
	go tunToSession(ctx, log, dev, &c.cur, udp.Batch)

	scfg := session.ClientConfig{Static: key, ServerStatic: res.ServerKey[:]}
	backoff := time.Second
	for ctx.Err() == nil {
		link, err := transport.DialUDP(res.Server.String(), transport.DatagramLinkConfig{UDP: &udp})
		if err != nil {
			return err
		}
		if conn, ok := link.Conn().(*transport.UDPConn); ok && c.udpOpts.Load() == nil {
			o := conn.Options()
			c.udpOpts.Store(&o)
			log.Info("udp", "options", o.String())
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
func (c *client) registry(dev tun.Device) *metrics.Registry {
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
		e(1, "version", version, "role", "client", "udp", udp, "tun_offload", fmt.Sprint(dev.Offload()))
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
