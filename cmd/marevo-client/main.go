// marevo-client connects to a node and carries the traffic of a local TUN
// interface through the tunnel (IP mode). It reconnects automatically.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Felpair/marevo/internal/debugsrv"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/keys"
	"github.com/Felpair/marevo/internal/killswitch"
	"github.com/Felpair/marevo/internal/session"
	"github.com/Felpair/marevo/internal/transport"
	"github.com/Felpair/marevo/internal/tun"
)

func main() {
	server := flag.String("server", "", "node address, e.g. 192.168.252.2:51820")
	serverKey := flag.String("server-key", "", "node public key (base64)")
	keyPath := flag.String("key", "client.key", "private key file")
	tunName := flag.String("tun", "marevo0", "TUN interface name")
	addr := flag.String("addr", "10.77.0.2/24", "client tunnel address (as listed in the node's peers file)")
	mtu := flag.Int("mtu", tun.DefaultMTU, "TUN MTU")
	routeMode := flag.String("route", "all", "what goes through the tunnel: all (default route) or subnet (only the tunnel network)")
	ks := flag.Bool("killswitch", true, "with -route all: block all traffic outside the tunnel, kept even if the client crashes")
	allowLAN := flag.Bool("allow-lan", true, "with -killswitch: keep the directly connected local networks reachable")
	cleanup := flag.Bool("cleanup", false, "remove a kill switch left by a crashed client and exit")
	dns := flag.String("dns", "", "comma-separated DNS servers to use through the tunnel (needs systemd-resolved)")
	batch := flag.Int("batch", transport.DefaultBatch, "packets per system call on TUN and UDP; 1 disables batching")
	gso := flag.Bool("udp-gso", true, "UDP segmentation offload on send (needs -batch > 1)")
	gro := flag.Bool("udp-gro", true, "UDP receive coalescing (needs -batch > 1)")
	tunOffload := flag.Bool("tun-offload", true, "exchange TCP superpackets with the kernel over TUN (TSO/GRO)")
	pprofAddr := flag.String("pprof", "", "serve Go profiles on this address, e.g. 127.0.0.1:6060 (off by default)")
	debug := flag.Bool("debug", false, "verbose logging")
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if err := debugsrv.Start(log, *pprofAddr); err != nil {
		log.Error("fatal", "err", fmt.Errorf("-pprof: %w", err))
		os.Exit(1)
	}

	if *cleanup {
		if err := killswitch.Remove(); err != nil {
			log.Error("cleanup", "err", err)
			os.Exit(1)
		}
		log.Info("kill switch removed")
		return
	}
	if *routeMode != "all" && *routeMode != "subnet" {
		log.Error("fatal", "err", "-route must be all or subnet")
		os.Exit(2)
	}
	if *batch < 1 || *batch > 256 {
		log.Error("fatal", "err", "-batch must be between 1 and 256")
		os.Exit(2)
	}
	opts := options{
		udp:        transport.UDPOptions{Batch: *batch, GSO: *gso, GRO: *gro},
		tunOffload: *tunOffload,
		fullTunnel: *routeMode == "all",
		killSwitch: *ks && *routeMode == "all",
		allowLAN:   *allowLAN,
		dns:        splitList(*dns),
	}
	if err := run(log, *server, *serverKey, *keyPath, *tunName, *addr, *mtu, opts); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

type options struct {
	udp        transport.UDPOptions
	tunOffload bool
	fullTunnel bool
	killSwitch bool
	allowLAN   bool
	dns        []string
}

func run(log *slog.Logger, server, serverKeyB64, keyPath, tunName, addrStr string, mtu int, opts options) error {
	if server == "" || serverKeyB64 == "" {
		return errors.New("-server and -server-key are required")
	}
	serverAddr, err := netip.ParseAddrPort(server)
	if err != nil {
		return fmt.Errorf("-server: %w", err)
	}
	serverKey, err := keys.Decode(serverKeyB64)
	if err != nil {
		return fmt.Errorf("-server-key: %w", err)
	}
	subnet, err := netip.ParsePrefix(addrStr)
	if err != nil {
		return fmt.Errorf("-addr: %w", err)
	}
	if max := transport.DefaultDatagramPayload - session.DataOverhead - frame.HeaderSize; mtu > max {
		return fmt.Errorf("-mtu %d too large: at most %d fits into one datagram", mtu, max)
	}
	key, err := keys.LoadPrivate(keyPath)
	if err != nil {
		return err
	}

	dev, err := tun.Open(tun.Config{Name: tunName, MTU: mtu, Addr: subnet, Offload: opts.tunOffload})
	if err != nil {
		return err
	}
	defer dev.Close()

	if opts.fullTunnel {
		cleanup, err := routeAll(log, dev, serverAddr.Addr())
		if err != nil {
			return err
		}
		defer cleanup()
	}
	if opts.killSwitch {
		var lan []netip.Prefix
		if opts.allowLAN {
			if lan, err = killswitch.ConnectedNetworks(dev.Name()); err != nil {
				return err
			}
		}
		k, err := killswitch.Enable(killswitch.Config{Tun: dev.Name(), Server: serverAddr, LAN: lan})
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
	if opts.fullTunnel && len(opts.dns) == 0 {
		log.Warn("DNS is resolved outside the tunnel by the local network's resolver; pass -dns to send it through the tunnel")
	}
	if len(opts.dns) > 0 {
		cleanup, err := useDNS(dev.Name(), opts.dns)
		if err != nil {
			return err
		}
		defer cleanup()
		log.Info("DNS through the tunnel", "servers", opts.dns)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Info("client started", "server", server, "tun", dev.Name(), "addr", subnet,
		"tun_offload", dev.Offload(), "pubkey", keys.Encode(key.Public))

	var cur atomic.Pointer[session.Session]
	go tunToSession(ctx, log, dev, &cur, opts.udp.Batch)

	cfg := session.ClientConfig{Static: key, ServerStatic: serverKey[:]}
	backoff := time.Second
	loggedUDP := false
	for ctx.Err() == nil {
		link, err := transport.DialUDP(server, transport.DatagramLinkConfig{UDP: &opts.udp})
		if err != nil {
			return err
		}
		if !loggedUDP {
			if o, ok := udpOptionsOf(link); ok {
				log.Info("udp", "options", o.String())
			}
			loggedUDP = true
		}
		start := time.Now()
		s, err := session.Dial(ctx, link, cfg)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Warn("connect failed", "err", err, "retry_in", backoff)
			sleep(ctx, backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		log.Info("connected", "handshake", time.Since(start).Round(time.Millisecond))
		cur.Store(s)

		err = sessionToTun(ctx, log, s, dev)
		cur.CompareAndSwap(s, nil)
		s.Close()
		if ctx.Err() != nil {
			break
		}
		log.Warn("connection lost, reconnecting", "reason", err)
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

// udpOptionsOf reports the UDP features the link's socket ended up with.
func udpOptionsOf(l *transport.DatagramLink) (transport.UDPOptions, bool) {
	if c, ok := l.Conn().(*transport.UDPConn); ok {
		return c.Options(), true
	}
	return transport.UDPOptions{}, false
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
