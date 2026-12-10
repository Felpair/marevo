// marevo-node is the server: it accepts clients over UDP and connects their
// tunnel addresses through a TUN interface (IP mode).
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
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/Felpair/marevo/internal/egress"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/keys"
	"github.com/Felpair/marevo/internal/session"
	"github.com/Felpair/marevo/internal/transport"
	"github.com/Felpair/marevo/internal/tun"
)

func main() {
	listen := flag.String("listen", ":51820", "UDP address to listen on")
	keyPath := flag.String("key", "node.key", "private key file")
	peersPath := flag.String("peers", "peers.txt", "allowed clients: \"<key> <ip> [name]\" per line")
	tunName := flag.String("tun", "marevo0", "TUN interface name")
	addr := flag.String("addr", "10.77.0.1/24", "node tunnel address and subnet")
	mtu := flag.Int("mtu", tun.DefaultMTU, "TUN MTU")
	exit := flag.Bool("egress", true, "let clients reach the internet through this node (NAT)")
	wan := flag.String("wan", "", "interface towards the internet (default: that of the default route)")
	block := flag.String("block-tcp", "25", "comma-separated TCP ports clients may not reach")
	c2c := flag.Bool("client-to-client", false, "allow clients to reach each other")
	debug := flag.Bool("debug", false, "verbose logging")
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ports, err := parsePorts(*block)
	if err != nil {
		log.Error("fatal", "err", fmt.Errorf("-block-tcp: %w", err))
		os.Exit(1)
	}
	var ex *egress.Config
	if *exit {
		ex = &egress.Config{WAN: *wan, BlockTCPPorts: ports, ClientToClient: *c2c}
	}
	if err := run(log, *listen, *keyPath, *peersPath, *tunName, *addr, *mtu, ex); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func parsePorts(s string) ([]uint16, error) {
	var out []uint16
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := strconv.ParseUint(f, 10, 16)
		if err != nil || p == 0 {
			return nil, fmt.Errorf("bad port %q", f)
		}
		out = append(out, uint16(p))
	}
	return out, nil
}

func run(log *slog.Logger, listen, keyPath, peersPath, tunName, addrStr string, mtu int, ex *egress.Config) error {
	subnet, err := netip.ParsePrefix(addrStr)
	if err != nil {
		return fmt.Errorf("-addr: %w", err)
	}
	if err := checkMTU(mtu); err != nil {
		return err
	}
	key, err := keys.LoadPrivate(keyPath)
	if err != nil {
		return err
	}
	peers, err := loadPeers(peersPath, subnet.Masked())
	if err != nil {
		return err
	}
	// loadPeers checks against the network; also reserve the node's own IP.
	for _, p := range peers {
		if p.ip == subnet.Addr() {
			return fmt.Errorf("peer %s uses the node address %v", p.name, p.ip)
		}
	}

	dev, err := tun.Open(tun.Config{Name: tunName, MTU: mtu, Addr: subnet})
	if err != nil {
		return err
	}
	defer dev.Close()

	if ex != nil {
		ex.Tun = dev.Name()
		ex.Subnet = subnet
		e, err := egress.Enable(*ex)
		if err != nil {
			return err
		}
		defer func() {
			if err := e.Close(); err != nil {
				log.Warn("egress cleanup", "err", err)
			}
		}()
		log.Info("egress enabled", "wan", e.WAN(), "blocked_tcp", ex.BlockTCPPorts, "client_to_client", ex.ClientToClient)
	}

	conn, err := transport.ListenUDP(listen)
	if err != nil {
		return err
	}
	srv, err := session.NewServer(conn, session.ServerConfig{
		Static:    key,
		Authorize: func(k session.PeerKey) bool { _, ok := peers[k]; return ok },
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Info("node started", "listen", conn.LocalAddr(), "tun", dev.Name(), "addr", subnet,
		"mtu", mtu, "pubkey", keys.Encode(key.Public), "peers", len(peers))

	r := &router{routes: map[netip.Addr]*session.Session{}}
	errc := make(chan error, 2)
	go func() { errc <- srv.Serve(ctx) }()
	go func() { errc <- r.tunToSessions(ctx, log, dev) }()
	go r.acceptLoop(ctx, log, srv, peers, dev)

	select {
	case <-ctx.Done():
		log.Info("shutting down")
		return nil
	case err := <-errc:
		return err
	}
}

// checkMTU makes sure one TUN packet fits into one UDP datagram.
func checkMTU(mtu int) error {
	max := transport.DefaultDatagramPayload - session.DataOverhead - frame.HeaderSize
	if mtu > max {
		return fmt.Errorf("-mtu %d too large: at most %d fits into one datagram", mtu, max)
	}
	return nil
}

// router maps tunnel addresses to sessions.
type router struct {
	mu     sync.RWMutex
	routes map[netip.Addr]*session.Session
}

func (r *router) set(ip netip.Addr, s *session.Session) {
	r.mu.Lock()
	r.routes[ip] = s
	r.mu.Unlock()
}

func (r *router) removeIf(ip netip.Addr, s *session.Session) {
	r.mu.Lock()
	if r.routes[ip] == s {
		delete(r.routes, ip)
	}
	r.mu.Unlock()
}

func (r *router) get(ip netip.Addr) *session.Session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.routes[ip]
}

func (r *router) acceptLoop(ctx context.Context, log *slog.Logger, srv *session.Server, peers map[session.PeerKey]peer, dev tun.Device) {
	for {
		s, err := srv.Accept(ctx)
		if err != nil {
			return
		}
		p := peers[s.Peer()]
		r.set(p.ip, s)
		log.Info("client connected", "peer", p.name, "ip", p.ip)
		go r.sessionToTun(ctx, log, s, p, dev)
	}
}

// sessionToTun writes the client's IP packets into the TUN interface.
// A packet whose source is not the client's assigned address is dropped:
// a client must not be able to spoof another client's address.
func (r *router) sessionToTun(ctx context.Context, log *slog.Logger, s *session.Session, p peer, dev tun.Device) {
	defer r.removeIf(p.ip, s)
	for {
		f, err := s.Recv(ctx)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				log.Info("client disconnected", "peer", p.name, "reason", err)
			}
			return
		}
		if f.Type != frame.IPPacket {
			continue
		}
		if src, ok := tun.Src(f.Payload); !ok || src != p.ip {
			log.Debug("dropped spoofed packet", "peer", p.name, "src", src)
			continue
		}
		if _, err := dev.Write(f.Payload); err != nil {
			log.Debug("tun write", "err", err)
		}
	}
}

// tunToSessions routes packets from the TUN interface to the client that
// owns the destination address.
func (r *router) tunToSessions(ctx context.Context, log *slog.Logger, dev tun.Device) error {
	buf := make([]byte, dev.MTU()+64)
	for {
		n, err := dev.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tun read: %w", err)
		}
		pkt := buf[:n]
		dst, ok := tun.Dst(pkt)
		if !ok {
			continue
		}
		s := r.get(dst)
		if s == nil || len(pkt) < 20 {
			continue // no client with this address (yet)
		}
		if err := s.Send(ctx, frame.Frame{Type: frame.IPPacket, Payload: pkt}); err != nil {
			log.Debug("send to client", "ip", dst, "err", err)
		}
	}
}
