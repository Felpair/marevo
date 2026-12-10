// marevo-node is the server: it accepts clients over UDP and connects their
// tunnel addresses through a TUN interface (IP mode).
//
// Settings come from a TOML file (-config) with flags on top: a flag given
// on the command line wins over the file. Without -config, flags alone
// describe the node, as before.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/Felpair/marevo/internal/config"
)

// version is set at build time: go build -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	d := config.DefaultNode()
	configPath := flag.String("config", "", "TOML configuration file (see configs/node.example.toml)")
	flag.String("listen", d.Listen, "UDP address to listen on; empty disables UDP")
	flag.String("key", d.PrivateKeyFile, "private key file")
	flag.String("peers", "peers.txt", "allowed clients in the old \"<key> <ip> [name]\" format")
	flag.String("tun", d.Tunnel.Name, "TUN interface name")
	flag.String("addr", d.Tunnel.Address, "node tunnel address and subnet")
	flag.Int("mtu", d.Tunnel.MTU, "TUN MTU")
	flag.Bool("egress", d.Egress.Enabled, "let clients reach the internet through this node (NAT)")
	flag.String("wan", d.Egress.WAN, "interface towards the internet (default: that of the default route)")
	flag.String("block-tcp", "25", "comma-separated TCP ports clients may not reach")
	flag.Bool("client-to-client", d.Egress.ClientToClient, "allow clients to reach each other")
	flag.Int("batch", d.UDP.Batch, "packets per system call on TUN and UDP; 1 disables batching")
	flag.Bool("udp-gso", d.UDP.GSO, "UDP segmentation offload on send (needs -batch > 1)")
	flag.Bool("udp-gro", d.UDP.GRO, "UDP receive coalescing (needs -batch > 1)")
	flag.Bool("tun-offload", d.Tunnel.Offload, "exchange TCP superpackets with the kernel over TUN (TSO/GRO)")
	flag.String("h2-listen", "", "also accept clients over HTTP/2 on this address, e.g. :443")
	flag.String("h2-cert", "", "TLS certificate (PEM) for -h2-listen")
	flag.String("h2-key", "", "TLS private key (PEM) for -h2-listen")
	flag.String("h2-cover", "", "your own site for non-tunnel requests, e.g. http://127.0.0.1:8080")
	flag.String("metrics", "", "serve Prometheus metrics on this address, e.g. 127.0.0.1:9100")
	flag.String("pprof", "", "serve Go profiles on this address, e.g. 127.0.0.1:6060")
	debug := flag.Bool("debug", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("marevo-node", version)
		return
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	load := func() (config.Node, error) { return loadNode(*configPath) }
	if err := run(log, load); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// loadNode builds the configuration: defaults, then the file (if any),
// then every flag that was set explicitly. Called again on SIGHUP.
func loadNode(path string) (config.Node, error) {
	cfg := config.DefaultNode()
	if path != "" {
		var err error
		if cfg, err = config.LoadNode(path); err != nil {
			return cfg, err
		}
	} else {
		cfg.PeersFile = "peers.txt" // the old default when no file is given
	}
	var ferr error
	flag.Visit(func(f *flag.Flag) {
		if err := applyFlag(&cfg, f); err != nil && ferr == nil {
			ferr = fmt.Errorf("-%s: %w", f.Name, err)
		}
	})
	return cfg, ferr
}

func applyFlag(c *config.Node, f *flag.Flag) error {
	v := f.Value.String()
	b := v == "true"
	atoi := func() (int, error) { return strconv.Atoi(v) }
	switch f.Name {
	case "listen":
		c.Listen = v
	case "key":
		c.PrivateKeyFile = v
	case "peers":
		c.PeersFile = v
	case "tun":
		c.Tunnel.Name = v
	case "addr":
		c.Tunnel.Address = v
	case "mtu":
		n, err := atoi()
		c.Tunnel.MTU = n
		return err
	case "egress":
		c.Egress.Enabled = b
	case "wan":
		c.Egress.WAN = v
	case "block-tcp":
		c.Egress.BlockTCP = nil
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			p, err := strconv.Atoi(s)
			if err != nil {
				return fmt.Errorf("bad port %q", s)
			}
			c.Egress.BlockTCP = append(c.Egress.BlockTCP, p)
		}
	case "client-to-client":
		c.Egress.ClientToClient = b
	case "batch":
		n, err := atoi()
		c.UDP.Batch = n
		return err
	case "udp-gso":
		c.UDP.GSO = b
	case "udp-gro":
		c.UDP.GRO = b
	case "tun-offload":
		c.Tunnel.Offload = b
	case "h2-listen":
		c.H2.Listen = v
	case "h2-cert":
		c.H2.CertFile = v
	case "h2-key":
		c.H2.KeyFile = v
	case "h2-cover":
		c.H2.Cover = v
	case "metrics":
		c.Observability.MetricsListen = v
	case "pprof":
		c.Observability.PprofListen = v
	}
	return nil
}
