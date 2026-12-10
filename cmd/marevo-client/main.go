// marevo-client connects to a node and carries the traffic of a local TUN
// interface through the tunnel (IP mode). It reconnects automatically.
//
// Settings come from a TOML file (-config) with flags on top: a flag given
// on the command line wins over the file.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"

	"github.com/Felpair/marevo/internal/config"
	"github.com/Felpair/marevo/internal/killswitch"
)

// version is set at build time: go build -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	d := config.DefaultClient()
	configPath := flag.String("config", "", "TOML configuration file (see configs/client.example.toml)")
	flag.String("transport", d.Transport, "udp or h2 (HTTP/2)")
	flag.String("h2-url", "", "node URL for -transport h2, e.g. https://example.org/")
	flag.String("h2-ca", "", "extra CA certificate (PEM) for a self-signed node")
	flag.String("server", d.Server, "node address for -transport udp, e.g. 192.168.252.2:51820")
	flag.String("server-key", d.ServerPublicKey, "node public key (base64)")
	flag.String("key", d.PrivateKeyFile, "private key file")
	flag.String("tun", d.Tunnel.Name, "TUN interface name")
	flag.String("addr", d.Tunnel.Address, "client tunnel address (as listed for it on the node)")
	flag.Int("mtu", d.Tunnel.MTU, "TUN MTU")
	flag.String("route", d.Route, "what goes through the tunnel: all (default route) or subnet (only the tunnel network)")
	flag.Bool("killswitch", d.KillSwitch, "with -route all: block all traffic outside the tunnel, kept even if the client crashes")
	flag.Bool("allow-lan", d.AllowLAN, "with -killswitch: keep the directly connected local networks reachable")
	flag.String("dns", "", "comma-separated DNS servers to use through the tunnel (needs systemd-resolved)")
	flag.Int("batch", d.UDP.Batch, "packets per system call on TUN and UDP; 1 disables batching")
	flag.Bool("udp-gso", d.UDP.GSO, "UDP segmentation offload on send (needs -batch > 1)")
	flag.Bool("udp-gro", d.UDP.GRO, "UDP receive coalescing (needs -batch > 1)")
	flag.Bool("tun-offload", d.Tunnel.Offload, "exchange TCP superpackets with the kernel over TUN (TSO/GRO)")
	flag.String("metrics", "", "serve Prometheus metrics on this address, e.g. 127.0.0.1:9101")
	flag.String("pprof", "", "serve Go profiles on this address, e.g. 127.0.0.1:6061")
	cleanup := flag.Bool("cleanup", false, "remove a kill switch left by a crashed client and exit")
	debug := flag.Bool("debug", false, "verbose logging")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("marevo-client", version)
		return
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if *cleanup {
		if err := killswitch.Remove(); err != nil {
			log.Error("cleanup", "err", err)
			os.Exit(1)
		}
		log.Info("kill switch removed")
		return
	}

	cfg, err := loadClient(*configPath)
	if err == nil {
		err = run(log, cfg)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// loadClient builds the configuration: defaults, the file (if any), then
// every flag that was set explicitly.
func loadClient(path string) (config.Client, error) {
	cfg := config.DefaultClient()
	if path != "" {
		var err error
		if cfg, err = config.LoadClient(path); err != nil {
			return cfg, err
		}
	}
	var ferr error
	flag.Visit(func(f *flag.Flag) {
		if err := applyFlag(&cfg, f); err != nil && ferr == nil {
			ferr = fmt.Errorf("-%s: %w", f.Name, err)
		}
	})
	return cfg, ferr
}

func applyFlag(c *config.Client, f *flag.Flag) error {
	v := f.Value.String()
	b := v == "true"
	atoi := func() (int, error) { return strconv.Atoi(v) }
	switch f.Name {
	case "transport":
		c.Transport = v
	case "h2-url":
		c.H2.URL = v
	case "h2-ca":
		c.H2.CAFile = v
	case "server":
		c.Server = v
	case "server-key":
		c.ServerPublicKey = v
	case "key":
		c.PrivateKeyFile = v
	case "tun":
		c.Tunnel.Name = v
	case "addr":
		c.Tunnel.Address = v
	case "mtu":
		n, err := atoi()
		c.Tunnel.MTU = n
		return err
	case "route":
		c.Route = v
	case "killswitch":
		c.KillSwitch = b
	case "allow-lan":
		c.AllowLAN = b
	case "dns":
		c.DNS = splitList(v)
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
	case "metrics":
		c.Observability.MetricsListen = v
	case "pprof":
		c.Observability.PprofListen = v
	}
	return nil
}
