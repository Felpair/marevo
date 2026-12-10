package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/Felpair/marevo/internal/keys"
	"github.com/Felpair/marevo/internal/session"
)

// peer is one allowed client.
type peer struct {
	name string
	key  session.PeerKey
	ip   netip.Addr
}

// loadPeers reads the peers file:
//
//	# comment
//	<public key base64> <tunnel IP> [name]
//
// Every IP must be inside subnet, differ from the node's own address and
// be unique; keys must be unique too.
func loadPeers(path string, subnet netip.Prefix) (map[session.PeerKey]peer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	peers := map[session.PeerKey]peer{}
	usedIP := map[netip.Addr]bool{subnet.Addr(): true}
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = strings.TrimSpace(text[:i])
		}
		if text == "" {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) < 2 || len(fields) > 3 {
			return nil, fmt.Errorf("%s:%d: want \"<key> <ip> [name]\"", path, line)
		}
		k, err := keys.Decode(fields[0])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if !subnet.Contains(ip) {
			return nil, fmt.Errorf("%s:%d: %v is outside %v", path, line, ip, subnet)
		}
		if usedIP[ip] {
			return nil, fmt.Errorf("%s:%d: %v is already used", path, line, ip)
		}
		key := session.PeerKey(k)
		if _, dup := peers[key]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate key", path, line)
		}
		name := fields[1]
		if len(fields) == 3 {
			name = fields[2]
		}
		usedIP[ip] = true
		peers[key] = peer{name: name, key: key, ip: ip}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(peers) == 0 {
		return nil, fmt.Errorf("%s: no peers", path)
	}
	return peers, nil
}
