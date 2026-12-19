package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"
)

// TLS ClientHello fingerprints for the HTTP/2 transport.
//
// A censor that sees only encrypted traffic still sees the TLS ClientHello
// in the clear: cipher suites, extensions and their order, supported groups,
// ALPN. Go's crypto/tls has its own recognisable ClientHello (JA3/JA4), and
// "a Go program talking HTTP/2 to this host" is exactly what a tunnel
// looks like. With a fingerprint set, the client sends a browser's
// ClientHello via uTLS instead, so the handshake looks like that browser
// visiting the cover site.
//
// This covers what a passive observer sees. The HTTP/2 SETTINGS and
// header order (the "Akamai" fingerprint) travel inside TLS, visible only
// to whoever terminates it, i.e. the node itself.
const (
	FingerprintChrome  = "chrome"  // current Chrome (uTLS HelloChrome_Auto); the default
	FingerprintFirefox = "firefox" // current Firefox (HelloFirefox_Auto)
	FingerprintSafari  = "safari"  // Safari on macOS (HelloSafari_Auto)
	FingerprintGo      = "go"      // Go's own crypto/tls; for debugging and interop only
)

// DefaultFingerprint is used when H2ClientConfig.Fingerprint is empty.
const DefaultFingerprint = FingerprintChrome

// ValidFingerprint reports whether name is a known fingerprint ("" counts:
// it means the default).
func ValidFingerprint(name string) bool {
	switch name {
	case "", FingerprintChrome, FingerprintFirefox, FingerprintSafari, FingerprintGo:
		return true
	}
	return false
}

func helloID(name string) (utls.ClientHelloID, error) {
	switch name {
	case "", FingerprintChrome:
		return utls.HelloChrome_Auto, nil
	case FingerprintFirefox:
		return utls.HelloFirefox_Auto, nil
	case FingerprintSafari:
		return utls.HelloSafari_Auto, nil
	}
	return utls.ClientHelloID{}, fmt.Errorf("transport: unknown TLS fingerprint %q", name)
}

// h2DialTLS returns the DialTLSContext for http2.Transport: plain TCP to
// dialAddr (or the URL's address when empty), then a TLS handshake that
// sends the named browser's ClientHello. Server verification uses tc's
// ServerName, RootCAs and MinVersion. The negotiated ALPN must be h2.
func h2DialTLS(fingerprint, dialAddr string) (func(ctx context.Context, network, addr string, tc *tls.Config) (net.Conn, error), error) {
	if fingerprint == FingerprintGo {
		return func(ctx context.Context, network, addr string, tc *tls.Config) (net.Conn, error) {
			if dialAddr != "" {
				addr = dialAddr
			}
			d := &tls.Dialer{Config: tc}
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if p := c.(*tls.Conn).ConnectionState().NegotiatedProtocol; p != "h2" {
				c.Close()
				return nil, fmt.Errorf("transport: server negotiated ALPN %q, want h2", p)
			}
			return c, nil
		}, nil
	}
	id, err := helloID(fingerprint)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network, addr string, tc *tls.Config) (net.Conn, error) {
		if dialAddr != "" {
			addr = dialAddr
		}
		var d net.Dialer
		raw, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		uc := utls.UClient(raw, &utls.Config{
			ServerName:         tc.ServerName,
			RootCAs:            tc.RootCAs,
			MinVersion:         tc.MinVersion,
			InsecureSkipVerify: tc.InsecureSkipVerify, // tests only; never set by the binaries
			NextProtos:         []string{"h2", "http/1.1"},
		}, id)
		if err := uc.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		if p := uc.ConnectionState().NegotiatedProtocol; p != "h2" {
			uc.Close()
			return nil, fmt.Errorf("transport: server negotiated ALPN %q, want h2", p)
		}
		return uc, nil
	}, nil
}
