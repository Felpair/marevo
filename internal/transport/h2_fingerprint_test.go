package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// helloInfo is what a passive observer reads from a ClientHello.
type helloInfo struct {
	ciphers, exts []uint16
	alpn          []string
}

func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// signature is a JA4-like summary: sorted ciphers and extensions without
// GREASE (Chrome shuffles extension order per connection, so order is out).
func (h helloInfo) signature() string {
	strip := func(in []uint16) []uint16 {
		var out []uint16
		for _, v := range in {
			if !isGrease(v) {
				out = append(out, v)
			}
		}
		slices.Sort(out)
		return out
	}
	return fmt.Sprint(strip(h.ciphers), strip(h.exts))
}

func (h helloInfo) has(ext uint16) bool { return slices.Contains(h.exts, ext) }

func (h helloInfo) grease() bool {
	for _, v := range append(append([]uint16(nil), h.ciphers...), h.exts...) {
		if isGrease(v) {
			return true
		}
	}
	return false
}

// parseHello parses a TLS record carrying a ClientHello.
func parseHello(t *testing.T, rec []byte) helloInfo {
	t.Helper()
	fail := func() { t.Fatalf("malformed ClientHello (%d bytes)", len(rec)) }
	if len(rec) < 9 || rec[0] != 22 || rec[5] != 1 {
		fail()
	}
	b := rec[9:]        // handshake body
	b = b[2+32:]        // version, random
	b = b[1+int(b[0]):] // session id
	n := int(binary.BigEndian.Uint16(b))
	var h helloInfo
	for i := 0; i < n; i += 2 {
		h.ciphers = append(h.ciphers, binary.BigEndian.Uint16(b[2+i:]))
	}
	b = b[2+n:]
	b = b[1+int(b[0]):] // compression methods
	b = b[2:]           // extensions length
	for len(b) >= 4 {
		typ, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		body := b[4 : 4+l]
		h.exts = append(h.exts, typ)
		if typ == 16 { // ALPN
			for p := body[2:]; len(p) > 0; p = p[1+int(p[0]):] {
				h.alpn = append(h.alpn, string(p[1:1+int(p[0])]))
			}
		}
		b = b[4+l:]
	}
	return h
}

// captureHello dials a raw TCP listener with the given fingerprint and
// returns the first TLS record the client sends.
func captureHello(t *testing.T, fp string) helloInfo {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			got <- nil
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
		if _, err := io.ReadFull(c, body); err != nil {
			got <- nil
			return
		}
		got <- append(hdr, body...)
	}()
	dial, err := h2DialTLS(fp, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _, _ = dial(ctx, "tcp", ln.Addr().String(), &tls.Config{ServerName: "cover.example"}) }()
	rec := <-got
	if rec == nil {
		t.Fatalf("%s: no ClientHello captured", fp)
	}
	return parseHello(t, rec)
}

func TestFingerprintClientHello(t *testing.T) {
	goHello := captureHello(t, FingerprintGo)
	if goHello.grease() {
		t.Fatal("Go's own ClientHello unexpectedly has GREASE; parser broken?")
	}

	chrome := captureHello(t, FingerprintChrome)
	if !chrome.grease() {
		t.Error("chrome: no GREASE values")
	}
	if !chrome.has(27) { // compress_certificate
		t.Error("chrome: no compress_certificate extension")
	}
	if !chrome.has(17513) && !chrome.has(17613) { // ALPS, old and new codepoint
		t.Error("chrome: no ALPS (application_settings) extension")
	}
	if !slices.Equal(chrome.alpn, []string{"h2", "http/1.1"}) {
		t.Errorf("chrome: ALPN %v, want [h2 http/1.1]", chrome.alpn)
	}
	// Chrome permutes extension order per connection; the set stays.
	if again := captureHello(t, FingerprintChrome); again.signature() != chrome.signature() {
		t.Error("chrome: extension set changed between connections")
	}

	firefox := captureHello(t, FingerprintFirefox)
	if firefox.grease() {
		t.Error("firefox: GREASE present (Firefox sends none)")
	}
	if !firefox.has(28) { // record_size_limit
		t.Error("firefox: no record_size_limit extension")
	}

	safari := captureHello(t, FingerprintSafari)

	for name, h := range map[string]helloInfo{"chrome": chrome, "firefox": firefox, "safari": safari} {
		if h.signature() == goHello.signature() {
			t.Errorf("%s: same cipher/extension set as Go's crypto/tls", name)
		}
	}
	if chrome.signature() == firefox.signature() || chrome.signature() == safari.signature() {
		t.Error("browser fingerprints are not distinct")
	}
}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// TestFingerprintTunnels: every fingerprint carries the h2 tunnel against
// our Go server (certificate verified, ALPN h2), both directions.
func TestFingerprintTunnels(t *testing.T) {
	cert, pool := testCert(t)
	key := make([]byte, 32)
	srv, err := ListenH2("127.0.0.1:0", H2ServerConfig{
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, ServerKey: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	for _, fp := range []string{"", FingerprintChrome, FingerprintFirefox, FingerprintSafari, FingerprintGo} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		link, err := DialH2(ctx, H2ClientConfig{
			URL: fmt.Sprintf("https://localhost:%d/", srv.Addr().Port()), DialAddr: srv.Addr().String(),
			TLS:       &tls.Config{RootCAs: pool, ServerName: "localhost"},
			ServerKey: key, Fingerprint: fp,
		})
		if err != nil {
			cancel()
			t.Fatalf("fingerprint %q: dial: %v", fp, err)
		}
		rwc, _, err := srv.Accept(ctx)
		if err != nil {
			cancel()
			t.Fatalf("fingerprint %q: accept: %v", fp, err)
		}
		peer := NewStreamLink(rwc)
		if err := link.WritePacket(ctx, []byte("up "+fp)); err != nil {
			t.Fatal(err)
		}
		if p, err := peer.ReadPacket(ctx); err != nil || string(p) != "up "+fp {
			t.Fatalf("fingerprint %q: server got %q %v", fp, p, err)
		}
		if err := peer.WritePacket(ctx, []byte("down")); err != nil {
			t.Fatal(err)
		}
		if p, err := link.ReadPacket(ctx); err != nil || string(p) != "down" {
			t.Fatalf("fingerprint %q: client got %q %v", fp, p, err)
		}
		link.Close()
		peer.Close()
		cancel()
	}
	if _, err := DialH2(context.Background(), H2ClientConfig{URL: "https://x/", ServerKey: key, Fingerprint: "netscape"}); err == nil {
		t.Error("unknown fingerprint accepted")
	}
}

func TestFingerprintRejectsWrongCert(t *testing.T) {
	// uTLS must still verify the server: a cert not in RootCAs fails.
	cert, _ := testCert(t)
	_, otherPool := testCert(t)
	key := make([]byte, 32)
	srv, err := ListenH2("127.0.0.1:0", H2ServerConfig{
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, ServerKey: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	link, err := DialH2(ctx, H2ClientConfig{
		URL: fmt.Sprintf("https://localhost:%d/", srv.Addr().Port()), DialAddr: srv.Addr().String(),
		TLS:       &tls.Config{RootCAs: otherPool, ServerName: "localhost"},
		ServerKey: key, Fingerprint: FingerprintChrome,
	})
	if err != nil {
		t.Fatal(err) // DialH2 connects lazily; the TLS error surfaces on use
	}
	defer link.Close()
	_, err = link.ReadPacket(ctx)
	var uerr x509.UnknownAuthorityError
	if !errors.As(err, &uerr) && (err == nil || !strings.Contains(err.Error(), "certificate signed by unknown authority")) {
		t.Fatalf("chrome fingerprint: want an unknown-authority error, got %v", err)
	}
}
