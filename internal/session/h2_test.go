package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/transport"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: mustParse(t, der)}
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestH2EndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srvKey, _ := crypto.GenerateKeyPair(nil)
	cliKey, _ := crypto.GenerateKeyPair(nil)
	cert := selfSigned(t)

	coverHit := make(chan struct{}, 1)
	cover := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case coverHit <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html>my cover site</html>"))
	})

	h2, err := transport.ListenH2("127.0.0.1:0", transport.H2ServerConfig{
		TLS:       &tls.Config{Certificates: []tls.Certificate{cert}},
		ServerKey: srvKey.Public[:],
		Fallback:  cover,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()

	// Server: accept one stream, run the responder handshake, echo frames.
	serverReady := make(chan *Session, 1)
	go func() {
		rwc, _, err := h2.Accept(ctx)
		if err != nil {
			return
		}
		s, err := Respond(ctx, transport.NewStreamLink(rwc), RespondConfig{
			Static:    srvKey,
			Authorize: AllowList(PeerKey(cliKey.Public)),
		})
		if err != nil {
			t.Errorf("respond: %v", err)
			return
		}
		serverReady <- s
		for {
			f, err := s.Recv(ctx)
			if err != nil {
				return
			}
			_ = s.Send(ctx, frame.Frame{Type: frame.Data, StreamID: f.StreamID, Payload: append([]byte("echo:"), f.Payload...)})
		}
	}()

	url := fmt.Sprintf("https://%s/", h2.Addr())
	clientTLS := &tls.Config{RootCAs: poolOf(cert), ServerName: "localhost"}
	link, err := transport.DialH2(ctx, transport.H2ClientConfig{
		URL: url, TLS: clientTLS, ServerKey: srvKey.Public[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := Dial(ctx, link, ClientConfig{
		Static: cliKey, ServerStatic: srvKey.Public[:], HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial over h2: %v", err)
	}
	defer cli.Close()
	if !cli.Props().Reliable {
		t.Fatal("h2 link should report a reliable stream")
	}

	for i := 0; i < 20; i++ {
		msg := fmt.Sprintf("packet-%d", i)
		if err := cli.Send(ctx, frame.Frame{Type: frame.Data, StreamID: 1, Payload: []byte(msg)}); err != nil {
			t.Fatal(err)
		}
		f, err := cli.Recv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if string(f.Payload) != "echo:"+msg {
			t.Fatalf("got %q", f.Payload)
		}
	}
	<-serverReady

	// A plain GET without the knock cookie must reach the cover site.
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS, ForceAttemptHTTP2: true}, Timeout: 3 * time.Second}
	resp, err := hc.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	select {
	case <-coverHit:
	case <-time.After(2 * time.Second):
		t.Fatal("non-tunnel request did not reach the cover handler")
	}
}

func poolOf(cert tls.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(cert.Leaf)
	return p
}
