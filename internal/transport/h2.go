package transport

// HTTP/2 stream transport. A session runs inside one full-duplex HTTP/2
// stream: the client's request body carries client→server packets, the
// response body carries server→client packets. To an observer it is an
// ordinary long-lived HTTPS request.
//
// A request reaches the tunnel only if it is a POST to the configured path
// carrying a valid knock cookie (an HMAC over a coarse time window, shared
// via the node's public key). Every other request — a scan, a probe, a
// real browser — goes to the Fallback handler, which should serve the
// operator's own cover site. The knock is not the real authentication:
// the Noise handshake inside the stream is. It only keeps the tunnel
// endpoint from answering casual scanners.
//
// This file uses only the standard library plus golang.org/x/net/http2, so
// it builds on every platform; batching (ADR-0001/0002) is UDP-only and
// does not apply here.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	// DefaultH2Path is the request path the tunnel uses; the cover site
	// gets everything else.
	DefaultH2Path = "/"
	// DefaultCookieName is the knock cookie's name; "sid" looks ordinary.
	DefaultCookieName = "sid"
	// knockWindow is how coarse the knock timestamp is: a token is valid
	// for this window and the one before it, so clock skew up to ~1 window
	// is tolerated without letting a captured token replay for long.
	knockWindow = 30 * time.Second
)

// SecretFromKey derives a knock secret from the node's static public key, so
// both sides agree with no extra configuration. NOTE: the node's public key
// is not secret — anyone who knows it (and this public algorithm) can compute
// the same knock token, so this does not actually hide the H2 endpoint from a
// scanner that has the key. It is a zero-config fallback only; configure a
// real shared secret with SecretFromPassphrase for endpoint hiding to mean
// anything.
func SecretFromKey(serverPublicKey []byte) []byte {
	m := hmac.New(sha256.New, []byte("marevo/h2/knock/v1"))
	m.Write(serverPublicKey)
	return m.Sum(nil)
}

// SecretFromPassphrase derives a 32-byte knock secret from an operator-chosen
// passphrase shared out of band by client and node, independent of the Noise
// keys. This is the knock secret that actually hides the endpoint: it is not
// derivable from any public value. Normalizing through HMAC lets the operator
// use a short passphrase safely.
func SecretFromPassphrase(passphrase string) []byte {
	m := hmac.New(sha256.New, []byte("marevo/h2/knock/secret/v1"))
	m.Write([]byte(passphrase))
	return m.Sum(nil)
}

func knockToken(secret []byte, t time.Time) string {
	var w [8]byte
	binary.BigEndian.PutUint64(w[:], uint64(t.UnixNano()/int64(knockWindow)))
	m := hmac.New(sha256.New, secret)
	m.Write(w[:])
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:22]
}

// knockValid accepts the current and previous window.
func knockValid(secret []byte, got string, now time.Time) bool {
	return hmac.Equal([]byte(got), []byte(knockToken(secret, now))) ||
		hmac.Equal([]byte(got), []byte(knockToken(secret, now.Add(-knockWindow))))
}

// --- client ---

// H2ClientConfig configures a dial to an HTTP/2 node.
type H2ClientConfig struct {
	URL        string      // https://host:port/path to POST to
	TLS        *tls.Config // server verification; SNI etc. are the caller's
	Secret     []byte      // knock secret; if nil, derived from ServerKey
	ServerKey  []byte      // node public key, used to derive Secret
	CookieName string      // default "sid"
	// DialAddr, if set, is the IP:port to connect to instead of resolving
	// the URL's host; TLS and the Host header still use the URL's host.
	// The client sets it so reconnects go to the address its routes and
	// kill switch were built for.
	DialAddr string
	// Fingerprint is the browser whose TLS ClientHello the client sends
	// (FingerprintChrome, …; see h2_fingerprint.go). Empty: DefaultFingerprint.
	Fingerprint string
	Now         func() time.Time
}

// DialH2 opens one full-duplex HTTP/2 stream and returns it as a Link.
func DialH2(ctx context.Context, cfg H2ClientConfig) (Link, error) {
	if cfg.URL == "" {
		return nil, errors.New("transport: H2 URL is required")
	}
	secret := cfg.Secret
	if secret == nil {
		if len(cfg.ServerKey) == 0 {
			return nil, errors.New("transport: H2 needs Secret or ServerKey")
		}
		secret = SecretFromKey(cfg.ServerKey)
	}
	cookie := cfg.CookieName
	if cookie == "" {
		cookie = DefaultCookieName
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	dialTLS, err := h2DialTLS(cfg.Fingerprint, cfg.DialAddr)
	if err != nil {
		return nil, err
	}
	tr := &http2.Transport{TLSClientConfig: cfg.TLS, DialTLSContext: dialTLS}

	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, pr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.AddCookie(&http.Cookie{Name: cookie, Value: knockToken(secret, now())})

	s := &h2ClientStream{pw: pw, ready: make(chan struct{}), tr: tr}
	go func() {
		resp, err := tr.RoundTrip(req)
		if err == nil && resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			err = fmt.Errorf("transport: node returned HTTP %d", resp.StatusCode)
		}
		s.resp, s.respErr = resp, err
		close(s.ready)
	}()
	return NewStreamLink(s), nil
}

// h2ClientStream is a duplex stream: writes go into the request body pipe,
// reads come from the response body once it arrives.
type h2ClientStream struct {
	pw      *io.PipeWriter
	tr      *http2.Transport
	ready   chan struct{}
	resp    *http.Response
	respErr error

	rc        io.ReadCloser
	closeOnce sync.Once
}

func (s *h2ClientStream) Read(p []byte) (int, error) {
	if s.rc == nil {
		<-s.ready
		if s.respErr != nil {
			return 0, s.respErr
		}
		s.rc = s.resp.Body
	}
	return s.rc.Read(p)
}

func (s *h2ClientStream) Write(p []byte) (int, error) { return s.pw.Write(p) }

func (s *h2ClientStream) Close() error {
	s.closeOnce.Do(func() {
		s.pw.Close()
		<-s.ready
		if s.resp != nil {
			s.resp.Body.Close()
		}
		s.tr.CloseIdleConnections()
	})
	return nil
}

// --- server ---

// H2ServerConfig configures the node's HTTP/2 listener.
type H2ServerConfig struct {
	TLS        *tls.Config  // must carry the server certificate
	Secret     []byte       // knock secret; if nil, derived from ServerKey
	ServerKey  []byte       // node public key, used to derive Secret
	Path       string       // tunnel path; default "/"
	CookieName string       // default "sid"
	Fallback   http.Handler // non-tunnel requests; nil → 404
	Now        func() time.Time
}

// H2Server accepts tunnel streams over HTTP/2 and serves everything else
// to the cover handler.
type H2Server struct {
	cfg     H2ServerConfig
	srv     *http.Server
	ln      net.Listener
	accept  chan h2Accepted
	done    chan struct{}
	closeMu sync.Once
}

type h2Accepted struct {
	stream *h2ServerStream
	addr   netip.AddrPort
}

// ListenH2 starts serving on addr. Serve runs in the background; use Accept.
func ListenH2(addr string, cfg H2ServerConfig) (*H2Server, error) {
	if cfg.TLS == nil || len(cfg.TLS.Certificates) == 0 {
		return nil, errors.New("transport: H2 server needs a TLS certificate")
	}
	if cfg.Secret == nil {
		if len(cfg.ServerKey) == 0 {
			return nil, errors.New("transport: H2 needs Secret or ServerKey")
		}
		cfg.Secret = SecretFromKey(cfg.ServerKey)
	}
	if cfg.Path == "" {
		cfg.Path = DefaultH2Path
	}
	if cfg.CookieName == "" {
		cfg.CookieName = DefaultCookieName
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Fallback == nil {
		cfg.Fallback = http.NotFoundHandler()
	}
	tlsConf := cfg.TLS.Clone()
	tlsConf.NextProtos = []string{"h2"}
	ln, err := tls.Listen("tcp", addr, tlsConf)
	if err != nil {
		return nil, err
	}
	s := &H2Server{cfg: cfg, ln: ln, accept: make(chan h2Accepted), done: make(chan struct{})}
	s.srv = &http.Server{Handler: http.HandlerFunc(s.handle), ReadHeaderTimeout: 10 * time.Second}
	if err := http2.ConfigureServer(s.srv, &http2.Server{}); err != nil {
		ln.Close()
		return nil, err
	}
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// surfaced to Accept via done
		}
		s.Close()
	}()
	return s, nil
}

func (s *H2Server) handle(w http.ResponseWriter, r *http.Request) {
	if !s.isTunnel(r) {
		s.cfg.Fallback.ServeHTTP(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	addr, _ := netip.ParseAddrPort(r.RemoteAddr)
	stream := &h2ServerStream{body: r.Body, reqs: make(chan h2WriteReq), done: make(chan struct{})}
	select {
	case s.accept <- h2Accepted{stream, netip.AddrPortFrom(addr.Addr().Unmap().WithZone(""), addr.Port())}:
	case <-s.done:
		http.Error(w, "", http.StatusServiceUnavailable)
		return
	case <-r.Context().Done():
		return
	}
	// The response writer belongs to this goroutine only: pump outgoing
	// packets here (the session writes from another goroutine via reqs),
	// while the session reads the request body on its own goroutine. That
	// is the one split net/http allows for a duplex HTTP/2 stream.
	for {
		select {
		case req := <-stream.reqs:
			_, err := w.Write(req.p)
			if err == nil {
				flusher.Flush()
			}
			req.done <- err
		case <-stream.done:
			return
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		}
	}
}

func (s *H2Server) isTunnel(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.Path != s.cfg.Path {
		return false
	}
	c, err := r.Cookie(s.cfg.CookieName)
	if err != nil {
		return false
	}
	return knockValid(s.cfg.Secret, c.Value, s.cfg.Now())
}

// Accept returns the next tunnel stream and the client's address. Wrap the
// stream with NewStreamLink and hand it to session.Respond.
func (s *H2Server) Accept(ctx context.Context) (io.ReadWriteCloser, netip.AddrPort, error) {
	select {
	case a := <-s.accept:
		return a.stream, a.addr, nil
	case <-s.done:
		return nil, netip.AddrPort{}, ErrClosed
	case <-ctx.Done():
		return nil, netip.AddrPort{}, ctx.Err()
	}
}

// Addr is the address the server listens on.
func (s *H2Server) Addr() netip.AddrPort {
	return s.ln.Addr().(*net.TCPAddr).AddrPort()
}

// Close stops the server.
func (s *H2Server) Close() error {
	s.closeMu.Do(func() {
		close(s.done)
		s.srv.Close()
	})
	return nil
}

// h2ServerStream turns one HTTP/2 request/response into a duplex stream.
// Reads come straight from the request body; writes are handed to the
// handler goroutine over reqs, so the response writer is only ever touched
// there.
type h2WriteReq struct {
	p    []byte
	done chan error
}

type h2ServerStream struct {
	body io.ReadCloser
	reqs chan h2WriteReq
	done chan struct{}
	once sync.Once
}

func (s *h2ServerStream) Read(p []byte) (int, error) { return s.body.Read(p) }

func (s *h2ServerStream) Write(p []byte) (int, error) {
	req := h2WriteReq{p: p, done: make(chan error, 1)}
	select {
	case s.reqs <- req:
	case <-s.done:
		return 0, errH2Closed
	}
	select {
	case err := <-req.done:
		if err != nil {
			return 0, err
		}
		return len(p), nil
	case <-s.done:
		return 0, errH2Closed
	}
}

// Close ends the stream: the handler returns and the request body is
// closed, which also unblocks a pending Read.
func (s *h2ServerStream) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.body.Close()
	})
	return nil
}

var errH2Closed = errors.New("transport: h2 stream closed")
