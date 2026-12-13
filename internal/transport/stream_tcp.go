package transport

import (
	"context"
	"net"
	"net/netip"
	"sync"
)

// This is the plain-TCP stream transport. It carries marevo's
// length-prefixed framing (NewStreamLink) over a TCP connection, with an
// optional connection-level obfuscator layered in by the caller.
//
// The obfuscator seam lives in cmd, not here: the caller dials/accepts a
// raw net.Conn through these helpers, wraps it with an obfs.StreamObfuscator
// (e.g. lyrebird obfs4), and only then calls NewStreamLink. Keeping the wrap
// out of this package avoids an import cycle (obfs already depends on
// transport) and, on the server, lets the per-connection obfuscator
// handshake run in the caller's goroutine instead of blocking the accept
// loop — the same shape as the HTTP/2 transport.
//
// Unlike H2, this transport adds no TLS of its own: obfs4 brings its own
// handshake, and with no obfuscator the stream is plain TCP carrying
// marevo's Noise session, which already provides the cryptography.

// DialTCPStream dials a TCP connection to addr. The caller wraps the
// returned conn with a StreamObfuscator (if any) and then NewStreamLink.
func DialTCPStream(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

// TCPStreamServer accepts TCP connections for the stream transport. Accept
// returns the raw conn; the caller applies the server-side obfuscator and
// NewStreamLink per connection.
type TCPStreamServer struct {
	ln     net.Listener
	closed sync.Once
}

// ListenTCPStream starts a TCP listener on addr.
func ListenTCPStream(addr string) (*TCPStreamServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &TCPStreamServer{ln: ln}, nil
}

// Addr reports the listen address (useful when addr used port 0).
func (s *TCPStreamServer) Addr() net.Addr { return s.ln.Addr() }

// Accept returns the next connection and its remote address. It unblocks
// when ctx is cancelled or Close is called, returning ctx.Err() in the
// former case.
func (s *TCPStreamServer) Accept(ctx context.Context) (net.Conn, netip.AddrPort, error) {
	// Closing the listener is what unblocks a pending Accept; cancel on ctx
	// and drop the hook once Accept returns on its own.
	stop := context.AfterFunc(ctx, func() { s.ln.Close() })
	conn, err := s.ln.Accept()
	cancelled := !stop()
	if err != nil {
		if cancelled {
			return nil, netip.AddrPort{}, ctx.Err()
		}
		return nil, netip.AddrPort{}, err
	}
	ap, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	return conn, ap, nil
}

// Close stops the listener. Accept then returns an error.
func (s *TCPStreamServer) Close() error {
	var err error
	s.closed.Do(func() { err = s.ln.Close() })
	return err
}
