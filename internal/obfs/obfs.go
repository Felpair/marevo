// Package obfs defines the slots where obfuscation plugs into marevo and
// the no-op defaults. It holds no obfuscation logic itself: a concrete
// obfuscator — lyrebird's transports/obfs4 for stream transports, a
// profile-driven padding/shaper for the datagram path — is written against
// these interfaces (the division of labour is deliberate) and selected by
// config. With nothing selected the defaults here are exact no-ops, so the
// wire is byte-identical to a build without obfs and testbed/netns-e2e.sh
// passes unchanged.
//
// There are two insertion points, matching docs/OBFS-DESIGN.md:
//
//   - StreamObfuscator wraps the raw conn of a stream transport, below
//     marevo's length-prefixed framing. This is where obfs4 goes.
//   - ObfsModule wraps a Link on the datagram path and reshapes the sealed
//     packet stream (timing, cover packets). It never sees plaintext.
//
// Per-datagram size padding is a third point that is NOT here: it happens
// inside session.SendBatch via PADDING frames, because padding must be
// added before sealing. It consumes internal/obfs/profile directly.
package obfs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Felpair/marevo/internal/obfs/profile"
	"github.com/Felpair/marevo/internal/transport"
)

// StreamObfuscator wraps the raw byte-stream connection of a stream
// transport (the conn that transport.NewStreamLink frames) before marevo's
// framing. This is the slot for a connection-level obfuscator such as
// lyrebird's transports/obfs4. It sits above the TCP/TLS conn and below
// marevo's length-prefixed framing. Parameters an obfuscator needs (node
// keys, cert, state dir) are baked into the concrete type by its adapter,
// built from config, so the interface stays minimal.
type StreamObfuscator interface {
	// Name identifies the obfuscator in logs and config (e.g. "obfs4").
	Name() string
	// Client wraps a freshly dialed conn for the client side. addr is the
	// dial target, for obfuscators that need it (SNI, pinning).
	Client(ctx context.Context, conn net.Conn, addr string) (net.Conn, error)
	// Server wraps a just-accepted conn for the server side.
	Server(ctx context.Context, conn net.Conn) (net.Conn, error)
}

// ObfsModule wraps a Link to reshape the sealed packet stream on the
// datagram path: timing (a shaper), cover packets, reordering. It never
// sees plaintext — per-datagram size padding is done earlier, inside
// session.SendBatch via PADDING frames, because that must precede sealing.
type ObfsModule interface {
	// Name identifies the module in logs and config.
	Name() string
	// Wrap returns a Link that layers this module over next. Closing the
	// returned Link must close next. Wrap is called once per link at setup
	// (not per packet) and must not fail: validate everything — profile,
	// role, params — in the ModuleFactory, which returns an error. If a
	// future module genuinely needs to fail per link, change this to
	// (transport.Link, error) before there are many implementors.
	Wrap(next transport.Link) transport.Link
}

// PassStream is the default StreamObfuscator: it returns the conn
// unchanged, so a stream transport is framed exactly as without obfs.
type PassStream struct{}

// Name reports the passthrough name.
func (PassStream) Name() string { return "none" }

// Client returns conn unchanged.
func (PassStream) Client(_ context.Context, conn net.Conn, _ string) (net.Conn, error) {
	return conn, nil
}

// Server returns conn unchanged.
func (PassStream) Server(_ context.Context, conn net.Conn) (net.Conn, error) {
	return conn, nil
}

// PassModule is the default ObfsModule: Wrap returns next unchanged, so the
// datagram path gets zero added overhead and stays byte-identical.
type PassModule struct{}

// Name reports the passthrough name.
func (PassModule) Name() string { return "none" }

// Wrap returns next unchanged.
func (PassModule) Wrap(next transport.Link) transport.Link { return next }

// Chain composes modules over a base Link. mods[0] wraps the base (innermost,
// closest to the wire); mods[len-1] is outermost (what the session uses).
// Nil entries and an empty list are skipped, so Chain(base) == base.
func Chain(base transport.Link, mods ...ObfsModule) transport.Link {
	l := base
	for _, m := range mods {
		if m != nil {
			l = m.Wrap(l)
		}
	}
	return l
}

// Compile-time checks that the defaults satisfy the interfaces.
var (
	_ StreamObfuscator = PassStream{}
	_ ObfsModule       = PassModule{}
)

// --- registry -----------------------------------------------------------
//
// Obfuscators register themselves by name — a ready-made one (lyrebird's
// obfs4) and a self-written one the same way — and config selects them by
// that name, so both plug in without touching the core. Registration
// typically happens in an adapter's init(). The name "none" and the empty
// string always resolve to the passthrough defaults, so a config that names
// nothing yields an exact no-op.

// Options carries config to a factory. Each obfuscator uses only the fields
// it needs: a profile-driven module reads Profile; a stream obfuscator that
// needs keys/cert reads Params.
type Options struct {
	Profile *profile.Profile  // for profile-driven modules (shaper, cover)
	Dir     profile.Dir       // this side's send direction: C2S on the client, S2C on the node
	Params  map[string]string // free-form params (module- or stream-specific)
}

// ModuleFactory builds a datagram ObfsModule from Options. It should return
// a fresh instance each call so a reconnect gets clean per-link state.
type ModuleFactory func(Options) (ObfsModule, error)

// StreamFactory builds a StreamObfuscator from Options.
type StreamFactory func(Options) (StreamObfuscator, error)

var (
	moduleReg = map[string]ModuleFactory{}
	streamReg = map[string]StreamFactory{}
)

func reserved(name string) bool { return name == "" || name == "none" }

// RegisterModule registers a datagram module factory under name. It panics
// on the reserved name "none"/"" or a duplicate — both are programming
// errors, caught at startup.
func RegisterModule(name string, f ModuleFactory) {
	if reserved(name) {
		panic("obfs: RegisterModule reserved name " + name)
	}
	if _, dup := moduleReg[name]; dup {
		panic("obfs: RegisterModule duplicate " + name)
	}
	moduleReg[name] = f
}

// RegisterStream registers a stream obfuscator factory under name.
func RegisterStream(name string, f StreamFactory) {
	if reserved(name) {
		panic("obfs: RegisterStream reserved name " + name)
	}
	if _, dup := streamReg[name]; dup {
		panic("obfs: RegisterStream duplicate " + name)
	}
	streamReg[name] = f
}

// Module resolves one module name. "none"/"" give PassModule; an unknown
// name is an error that names it.
func Module(name string, opts Options) (ObfsModule, error) {
	if reserved(name) {
		return PassModule{}, nil
	}
	f, ok := moduleReg[name]
	if !ok {
		return nil, fmt.Errorf("obfs: unknown module %q (adapter not registered?)", name)
	}
	return f(opts)
}

// Modules resolves a list of names in order. An empty list gives nil, which
// Chain treats as passthrough.
func Modules(names []string, opts Options) ([]ObfsModule, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out := make([]ObfsModule, 0, len(names))
	for _, n := range names {
		m, err := Module(n, opts)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// Stream resolves one stream obfuscator name. "none"/"" give PassStream.
func Stream(name string, opts Options) (StreamObfuscator, error) {
	if reserved(name) {
		return PassStream{}, nil
	}
	f, ok := streamReg[name]
	if !ok {
		return nil, fmt.Errorf("obfs: unknown stream obfuscator %q (adapter not registered?)", name)
	}
	return f(opts)
}

// HandshakeTimeout is the default bound on a StreamObfuscator's own
// handshake (before the Noise handshake, which has its own deadline).
const HandshakeTimeout = 10 * time.Second

// HandshakeTimeouter may be implemented by a StreamObfuscator whose
// protocol prescribes its own handshake timing. The server side matters
// most: a probe-resistant obfuscator (obfs4) keeps a failed connection open
// for a randomised time before closing it, and cutting that short at a
// fixed bound would make every probe see the same close time — a
// fingerprint. Return the longest the handshake may legitimately take on
// that side, including any such delay; zero means HandshakeTimeout.
type HandshakeTimeouter interface {
	HandshakeTimeout(server bool) time.Duration
}

// ErrHandshakeTimeout is returned when a StreamObfuscator handshake runs
// past its bound.
var ErrHandshakeTimeout = errors.New("obfs: stream obfuscator handshake timed out")

// ClientHandshake runs so.Client on a freshly dialed conn under a bound: a
// blocked Read does not observe ctx, so without one a peer (or a middlebox)
// that accepts and then stays silent would hang the client's dial for ever.
// The bound is the earlier of ctx's deadline and the obfuscator's handshake
// timeout (HandshakeTimeouter, else HandshakeTimeout). It is enforced by a
// timer that forces the conn's deadline to "now" when it expires or ctx is
// cancelled, so an obfuscator that sets its own (longer) conn deadline
// cannot extend it. The conn deadline is cleared before returning. On error
// conn is closed.
func ClientHandshake(ctx context.Context, so StreamObfuscator, conn net.Conn, addr string) (net.Conn, error) {
	return handshake(ctx, so, false, conn, func(hctx context.Context) (net.Conn, error) {
		return so.Client(hctx, conn, addr)
	})
}

// ServerHandshake is ClientHandshake for a just-accepted conn.
func ServerHandshake(ctx context.Context, so StreamObfuscator, conn net.Conn) (net.Conn, error) {
	return handshake(ctx, so, true, conn, func(hctx context.Context) (net.Conn, error) {
		return so.Server(hctx, conn)
	})
}

func handshake(ctx context.Context, so StreamObfuscator, server bool, conn net.Conn, run func(context.Context) (net.Conn, error)) (net.Conn, error) {
	limit := HandshakeTimeout
	if ht, ok := so.(HandshakeTimeouter); ok {
		if d := ht.HandshakeTimeout(server); d > 0 {
			limit = d
		}
	}
	ctxBound := false
	if d, ok := ctx.Deadline(); ok && time.Until(d) < limit {
		ctxBound = true
	}
	hctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	dl, _ := hctx.Deadline()
	_ = conn.SetDeadline(dl)
	// Fires at the bound and on cancellation, whatever deadline the
	// obfuscator may have set on conn meanwhile.
	stop := context.AfterFunc(hctx, func() { _ = conn.SetDeadline(time.Now()) })
	wc, err := run(hctx)
	if !stop() && err == nil {
		// The bound fired just as the handshake finished: conn now has a
		// past deadline and is unusable.
		err = hctx.Err()
	}
	if err != nil {
		conn.Close()
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case hctx.Err() != nil:
			return nil, fmt.Errorf("%w after %v", ErrHandshakeTimeout, limit)
		}
		// The conn deadline can fire a hair before the context reports
		// expiry: name the bound that actually ended the handshake.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			if ctxBound {
				return nil, context.DeadlineExceeded
			}
			return nil, fmt.Errorf("%w: %v", ErrHandshakeTimeout, err)
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return wc, nil
}
