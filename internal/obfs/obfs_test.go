package obfs

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"

	"github.com/Felpair/marevo/internal/transport"
)

// regSeq gives each registration a process-unique name, so the global
// registry's duplicate-panic does not trip under `go test -count=2`.
var regSeq atomic.Uint64

func uniqueName(p string) string { return fmt.Sprintf("%s-%d", p, regSeq.Add(1)) }

// fakeLink is a minimal Link for identity checks.
type fakeLink struct{ transport.Link }

func TestPassModuleIsIdentity(t *testing.T) {
	base := &fakeLink{}
	if got := (PassModule{}).Wrap(base); got != transport.Link(base) {
		t.Fatal("PassModule.Wrap must return the same Link")
	}
	if (PassModule{}).Name() != "none" {
		t.Fatalf("PassModule name = %q", (PassModule{}).Name())
	}
}

func TestPassStreamIsIdentity(t *testing.T) {
	c, _ := net.Pipe()
	defer c.Close()
	got, err := (PassStream{}).Client(context.Background(), c, "addr")
	if err != nil || got != c {
		t.Fatalf("PassStream.Client must return the same conn unchanged, got %v err %v", got, err)
	}
	got, err = (PassStream{}).Server(context.Background(), c)
	if err != nil || got != c {
		t.Fatalf("PassStream.Server must return the same conn unchanged")
	}
}

func TestChainEmptyIsBase(t *testing.T) {
	base := &fakeLink{}
	if got := Chain(base); got != transport.Link(base) {
		t.Fatal("Chain with no modules must return base unchanged")
	}
	if got := Chain(base, PassModule{}, PassModule{}); got != transport.Link(base) {
		t.Fatal("Chain of passthroughs must return base unchanged")
	}
}

func TestRegistryUnknownAndNone(t *testing.T) {
	// "none"/"" always resolve to passthrough without registration.
	if m, err := Module("none", Options{}); err != nil || m.Name() != "none" {
		t.Fatalf("Module(none) = %v, %v", m, err)
	}
	if s, err := Stream("", Options{}); err != nil || s.Name() != "none" {
		t.Fatalf("Stream(\"\") = %v, %v", s, err)
	}
	if _, err := Module("nope", Options{}); err == nil {
		t.Fatal("unknown module must error")
	}
	if _, err := Stream("nope", Options{}); err == nil {
		t.Fatal("unknown stream obfuscator must error")
	}
}

func TestRegisterAndResolve(t *testing.T) {
	name := uniqueName("test-mod")
	RegisterModule(name, func(Options) (ObfsModule, error) { return PassModule{}, nil })
	m, err := Module(name, Options{})
	if err != nil || m == nil {
		t.Fatalf("resolve registered module: %v, %v", m, err)
	}
	mods, err := Modules([]string{name, "none"}, Options{})
	if err != nil || len(mods) != 2 {
		t.Fatalf("Modules list: %v, %v", mods, err)
	}
}

func TestRegisterReservedPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("RegisterModule(\"none\", …) must panic")
		}
	}()
	RegisterModule("none", func(Options) (ObfsModule, error) { return PassModule{}, nil })
}
