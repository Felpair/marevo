//go:build linux

package route

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/Felpair/marevo/internal/tun"
	"golang.org/x/sys/unix"
)

// inFreshNetns runs fn on a locked OS thread moved into a new, empty
// network namespace, so the test never touches the host routing table.
// The thread is not unlocked: Go discards it when the goroutine ends.
func inFreshNetns(t *testing.T, fn func()) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Errorf("unshare: %v", err)
			return
		}
		fn()
	}()
	<-done
}

func TestRoutes(t *testing.T) {
	inFreshNetns(t, func() {
		dev, err := tun.Open(tun.Config{Name: "rtest0", Addr: netip.MustParsePrefix("10.200.0.1/24")})
		if err != nil {
			t.Error(err)
			return
		}
		defer dev.Close()
		ifc, err := net.InterfaceByName("rtest0")
		if err != nil {
			t.Error(err)
			return
		}

		// Connected subnet: on-link, no gateway.
		r, err := Get(netip.MustParseAddr("10.200.0.5"))
		if err != nil || r.IfIndex != ifc.Index || r.Gateway.IsValid() {
			t.Errorf("connected route: %+v %v", r, err)
		}

		// Nothing else is routed in an empty namespace.
		if _, err := Get(netip.MustParseAddr("198.51.100.1")); !errors.Is(err, ErrNoRoute) {
			t.Errorf("want ErrNoRoute, got %v", err)
		}

		via := Route{
			Dst:     netip.MustParsePrefix("10.201.0.0/16"),
			Gateway: netip.MustParseAddr("10.200.0.2"),
			IfIndex: ifc.Index,
		}
		if err := Add(via); err != nil {
			t.Errorf("add: %v", err)
			return
		}
		if err := Add(via); !errors.Is(err, ErrExists) {
			t.Errorf("second add: want ErrExists, got %v", err)
		}
		r, err = Get(netip.MustParseAddr("10.201.3.4"))
		if err != nil || r.Gateway != via.Gateway || r.IfIndex != ifc.Index {
			t.Errorf("via route: %+v %v", r, err)
		}

		// Device route without gateway (how the client sends 0/1 into the tunnel).
		half := Route{Dst: netip.MustParsePrefix("0.0.0.0/1"), IfIndex: ifc.Index}
		if err := Add(half); err != nil {
			t.Errorf("add 0/1: %v", err)
		}
		if r, err := Get(netip.MustParseAddr("8.8.8.8")); err != nil || r.IfIndex != ifc.Index {
			t.Errorf("0/1 not used: %+v %v", r, err)
		}

		if err := Delete(via); err != nil {
			t.Errorf("delete: %v", err)
		}
		if err := Delete(via); !errors.Is(err, ErrNoRoute) {
			t.Errorf("second delete: want ErrNoRoute, got %v", err)
		}
		// 10.201.x now falls under 0/1 → the device, not the old gateway.
		if r, _ := Get(netip.MustParseAddr("10.201.3.4")); r.Gateway.IsValid() {
			t.Errorf("deleted route still used: %+v", r)
		}
	})
}

func TestValidation(t *testing.T) {
	if err := Add(Route{Dst: netip.MustParsePrefix("10.0.0.0/8")}); err == nil {
		t.Error("route without gateway and interface accepted")
	}
	if err := Add(Route{Dst: netip.MustParsePrefix("fd00::/8"), IfIndex: 1}); err == nil {
		t.Error("IPv6 accepted")
	}
	if _, err := Get(netip.MustParseAddr("fd00::1")); err == nil {
		t.Error("IPv6 Get accepted")
	}
}
