package builtin

import (
	"testing"

	"github.com/Felpair/marevo/internal/obfs"
	"github.com/Felpair/marevo/internal/obfs/profile"
	"github.com/Felpair/marevo/internal/obfs/shaper"
)

const prof = `
name = "t"
[iat.c2s]
quantiles_ms = [0.2, 1.0, 4.0, 12.0, 40.0]
[iat.s2c]
quantiles_ms = [0.1, 0.5, 2.0, 8.0]
`

func TestShaperRegisteredAndResolves(t *testing.T) {
	p, err := profile.Decode([]byte(prof))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []profile.Dir{profile.C2S, profile.S2C} {
		m, err := obfs.Module("shaper", obfs.Options{
			Profile: p, Dir: d,
			Params: map[string]string{"max_delay_ms": "50", "seed": "1"},
		})
		if err != nil {
			t.Fatalf("resolve shaper dir=%d: %v", d, err)
		}
		if m.Name() != "shaper" {
			t.Fatalf("name = %q", m.Name())
		}
	}
}

func TestShaperNeedsProfile(t *testing.T) {
	if _, err := obfs.Module("shaper", obfs.Options{Dir: profile.C2S}); err == nil {
		t.Fatal("shaper without a profile must error")
	}
}

func TestShaperBadParams(t *testing.T) {
	p, _ := profile.Decode([]byte(prof))
	if _, err := obfs.Module("shaper", obfs.Options{
		Profile: p, Dir: profile.C2S,
		Params: map[string]string{"seed": "notanumber"},
	}); err == nil {
		t.Fatal("bad seed must error")
	}
	if _, err := obfs.Module("shaper", obfs.Options{
		Profile: p, Dir: profile.C2S,
		Params: map[string]string{"max_delay_ms": "-"},
	}); err == nil {
		t.Fatal("bad max_delay_ms must error")
	}
}

func TestShaperNoIATForDirection(t *testing.T) {
	// A profile with size buckets but no IAT quantiles must fail clearly
	// for the shaped direction, not silently pass.
	p, err := profile.Decode([]byte("name = \"no-iat\"\n[[size.c2s.bucket]]\nupto = 1360\nweight = 1.0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obfs.Module("shaper", obfs.Options{Profile: p, Dir: profile.C2S}); err == nil {
		t.Fatal("shaper with no IAT quantiles for the direction must error")
	}
}

func TestNodeUsesPerLinkSeedClientUsesTemplate(t *testing.T) {
	p, err := profile.Decode([]byte(prof))
	if err != nil {
		t.Fatal(err)
	}
	nodeMod, err := obfs.Module("shaper", obfs.Options{Profile: p, Dir: profile.S2C})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := nodeMod.(*nodeShaper); !ok {
		t.Fatalf("node (S2C) must use per-link seeding, got %T", nodeMod)
	}
	cliMod, err := obfs.Module("shaper", obfs.Options{Profile: p, Dir: profile.C2S})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cliMod.(*shaper.Template); !ok {
		t.Fatalf("client (C2S) must use the Template directly, got %T", cliMod)
	}
}
