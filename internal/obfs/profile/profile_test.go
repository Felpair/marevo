package profile

import "testing"

const sample = `
name = "nextcloud-webdav"
mtu  = 1360
mode = "nearest"

[[size.c2s.bucket]]
upto = 80
weight = 0.4
[[size.c2s.bucket]]
upto = 576
weight = 0.2
[[size.c2s.bucket]]
upto = 1360
weight = 0.4

[[size.s2c.bucket]]
upto = 1360
weight = 0.8
[[size.s2c.bucket]]
upto = 600
weight = 0.1
[[size.s2c.bucket]]
upto = 80
weight = 0.1

[iat.c2s]
quantiles_ms = [0.2, 1.0, 4.0, 12.0, 40.0]
[iat.s2c]
quantiles_ms = [0.1, 0.5, 2.0, 8.0]
`

func TestDecodeSample(t *testing.T) {
	p, err := Decode([]byte(sample))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p.Name != "nextcloud-webdav" || p.MTU != 1360 || p.Mode != ModeNearest {
		t.Fatalf("header wrong: %s", p)
	}
	if len(p.SizeFor(C2S).Bucket) != 3 || len(p.SizeFor(S2C).Bucket) != 3 {
		t.Fatalf("buckets wrong: %s", p)
	}
	if len(p.IATFor(C2S).QuantilesMs) != 5 || len(p.IATFor(S2C).QuantilesMs) != 4 {
		t.Fatalf("iat wrong: %s", p)
	}
}

func TestDefaults(t *testing.T) {
	p, err := Decode([]byte(`name = "x"`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if p.MTU != DefaultMTU {
		t.Fatalf("mtu default = %d, want %d", p.MTU, DefaultMTU)
	}
	if p.Mode != ModeNearest {
		t.Fatalf("mode default = %q, want %q", p.Mode, ModeNearest)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	_, err := Decode([]byte(`name = "x"` + "\n" + `bogus = 1`))
	if err == nil {
		t.Fatal("expected error for unknown key, got nil")
	}
}

func TestPadTargetNearest(t *testing.T) {
	d := SizeDist{Bucket: []Bucket{{UpTo: 80}, {UpTo: 576}, {UpTo: 1360}}}
	cases := []struct {
		n, want int
	}{
		{1, 80},     // smallest bucket
		{80, 80},    // exact
		{81, 576},   // next up
		{576, 576},  // exact
		{900, 1360}, // next up
		{1360, 1360},
		{1400, 1400}, // above all buckets: unchanged, never shrink
	}
	for _, c := range cases {
		if got := d.PadTarget(c.n); got != c.want {
			t.Errorf("PadTarget(%d) = %d, want %d", c.n, got, c.want)
		}
	}
}

func TestPadTargetEmptyIsNoop(t *testing.T) {
	var d SizeDist
	for _, n := range []int{1, 100, 1360} {
		if got := d.PadTarget(n); got != n {
			t.Errorf("empty PadTarget(%d) = %d, want %d (no-op)", n, got, n)
		}
	}
}

func TestSampleMode(t *testing.T) {
	src := `name="x"` + "\n" + `mode="sample"` + "\n" +
		`[[size.c2s.bucket]]` + "\n" + `upto=100` + "\n" + `weight=1` + "\n" +
		`[[size.c2s.bucket]]` + "\n" + `upto=200` + "\n" + `weight=3` + "\n" +
		`[[size.c2s.bucket]]` + "\n" + `upto=300` + "\n" + `weight=0`
	p, err := Decode([]byte(src))
	if err != nil {
		t.Fatalf("mode=sample must be accepted: %v", err)
	}
	d := p.SizeFor(C2S)
	counts := map[int]int{}
	const n = 20000
	for i := 0; i < n; i++ {
		counts[d.PadTargetSample(50)]++
	}
	if counts[300] != 0 {
		t.Errorf("zero-weight bucket chosen %d times", counts[300])
	}
	if f := float64(counts[200]) / n; f < 0.72 || f > 0.78 {
		t.Errorf("bucket 200 frequency %.3f, want ~0.75", f)
	}
	// Only buckets >= n are eligible: 150 can only go to 200 (300 has weight 0).
	for i := 0; i < 1000; i++ {
		if got := d.PadTargetSample(150); got != 200 {
			t.Fatalf("PadTargetSample(150) = %d, want 200", got)
		}
	}
	// No eligible weight at all -> falls back to nearest; above all -> unchanged.
	if got := d.PadTargetSample(250); got != 300 {
		t.Errorf("PadTargetSample(250) = %d, want 300 (nearest fallback)", got)
	}
	if got := d.PadTargetSample(400); got != 400 {
		t.Errorf("PadTargetSample(400) = %d, want 400 (never shrink)", got)
	}
}

func TestUnit(t *testing.T) {
	p, err := Decode([]byte(`name="x"`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Unit != UnitPlaintext || p.MTU != DefaultMTU {
		t.Errorf("defaults = unit %q mtu %d, want %q %d", p.Unit, p.MTU, UnitPlaintext, DefaultMTU)
	}
	ip, err := Decode([]byte(`name="x"` + "\n" + `unit="ip"`))
	if err != nil {
		t.Fatal(err)
	}
	if ip.MTU != DefaultIPMTU {
		t.Errorf("unit=ip default mtu = %d, want %d", ip.MTU, DefaultIPMTU)
	}
	if _, err := Decode([]byte(`name="x"` + "\n" + `unit="wire"`)); err == nil {
		t.Error("unknown unit accepted")
	}
}

func TestPadFuncUnits(t *testing.T) {
	const buckets = "\n[[size.c2s.bucket]]\nupto=200\nweight=1\n[[size.c2s.bucket]]\nupto=1500\nweight=1"
	// Any overhead works; the point is the plaintext<->IP conversion.
	const off = 60

	pt, err := Decode([]byte(`name="x"` + "\n" + `mtu=1500` + buckets))
	if err != nil {
		t.Fatal(err)
	}
	if got := pt.PadFunc(C2S)(100, off); got != 200 {
		t.Errorf("plaintext unit: PadFunc(100) = %d, want 200 (overhead ignored)", got)
	}

	ip, err := Decode([]byte(`name="x"` + "\n" + `unit="ip"` + buckets))
	if err != nil {
		t.Fatal(err)
	}
	f := ip.PadFunc(C2S)
	// 100 plaintext + 60 overhead = 160 on the wire -> bucket 200 -> 140 plaintext.
	if got := f(100, off); got != 140 {
		t.Errorf("ip unit: PadFunc(100) = %d, want 140", got)
	}
	// 150 + 60 = 210 -> bucket 1500 -> 1440.
	if got := f(150, off); got != 1440 {
		t.Errorf("ip unit: PadFunc(150) = %d, want 1440", got)
	}
	// Above every bucket: unchanged, never shrinks.
	if got := f(1450, off); got != 1450 {
		t.Errorf("ip unit: PadFunc(1450) = %d, want 1450", got)
	}
}

func TestIATLevels(t *testing.T) {
	base := `name="x"` + "\n[iat.c2s]\nquantiles_ms=[1,2,3]\n"
	ok := []string{
		"",
		"levels=[0.1,0.5,0.9]",
		"levels=[0,0.5,1]",
	}
	for _, l := range ok {
		if _, err := Decode([]byte(base + l)); err != nil {
			t.Errorf("%q rejected: %v", l, err)
		}
	}
	bad := []string{
		"levels=[0.1,0.5]",     // length mismatch
		"levels=[0.1,0.5,1.5]", // out of range
		"levels=[-0.1,0.5,0.9]",
		"levels=[0.5,0.5,0.9]", // not strictly ascending
		"levels=[0.9,0.5,0.1]",
	}
	for _, l := range bad {
		if _, err := Decode([]byte(base + l)); err == nil {
			t.Errorf("%q accepted", l)
		}
	}
}

func TestBucketsSorted(t *testing.T) {
	// Buckets given out of order must come back ascending by UpTo.
	src := `name="x"` + "\n" +
		`[[size.c2s.bucket]]` + "\n" + `upto=1360` + "\n" + `weight=0.5` + "\n" +
		`[[size.c2s.bucket]]` + "\n" + `upto=80` + "\n" + `weight=0.5`
	p, err := Decode([]byte(src))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	bs := p.SizeFor(C2S).Bucket
	if len(bs) != 2 || bs[0].UpTo != 80 || bs[1].UpTo != 1360 {
		t.Fatalf("buckets not sorted ascending: %+v", bs)
	}
}

func TestValidate(t *testing.T) {
	bad := []string{
		`name="x"` + "\n" + `mode="weird"`,
		`name="x"` + "\n" + `mtu=-1`,
		`name="x"` + "\n" + `[[size.c2s.bucket]]` + "\n" + `upto=5000` + "\n" + `weight=1`, // > mtu
		`name="x"` + "\n" + `[[size.c2s.bucket]]` + "\n" + `upto=80` + "\n" + `weight=-1`,  // neg weight
		`name="x"` + "\n" + `[[size.c2s.bucket]]` + "\n" + `upto=80` + "\n" + `weight=nan`, // NaN weight
		`name="x"` + "\n" + `[[size.c2s.bucket]]` + "\n" + `upto=80` + "\n" + `weight=inf`, // Inf weight
		`name="x"` + "\n" + `[iat.c2s]` + "\n" + `quantiles_ms=[4.0, 1.0]`,                 // not ascending
		`name="x"` + "\n" + `[iat.c2s]` + "\n" + `quantiles_ms=[nan]`,                      // NaN quantile
	}
	for i, src := range bad {
		if _, err := Decode([]byte(src)); err == nil {
			t.Errorf("case %d: expected validation error, got nil", i)
		}
	}
}
