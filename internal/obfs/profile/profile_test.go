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

func TestSampleRejected(t *testing.T) {
	_, err := Decode([]byte(`name="x"` + "\n" + `mode="sample"`))
	if err == nil {
		t.Fatal("expected mode=sample to be rejected until implemented, got nil")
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
