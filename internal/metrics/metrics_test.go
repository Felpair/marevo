package metrics

import (
	"bytes"
	"io"
	"math"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := NewRegistry()
	n := 0.0
	r.Counter("marevo_handshakes_total", "Handshakes accepted.", func() float64 { n++; return n })
	r.Gauge("marevo_sessions", "Active sessions.", func() float64 { return 2 })
	r.CounterVec("marevo_peer_rx_bytes_total", "Bytes received per peer.", func(e Emit) {
		e(1500, "peer", "laptop")
		e(9, "peer", `we"ird\name`+"\n")
	})
	r.GaugeVec("marevo_build_info", "Build information.", func(e Emit) {
		e(1, "version", "dev", "tun_offload", "true")
	})
	r.Gauge("marevo_nan", "Not a number\nsecond line.", func() float64 { return math.NaN() })

	var b bytes.Buffer
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP marevo_handshakes_total Handshakes accepted.
# TYPE marevo_handshakes_total counter
marevo_handshakes_total 1
# HELP marevo_sessions Active sessions.
# TYPE marevo_sessions gauge
marevo_sessions 2
# HELP marevo_peer_rx_bytes_total Bytes received per peer.
# TYPE marevo_peer_rx_bytes_total counter
marevo_peer_rx_bytes_total{peer="laptop"} 1500
marevo_peer_rx_bytes_total{peer="we\"ird\\name\n"} 9
# HELP marevo_build_info Build information.
# TYPE marevo_build_info gauge
marevo_build_info{version="dev",tun_offload="true"} 1
# HELP marevo_nan Not a number\nsecond line.
# TYPE marevo_nan gauge
marevo_nan NaN
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
	// Values are read at every scrape.
	b.Reset()
	r.Write(&b)
	if !strings.Contains(b.String(), "marevo_handshakes_total 2") {
		t.Fatal("value not re-read on second scrape")
	}
}

func TestValueFormat(t *testing.T) {
	for v, want := range map[float64]string{
		2142754: "2142754", 0: "0", -3: "-3", 0.0015: "0.0015", 1e300: "1e+300", math.Inf(1): "+Inf",
	} {
		if got := formatValue(v); got != want {
			t.Errorf("formatValue(%v) = %q, want %q", v, got, want)
		}
	}
}

func TestRegistrationChecks(t *testing.T) {
	r := NewRegistry()
	r.Gauge("ok_name", "", func() float64 { return 0 })
	for name, fn := range map[string]func(){
		"duplicate": func() { r.Gauge("ok_name", "", func() float64 { return 0 }) },
		"bad name":  func() { r.Gauge("1bad-name", "", func() float64 { return 0 }) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			fn()
		}()
	}
	r.GaugeVec("odd_labels", "", func(e Emit) { e(1, "only-name") })
	if err := r.Write(io.Discard); err == nil {
		t.Fatal("odd label list accepted")
	}
}

func TestHTTPHandler(t *testing.T) {
	r := NewRegistry()
	r.Gauge("up", "Always 1.", func() float64 { return 1 })
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("content type %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "up 1\n") {
		t.Fatalf("body %q", rec.Body.String())
	}
}
