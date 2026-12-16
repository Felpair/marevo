// Package metrics exposes values in the Prometheus text format (0.0.4).
//
// Values are not stored here: every metric is a function read at scrape
// time from counters the rest of the program already keeps (atomics in
// session, transport, tun). So metrics cost nothing on the packet path.
package metrics

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Emit reports one sample of a labelled metric; labels are name, value
// pairs: emit(3, "peer", "laptop").
type Emit func(v float64, labels ...string)

type family struct {
	name, help, kind string
	collect          func(Emit)
}

// Registry is a set of metric families written in registration order.
type Registry struct {
	mu   sync.Mutex
	fams []family
	seen map[string]bool
}

func NewRegistry() *Registry { return &Registry{seen: map[string]bool{}} }

var nameRe = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

func (r *Registry) add(name, help, kind string, collect func(Emit)) {
	if !nameRe.MatchString(name) {
		panic("metrics: invalid name " + name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen[name] {
		panic("metrics: duplicate " + name)
	}
	r.seen[name] = true
	r.fams = append(r.fams, family{name: name, help: help, kind: kind, collect: collect})
}

// Counter registers a monotonically increasing value. By convention the
// name ends in _total.
func (r *Registry) Counter(name, help string, fn func() float64) {
	r.add(name, help, "counter", func(e Emit) { e(fn()) })
}

// Gauge registers a value that can go up and down.
func (r *Registry) Gauge(name, help string, fn func() float64) {
	r.add(name, help, "gauge", func(e Emit) { e(fn()) })
}

// CounterVec registers a counter with labels; fn emits one sample per
// label combination.
func (r *Registry) CounterVec(name, help string, fn func(Emit)) { r.add(name, help, "counter", fn) }

// GaugeVec registers a gauge with labels.
func (r *Registry) GaugeVec(name, help string, fn func(Emit)) { r.add(name, help, "gauge", fn) }

// Write renders every family in the text exposition format.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	fams := append([]family(nil), r.fams...)
	r.mu.Unlock()

	bw := bufio.NewWriter(w)
	for _, f := range fams {
		fmt.Fprintf(bw, "# HELP %s %s\n# TYPE %s %s\n", f.name, escapeHelp(f.help), f.name, f.kind)
		var bad error
		f.collect(func(v float64, labels ...string) {
			if len(labels)%2 != 0 {
				bad = fmt.Errorf("metrics: %s: odd number of label strings", f.name)
				return
			}
			bw.WriteString(f.name)
			if len(labels) > 0 {
				bw.WriteByte('{')
				for i := 0; i < len(labels); i += 2 {
					if i > 0 {
						bw.WriteByte(',')
					}
					bw.WriteString(labels[i])
					bw.WriteString(`="`)
					bw.WriteString(escapeLabel(labels[i+1]))
					bw.WriteByte('"')
				}
				bw.WriteByte('}')
			}
			bw.WriteByte(' ')
			bw.WriteString(formatValue(v))
			bw.WriteByte('\n')
		})
		if bad != nil {
			return bad
		}
	}
	return bw.Flush()
}

func formatValue(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	// Counters are integers: print them in full, not as 2.142754e+06.
	if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

var (
	labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }
func escapeHelp(s string) string  { return helpEscaper.Replace(s) }

// ServeHTTP serves the registry, so it can be mounted on any mux.
func (r *Registry) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if err := r.Write(w); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// Route is an extra HTTP handler mounted alongside /metrics by Serve.
type Route struct {
	Path    string
	Handler http.Handler
}

// Serve exposes /metrics on addr in the background, plus any extra routes.
// Empty addr: no-op. Listen on localhost or a management network: the metrics
// (and any status route) name clients.
func Serve(log *slog.Logger, addr string, r *Registry, extra ...Route) error {
	if addr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", r)
	for _, rt := range extra {
		mux.Handle(rt.Path, rt.Handler)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("metrics server stopped", "err", err)
		}
	}()
	log.Info("metrics listening", "addr", "http://"+ln.Addr().String()+"/metrics")
	return nil
}

// Bool converts a flag to 0 or 1 for gauges.
func Bool(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
