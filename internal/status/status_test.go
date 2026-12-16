package status

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONHandler(t *testing.T) {
	want := Snapshot{
		NodeID: "edge-1", Role: "node", Version: "test",
		UptimeSeconds: 42,
		Sessions: []Peer{{
			Name: "alice", Transport: "udp", AgeSeconds: 10,
			RxBytes: 100, TxBytes: 200, RxPackets: 3, TxPackets: 4,
			RTTMillis: 12.5, Lost: 2, Invalid: 1, Replayed: 0,
		}},
		Rejects: []RejectStat{{Reason: "unknown_key", Count: 5}, {Reason: "clock_skew", Count: 1}},
	}
	h := JSON(func() Snapshot { return want })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/status.json", nil))

	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type = %q", ct)
	}
	var got Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.NodeID != "edge-1" || got.Role != "node" || len(got.Sessions) != 1 {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
	p := got.Sessions[0]
	if p.Name != "alice" || p.Transport != "udp" || p.RxBytes != 100 || p.Lost != 2 || p.RTTMillis != 12.5 {
		t.Fatalf("unexpected peer: %+v", p)
	}
	if len(got.Rejects) != 2 || got.Rejects[0].Reason != "unknown_key" || got.Rejects[0].Count != 5 {
		t.Fatalf("unexpected rejects: %+v", got.Rejects)
	}
	if got.Now == 0 {
		t.Fatal("Now not stamped by the handler")
	}
}

func TestPageHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	Page().ServeHTTP(rec, httptest.NewRequest("GET", "/status", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content-type = %q", ct)
	}
	body := rec.Body.String()
	// The page must fetch the JSON endpoint relative to its own path.
	if !strings.Contains(body, "status.json") {
		t.Fatal("page does not poll status.json")
	}
	if !strings.Contains(body, "marevo") {
		t.Fatal("page missing title")
	}
}

func TestJSONEmptySessions(t *testing.T) {
	h := JSON(func() Snapshot { return Snapshot{NodeID: "c", Role: "client", Version: "x"} })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/status.json", nil))
	var got Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.Sessions) != 0 {
		t.Fatalf("want no sessions, got %d", len(got.Sessions))
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}
