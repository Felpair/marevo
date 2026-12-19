package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Felpair/marevo/internal/keys"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func pub(t *testing.T) string {
	kp, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return keys.Encode(kp.Public)
}

func TestExamplesAreValid(t *testing.T) {
	n, err := LoadNode(filepath.Join("..", "..", "configs", "node.example.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, peers, err := n.Validate(); err != nil || len(peers) != 1 {
		t.Fatalf("node example: %d peers, %v", len(peers), err)
	}
	c, err := LoadClient(filepath.Join("..", "..", "configs", "client.example.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Validate(); err != nil {
		t.Fatalf("client example: %v", err)
	}
}

func TestDefaultsFillMissingKeys(t *testing.T) {
	k := pub(t)
	n, err := LoadNode(write(t, "[[peer]]\npublic_key = \""+k+"\"\naddress = \"10.77.0.9\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := DefaultNode()
	if n.Listen != d.Listen || n.Tunnel != d.Tunnel || n.UDP != d.UDP || !n.Egress.Enabled ||
		len(n.Egress.BlockTCP) != 1 || n.Egress.BlockTCP[0] != 25 {
		t.Fatalf("defaults not kept: %+v", n)
	}
	prefix, peers, err := n.Validate()
	if err != nil || prefix.String() != "10.77.0.1/24" || peers[0].Name != "10.77.0.9" {
		t.Fatalf("prefix %v peers %+v err %v", prefix, peers, err)
	}
}

func TestOverrideAndEmptyList(t *testing.T) {
	k := pub(t)
	n, err := LoadNode(write(t, `listen = "0.0.0.0:443"
[udp]
batch = 1
[egress]
block_tcp = []
[[peer]]
public_key = "`+k+`"
address = "10.77.0.2"
`))
	if err != nil {
		t.Fatal(err)
	}
	if n.Listen != "0.0.0.0:443" || n.UDP.Batch != 1 || !n.UDP.GSO || len(n.Egress.BlockTCP) != 0 {
		t.Fatalf("got %+v", n)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	_, err := LoadNode(write(t, "listne = \":1\"\n[tunnel]\nmut = 1300\n"))
	if err == nil || !strings.Contains(err.Error(), "listne") || !strings.Contains(err.Error(), "tunnel.mut") {
		t.Fatalf("typos not reported: %v", err)
	}
}

func TestSyntaxErrorHasPosition(t *testing.T) {
	_, err := LoadClient(write(t, "server = \n"))
	if err == nil || !strings.Contains(err.Error(), "At line ") {
		t.Fatalf("no position: %v", err)
	}
}

func TestNodeValidationReportsAll(t *testing.T) {
	k := pub(t)
	n, err := LoadNode(write(t, `listen = "nonsense"
[tunnel]
address = "10.77.0.1"
mtu = 1500
[udp]
batch = 0
[egress]
block_tcp = [0]
[[peer]]
public_key = "bad"
address = "10.77.0.2"
[[peer]]
public_key = "`+k+`"
address = "10.77.0.2"
`))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = n.Validate()
	if err == nil {
		t.Fatal("invalid config accepted")
	}
	for _, want := range []string{"listen", "tunnel.address", "tunnel.mtu", "udp.batch", "block_tcp", "public_key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s:\n%v", want, err)
		}
	}
}

func TestPeerConflicts(t *testing.T) {
	a, b := pub(t), pub(t)
	cases := map[string]string{
		"duplicate address": `[[peer]]
public_key = "` + a + `"
address = "10.77.0.2"
[[peer]]
public_key = "` + b + `"
address = "10.77.0.2"`,
		"duplicate key": `[[peer]]
public_key = "` + a + `"
address = "10.77.0.2"
[[peer]]
public_key = "` + a + `"
address = "10.77.0.3"`,
		"node's own address": `[[peer]]
public_key = "` + a + `"
address = "10.77.0.1"`,
		"outside network": `[[peer]]
public_key = "` + a + `"
address = "10.78.0.2"`,
		"no peers": `listen = ":1"`,
	}
	for name, body := range cases {
		n, err := LoadNode(write(t, body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := n.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPeersFileMerged(t *testing.T) {
	a, b := pub(t), pub(t)
	dir := t.TempDir()
	pf := filepath.Join(dir, "peers.txt")
	os.WriteFile(pf, []byte("# old format\n"+b+" 10.77.0.3 phone\n"), 0o600)
	n, err := LoadNode(write(t, `peers_file = "`+pf+`"
[[peer]]
name = "laptop"
public_key = "`+a+`"
address = "10.77.0.2"
`))
	if err != nil {
		t.Fatal(err)
	}
	_, peers, err := n.Validate()
	if err != nil || len(peers) != 2 || peers[0].Name != "laptop" || peers[1].Name != "phone" {
		t.Fatalf("peers %+v err %v", peers, err)
	}
}

func TestClientValidation(t *testing.T) {
	c, err := LoadClient(write(t, `server = "example.com:51820"
server_public_key = "nope"
route = "everything"
dns = ["one.one.one.one"]
`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Validate()
	for _, want := range []string{"server must", "server_public_key", "route", "dns"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
}

func TestH2Validation(t *testing.T) {
	k := pub(t)
	peer := "[[peer]]\npublic_key = \"" + k + "\"\naddress = \"10.77.0.2\"\n"
	cases := map[string]struct {
		body string
		ok   bool
	}{
		"h2 only":            {"listen = \"\"\n[h2]\nlisten = \":443\"\ncert_file = \"c\"\nkey_file = \"k\"\n" + peer, true},
		"nothing to listen":  {"listen = \"\"\n" + peer, false},
		"h2 without cert":    {"[h2]\nlisten = \":443\"\n" + peer, false},
		"bad cover":          {"[h2]\nlisten = \":443\"\ncert_file = \"c\"\nkey_file = \"k\"\ncover = \"127.0.0.1:8080\"\n" + peer, false},
		"path without slash": {"[h2]\nlisten = \":443\"\ncert_file = \"c\"\nkey_file = \"k\"\npath = \"api\"\n" + peer, false},
	}
	for name, c := range cases {
		n, err := LoadNode(write(t, c.body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := n.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: ok=%v, err=%v", name, c.ok, err)
		}
	}

	cl, _ := LoadClient(write(t, "transport = \"h2\"\nserver_public_key = \""+k+"\"\n[h2]\nurl = \"https://example.org:8443/x\"\n"))
	r, err := cl.Validate()
	if err != nil || r.H2Port != 8443 || r.H2URL.Hostname() != "example.org" {
		t.Fatalf("h2 client: %+v %v", r, err)
	}
	cl, _ = LoadClient(write(t, "transport = \"h2\"\nserver_public_key = \""+k+"\"\n[h2]\nurl = \"http://example.org/\"\n"))
	if _, err := cl.Validate(); err == nil {
		t.Fatal("plain http URL accepted")
	}
	for fp, ok := range map[string]bool{"chrome": true, "firefox": true, "safari": true, "go": true, "netscape": false} {
		cl, _ = LoadClient(write(t, "transport = \"h2\"\nserver_public_key = \""+k+"\"\n[h2]\nurl = \"https://example.org/\"\nfingerprint = \""+fp+"\"\n"))
		if _, err := cl.Validate(); (err == nil) != ok {
			t.Errorf("fingerprint %q: ok=%v, err=%v", fp, ok, err)
		}
	}
}

func TestObfsParamsValidation(t *testing.T) {
	bad := []Obfs{
		{ProfileFile: "p.toml", Modules: []string{"shaper"}, Params: map[string]string{"max_delay_ms": "fast"}},
		{ProfileFile: "p.toml", Modules: []string{"shaper"}, Params: map[string]string{"max_delay_ms": "-5"}},
		{ProfileFile: "p.toml", Modules: []string{"shaper"}, Params: map[string]string{"seed": "x"}},
		{ProfileFile: "p.toml", Modules: []string{"shaper"}, Params: map[string]string{"pacing": "smooth"}},
		{ProfileFile: "p.toml", Modules: []string{"shaper"}, Params: map[string]string{"cover_ms": "-1"}},
		{ProfileFile: "p.toml", Modules: []string{"shaper"}, Params: map[string]string{"cover_ms": "61000"}},
	}
	for i, o := range bad {
		var e errs
		o.validate(&e)
		if len(e) == 0 {
			t.Errorf("case %d: expected a validation error, got none", i)
		}
	}
	var e errs
	Obfs{ProfileFile: "p.toml", Modules: []string{"shaper"}, Params: map[string]string{"max_delay_ms": "50", "seed": "1", "pacing": "paced", "cover_ms": "2000"}}.validate(&e)
	if len(e) != 0 {
		t.Errorf("valid params rejected: %v", e)
	}
}
