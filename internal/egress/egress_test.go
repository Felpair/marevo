package egress

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func cfg() Config {
	return Config{
		Tun:           "marevo0",
		Subnet:        netip.MustParsePrefix("10.77.0.1/24"),
		WAN:           "eth0",
		BlockTCPPorts: []uint16{25, 465, 25},
	}
}

func TestRuleset(t *testing.T) {
	c := cfg()
	c.Subnet = c.Subnet.Masked()
	rs := Ruleset(c)
	for _, want := range []string{
		"delete table inet marevo",
		`iifname "marevo0" ip saddr != 10.77.0.0/24 drop`,
		`iifname "marevo0" oifname "marevo0" drop`,
		`tcp dport { 25, 465 } reject with tcp reset`,
		"maxseg size set rt mtu",
		`ip saddr 10.77.0.0/24 oifname "eth0" masquerade`,
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, rs)
		}
	}

	c.ClientToClient = true
	c.BlockTCPPorts = nil
	rs = Ruleset(c)
	if strings.Contains(rs, `oifname "marevo0" drop`) || strings.Contains(rs, "dport") {
		t.Errorf("isolation or port block present when disabled:\n%s", rs)
	}
}

// TestRulesetIsValid asks nft itself to parse the ruleset (no changes:
// -c is check-only). Needs nft and root.
func TestRulesetIsValid(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft")
	}
	c := cfg()
	c.Subnet = c.Subnet.Masked()
	cmd := exec.Command("nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(Ruleset(c))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft rejects the ruleset: %v\n%s\n%s", err, out, Ruleset(c))
	}
}

func TestEnableValidation(t *testing.T) {
	if _, err := Enable(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}
