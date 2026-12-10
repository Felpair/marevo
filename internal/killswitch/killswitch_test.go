package killswitch

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/Felpair/marevo/internal/nft"
)

func cfg() Config {
	return Config{
		Tun:    "marevo0",
		Server: netip.MustParseAddrPort("192.168.252.2:51820"),
		LAN:    []netip.Prefix{netip.MustParsePrefix("192.168.252.3/24")},
	}
}

func TestRuleset(t *testing.T) {
	rs := Ruleset(cfg())
	for _, want := range []string{
		"delete table inet marevo_client",
		`oifname "lo" accept`,
		`oifname "marevo0" accept`,
		"ip daddr 192.168.252.2 udp dport 51820 accept",
		"udp sport 68 udp dport 67 accept",
		"ip6 daddr { fe80::/10, ff02::/16 } accept",
		"ip daddr { 192.168.252.0/24 } accept",
		"reject with icmpx admin-prohibited",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, rs)
		}
	}
	// The final reject must come after every accept.
	if strings.LastIndex(rs, "accept") > strings.Index(rs, "reject") {
		t.Errorf("an accept follows the reject:\n%s", rs)
	}

	c := cfg()
	c.LAN = nil
	if rs := Ruleset(c); strings.Contains(rs, "192.168.252.0/24") {
		t.Errorf("LAN allowed when not configured:\n%s", rs)
	}
}

func TestRulesetIsValid(t *testing.T) {
	if os.Geteuid() != 0 || nft.Available() != nil {
		t.Skip("needs root and nft")
	}
	c := cfg()
	c.LAN = append(c.LAN, netip.MustParsePrefix("fd00::5/64"))
	if err := nft.Check(Ruleset(c)); err != nil {
		t.Fatalf("%v\n%s", err, Ruleset(c))
	}
}

func TestConnectedNetworks(t *testing.T) {
	nets, err := ConnectedNetworks("")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range nets {
		if !p.Addr().Is4() || p != p.Masked() || p.Addr().IsLoopback() {
			t.Errorf("unexpected network %v", p)
		}
	}
}

func TestEnableValidation(t *testing.T) {
	if _, err := Enable(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}
