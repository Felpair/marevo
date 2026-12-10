package nft

import (
	"os"
	"strings"
	"testing"
)

func TestHelpers(t *testing.T) {
	if got := ReplaceHeader("inet", "x"); got != "table inet x\ndelete table inet x\n" {
		t.Fatalf("header %q", got)
	}
	if got := Quote(`eth0"; flush ruleset; "`); strings.Count(got, `"`) != 2 {
		t.Fatalf("quote did not strip inner quotes: %s", got)
	}
}

// TestApplyAndDelete needs root and nft. It works on a table name nobody
// else uses and removes it at the end.
func TestApplyAndDelete(t *testing.T) {
	if os.Geteuid() != 0 || Available() != nil {
		t.Skip("needs root and nft")
	}
	const table = "marevo_nft_test"
	script := ReplaceHeader("inet", table) + "table inet " + table + " {\n\tchain c {\n\t}\n}\n"
	if err := Check(script); err != nil {
		t.Fatal(err)
	}
	if err := Apply(script); err != nil {
		t.Fatal(err)
	}
	if err := Apply(script); err != nil { // replacing must work too
		t.Fatalf("second apply: %v", err)
	}
	if err := DeleteTable("inet", table); err != nil {
		t.Fatal(err)
	}
	if err := DeleteTable("inet", table); err != nil {
		t.Fatalf("deleting a missing table must not fail: %v", err)
	}
	if err := Check("this is not nft"); err == nil {
		t.Fatal("garbage accepted")
	}
}
