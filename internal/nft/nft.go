// Package nft applies nftables scripts through the `nft` command. Marevo
// keeps every rule it owns in its own table, replaced atomically and
// deleted on shutdown, so the host's rules are never touched.
package nft

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Available reports whether the nft command can be used.
func Available() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("nft not found (install the nftables package)")
	}
	return nil
}

// Apply runs a script with `nft -f -`; nft applies it as one transaction.
func Apply(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// Check parses a script without applying it (`nft -c`).
func Check(script string) error {
	cmd := exec.Command("nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ReplaceHeader starts a script that replaces the table as a whole: the
// first line creates it if missing, so the delete never fails.
func ReplaceHeader(family, table string) string {
	return fmt.Sprintf("table %s %s\ndelete table %s %s\n", family, table, family, table)
}

// DeleteTable removes the table; a missing table is not an error.
func DeleteTable(family, table string) error {
	return Apply(ReplaceHeader(family, table))
}

// Quote makes an interface name safe to put into a rule.
func Quote(s string) string { return `"` + strings.ReplaceAll(s, `"`, "") + `"` }
