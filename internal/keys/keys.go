// Package keys stores and parses X25519 keys. Keys are written as standard
// base64 of the 32 raw bytes (44 characters), the same form WireGuard uses.
package keys

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Felpair/marevo/internal/crypto"
)

var ErrInsecureFile = errors.New("keys: private key file is readable by others (chmod 600)")

// Encode returns the base64 form of a key.
func Encode(k [crypto.KeySize]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }

// Decode parses a base64 key; surrounding whitespace is ignored.
func Decode(s string) ([crypto.KeySize]byte, error) {
	var k [crypto.KeySize]byte
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return k, fmt.Errorf("keys: bad base64: %w", err)
	}
	if len(b) != crypto.KeySize {
		return k, fmt.Errorf("keys: key must be %d bytes, got %d", crypto.KeySize, len(b))
	}
	copy(k[:], b)
	return k, nil
}

// Generate creates a new key pair.
func Generate() (crypto.KeyPair, error) { return crypto.GenerateKeyPair(nil) }

// SavePrivate writes the private key to a new file with mode 0600.
// It refuses to overwrite an existing file.
func SavePrivate(path string, kp crypto.KeyPair) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(Encode(kp.Private) + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadPrivate reads a private key file and derives the public key.
// Like ssh, it refuses files that group or others can read.
func LoadPrivate(path string) (crypto.KeyPair, error) {
	st, err := os.Stat(path)
	if err != nil {
		return crypto.KeyPair{}, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return crypto.KeyPair{}, fmt.Errorf("%w: %s", ErrInsecureFile, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return crypto.KeyPair{}, err
	}
	priv, err := Decode(string(raw))
	if err != nil {
		return crypto.KeyPair{}, fmt.Errorf("%s: %w", path, err)
	}
	return crypto.KeyPairFromPrivate(priv)
}
