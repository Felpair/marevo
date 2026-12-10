package crypto

import (
	"crypto/rand"
	"errors"
	"io"

	"golang.org/x/crypto/curve25519"
)

// ErrWeakKey is returned when X25519 produces the all-zero output,
// i.e. the peer sent a low-order point.
var ErrWeakKey = errors.New("crypto: X25519 produced a low-order result")

// KeyPair is an X25519 key pair.
type KeyPair struct {
	Private [KeySize]byte
	Public  [KeySize]byte
}

// GenerateKeyPair creates a new X25519 key pair. A nil reader means crypto/rand.
func GenerateKeyPair(r io.Reader) (KeyPair, error) {
	if r == nil {
		r = rand.Reader
	}
	var kp KeyPair
	if _, err := io.ReadFull(r, kp.Private[:]); err != nil {
		return KeyPair{}, err
	}
	return KeyPairFromPrivate(kp.Private)
}

// KeyPairFromPrivate derives the public key from a private key.
func KeyPairFromPrivate(priv [KeySize]byte) (KeyPair, error) {
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, err
	}
	kp := KeyPair{Private: priv}
	copy(kp.Public[:], pub)
	return kp, nil
}

func dh(kp *KeyPair, pub []byte) ([]byte, error) {
	out, err := curve25519.X25519(kp.Private[:], pub)
	if err != nil {
		// x/crypto returns an error exactly for the all-zero output.
		return nil, ErrWeakKey
	}
	return out, nil
}
