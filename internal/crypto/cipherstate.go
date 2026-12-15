// Package crypto implements the cryptographic core of Marevo:
// the Noise_IK_25519_ChaChaPoly_SHA256 handshake (Noise Protocol
// Framework, revision 34), transport cipher states and the replay window.
//
// Primitives are taken from the Go standard library and golang.org/x/crypto;
// only the Noise state machine is implemented here, strictly by the spec.
package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// KeySize is the size of a ChaCha20-Poly1305 key and of an X25519 key.
	KeySize = 32
	// TagSize is the size of the Poly1305 authentication tag.
	TagSize = chacha20poly1305.Overhead
	// MaxMessageSize is the Noise limit for any handshake or transport message.
	MaxMessageSize = 65535

	// reservedNonce must never be used for encryption (Noise §5.1).
	reservedNonce = math.MaxUint64
)

var (
	ErrNoKey           = errors.New("crypto: cipher state has no key")
	ErrNonceExhausted  = errors.New("crypto: nonce space exhausted, rekey or new handshake required")
	ErrDecrypt         = errors.New("crypto: message authentication failed")
	ErrMessageTooLarge = errors.New("crypto: message exceeds 65535 bytes")
)

// CipherState is the Noise CipherState: a key plus a 64-bit nonce counter.
//
// For a reliable ordered link use Encrypt/Decrypt, which use the internal
// counter. For datagram links the counter is sent on the wire, so use
// EncryptWithNonce/DecryptWithNonce together with a ReplayWindow.
//
// A CipherState is not safe for concurrent use; the session layer owns it.
type CipherState struct {
	aead cipher.AEAD // nil means "no key" (handshake before the first MixKey)
	n    uint64
}

func newCipherState(k [KeySize]byte) *CipherState {
	c := &CipherState{}
	c.initializeKey(k)
	return c
}

func (c *CipherState) initializeKey(k [KeySize]byte) {
	aead, err := chacha20poly1305.New(k[:])
	if err != nil {
		// Only possible on a wrong key length, which the type rules out.
		panic(err)
	}
	c.aead = aead
	c.n = 0
}

// HasKey reports whether a key has been set.
func (c *CipherState) HasKey() bool { return c != nil && c.aead != nil }

// Nonce returns the next nonce that Encrypt would use.
func (c *CipherState) Nonce() uint64 { return c.n }

func nonceBytes(n uint64) [chacha20poly1305.NonceSize]byte {
	// 32 bits of zeros followed by the little-endian 64-bit counter (Noise §12.3).
	var b [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(b[4:], n)
	return b
}

// encryptWithAd follows Noise semantics: without a key the plaintext
// is returned as is. Used by the handshake only.
func (c *CipherState) encryptWithAd(dst, ad, plaintext []byte) ([]byte, error) {
	if !c.HasKey() {
		return append(dst, plaintext...), nil
	}
	return c.Encrypt(dst, ad, plaintext)
}

func (c *CipherState) decryptWithAd(dst, ad, ciphertext []byte) ([]byte, error) {
	if !c.HasKey() {
		return append(dst, ciphertext...), nil
	}
	return c.Decrypt(dst, ad, ciphertext)
}

// Encrypt seals plaintext with the internal nonce and appends the result to dst.
func (c *CipherState) Encrypt(dst, ad, plaintext []byte) ([]byte, error) {
	if !c.HasKey() {
		return nil, ErrNoKey
	}
	out, err := c.EncryptWithNonce(dst, c.n, ad, plaintext)
	if err != nil {
		return nil, err
	}
	c.n++
	return out, nil
}

// Decrypt opens ciphertext with the internal nonce. On failure the nonce
// is not advanced (Noise §5.1).
func (c *CipherState) Decrypt(dst, ad, ciphertext []byte) ([]byte, error) {
	if !c.HasKey() {
		return nil, ErrNoKey
	}
	out, err := c.DecryptWithNonce(dst, c.n, ad, ciphertext)
	if err != nil {
		return nil, err
	}
	c.n++
	return out, nil
}

// EncryptWithNonce seals plaintext with an explicit nonce. The caller is
// responsible for never reusing a nonce with the same key.
func (c *CipherState) EncryptWithNonce(dst []byte, n uint64, ad, plaintext []byte) ([]byte, error) {
	if !c.HasKey() {
		return nil, ErrNoKey
	}
	if n == reservedNonce {
		return nil, ErrNonceExhausted
	}
	if len(plaintext)+TagSize > MaxMessageSize {
		return nil, ErrMessageTooLarge
	}
	nonce := nonceBytes(n)
	return c.aead.Seal(dst, nonce[:], plaintext, ad), nil
}

// DecryptWithNonce opens ciphertext with an explicit nonce. It does not
// check for replays: pass the nonce through a ReplayWindow after success.
func (c *CipherState) DecryptWithNonce(dst []byte, n uint64, ad, ciphertext []byte) ([]byte, error) {
	if !c.HasKey() {
		return nil, ErrNoKey
	}
	if n == reservedNonce {
		return nil, ErrNonceExhausted
	}
	if len(ciphertext) > MaxMessageSize {
		return nil, ErrMessageTooLarge
	}
	nonce := nonceBytes(n)
	out, err := c.aead.Open(dst, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}

// Rekey replaces the key with ENCRYPT(k, 2^64-1, "", zeros) truncated to
// 32 bytes (Noise §4.2). The nonce counter is kept.
func (c *CipherState) Rekey() error {
	if !c.HasKey() {
		return ErrNoKey
	}
	var zeros [KeySize]byte
	nonce := nonceBytes(reservedNonce)
	out := c.aead.Seal(nil, nonce[:], zeros[:], nil)
	var k [KeySize]byte
	copy(k[:], out[:KeySize])
	n := c.n
	c.initializeKey(k)
	c.n = n
	return nil
}

// Zero wipes the key material and resets the nonce counter.
//
// The cipher.AEAD returned by x/crypto/chacha20poly1305 holds the key
// internally and exposes no way to clear it (a known crypto/cipher
// limitation, same as crypto/tls and crypto/ssh). Zero therefore drops the
// reference (c.aead = nil); the key bytes become unreachable and are
// overwritten the next time the GC reuses that memory, but not synchronously
// here. Reaching past cipher.AEAD would require unsafe and chacha20poly1305
// internals — out of scope.
//
// After Zero, HasKey reports false and Encrypt, Decrypt, EncryptWithNonce and
// DecryptWithNonce all return ErrNoKey. The state must not be used again
// except for a fresh initializeKey (via split, Rekey, or a new handshake).
//
// Zero is safe on a nil receiver.
func (c *CipherState) Zero() {
	if c == nil {
		return
	}
	c.aead = nil
	c.n = 0
}
