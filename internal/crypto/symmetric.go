package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
)

// HashSize is HASHLEN for SHA-256.
const HashSize = sha256.Size

// symmetricState is the Noise SymmetricState (§5.2).
type symmetricState struct {
	cs CipherState
	ck [HashSize]byte // chaining key
	h  [HashSize]byte // handshake hash
}

func (s *symmetricState) initialize(protocolName string) {
	if len(protocolName) <= HashSize {
		// Shorter names are zero-padded, not hashed.
		s.h = [HashSize]byte{}
		copy(s.h[:], protocolName)
	} else {
		s.h = sha256.Sum256([]byte(protocolName))
	}
	s.ck = s.h
	s.cs = CipherState{}
}

func (s *symmetricState) mixKey(ikm []byte) {
	ck, tempK := hkdf2(s.ck[:], ikm)
	s.ck = ck
	s.cs.initializeKey(tempK)
}

func (s *symmetricState) mixHash(data []byte) {
	hh := sha256.New()
	hh.Write(s.h[:])
	hh.Write(data)
	hh.Sum(s.h[:0])
}

func (s *symmetricState) encryptAndHash(dst, plaintext []byte) ([]byte, error) {
	start := len(dst)
	out, err := s.cs.encryptWithAd(dst, s.h[:], plaintext)
	if err != nil {
		return nil, err
	}
	s.mixHash(out[start:])
	return out, nil
}

func (s *symmetricState) decryptAndHash(dst, ciphertext []byte) ([]byte, error) {
	out, err := s.cs.decryptWithAd(dst, s.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	s.mixHash(ciphertext)
	return out, nil
}

// split derives the two transport cipher states (§5.2): the first one
// encrypts initiator→responder, the second responder→initiator.
func (s *symmetricState) split() (*CipherState, *CipherState) {
	k1, k2 := hkdf2(s.ck[:], nil)
	return newCipherState(k1), newCipherState(k2)
}

// hkdf2 is the Noise HKDF with two outputs (§4.3), built on HMAC-SHA256.
func hkdf2(chainingKey, ikm []byte) (out1, out2 [HashSize]byte) {
	tempKey := hmacSHA256(chainingKey, ikm)
	o1 := hmacSHA256(tempKey[:], []byte{0x01})
	o2 := hmacSHA256(tempKey[:], o1[:], []byte{0x02})
	return o1, o2
}

func hmacSHA256(key []byte, data ...[]byte) [HashSize]byte {
	m := hmac.New(sha256.New, key)
	for _, d := range data {
		m.Write(d)
	}
	var out [HashSize]byte
	m.Sum(out[:0])
	return out
}
