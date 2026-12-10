package crypto

import (
	"crypto/rand"
	"errors"
	"io"
)

// ProtocolName is the full Noise protocol name used by Marevo.
const ProtocolName = "Noise_IK_25519_ChaChaPoly_SHA256"

var (
	ErrNoRemoteStatic   = errors.New("crypto: initiator needs the responder's static key")
	ErrOutOfTurn        = errors.New("crypto: handshake message out of turn")
	ErrHandshakeDone    = errors.New("crypto: handshake already complete")
	ErrHandshakeFailed  = errors.New("crypto: handshake failed earlier, start a new one")
	ErrShortMessage     = errors.New("crypto: handshake message too short")
	ErrInvalidPublicKey = errors.New("crypto: invalid public key length")
)

type token uint8

const (
	tokE token = iota
	tokS
	tokEE
	tokES
	tokSE
	tokSS
)

// patternIK:
//
//	<- s
//	...
//	-> e, es, s, ss
//	<- e, ee, se
var patternIK = [][]token{
	{tokE, tokES, tokS, tokSS},
	{tokE, tokEE, tokSE},
}

// Config configures one side of the handshake.
type Config struct {
	Initiator bool
	Prologue  []byte
	Static    KeyPair
	// RemoteStatic is the responder's static public key. Required for the
	// initiator; ignored by the responder, which learns it from message 1.
	RemoteStatic []byte
	// Ephemeral fixes the ephemeral key. Only for test vectors; leave nil.
	Ephemeral *KeyPair
	// Rand is the entropy source for the ephemeral key; nil means crypto/rand.
	Rand io.Reader
}

// HandshakeState runs one Noise IK handshake. Not safe for concurrent use.
type HandshakeState struct {
	ss        symmetricState
	s         KeyPair
	e         *KeyPair
	rs        []byte
	re        []byte
	initiator bool
	msgIdx    int
	failed    bool
	rand      io.Reader
}

// NewHandshake initializes the handshake state (§5.3).
func NewHandshake(cfg Config) (*HandshakeState, error) {
	hs := &HandshakeState{
		s:         cfg.Static,
		e:         cfg.Ephemeral,
		initiator: cfg.Initiator,
		rand:      cfg.Rand,
	}
	if hs.rand == nil {
		hs.rand = rand.Reader
	}
	hs.ss.initialize(ProtocolName)
	hs.ss.mixHash(cfg.Prologue)

	// Pre-message "<- s": both sides hash the responder's static key.
	if cfg.Initiator {
		if len(cfg.RemoteStatic) != KeySize {
			return nil, ErrNoRemoteStatic
		}
		hs.rs = append([]byte(nil), cfg.RemoteStatic...)
		hs.ss.mixHash(hs.rs)
	} else {
		hs.ss.mixHash(hs.s.Public[:])
	}
	return hs, nil
}

// Complete reports whether both handshake messages have been processed.
func (hs *HandshakeState) Complete() bool { return hs.msgIdx >= len(patternIK) }

// HandshakeHash returns h, usable for channel binding once complete.
func (hs *HandshakeState) HandshakeHash() []byte {
	return append([]byte(nil), hs.ss.h[:]...)
}

// PeerStatic returns the remote static key. On the responder it is the
// client identity to check against the list of allowed users.
func (hs *HandshakeState) PeerStatic() []byte {
	return append([]byte(nil), hs.rs...)
}

func (hs *HandshakeState) checkTurn(writing bool) error {
	switch {
	case hs.failed:
		return ErrHandshakeFailed
	case hs.Complete():
		return ErrHandshakeDone
	}
	initiatorTurn := hs.msgIdx%2 == 0
	if writing != (initiatorTurn == hs.initiator) {
		return ErrOutOfTurn
	}
	return nil
}

// WriteMessage appends the next handshake message carrying payload to dst.
// When the handshake completes, it also returns the transport cipher
// states: send is for this side's outgoing traffic, recv for incoming.
func (hs *HandshakeState) WriteMessage(dst, payload []byte) (msg []byte, send, recv *CipherState, err error) {
	if err := hs.checkTurn(true); err != nil {
		return nil, nil, nil, err
	}
	defer func() {
		if err != nil {
			hs.failed = true
		}
	}()
	start := len(dst)

	for _, t := range patternIK[hs.msgIdx] {
		switch t {
		case tokE:
			if hs.e == nil {
				kp, err := GenerateKeyPair(hs.rand)
				if err != nil {
					return nil, nil, nil, err
				}
				hs.e = &kp
			}
			dst = append(dst, hs.e.Public[:]...)
			hs.ss.mixHash(hs.e.Public[:])
		case tokS:
			if dst, err = hs.ss.encryptAndHash(dst, hs.s.Public[:]); err != nil {
				return nil, nil, nil, err
			}
		default:
			if err = hs.mixDH(t); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	if dst, err = hs.ss.encryptAndHash(dst, payload); err != nil {
		return nil, nil, nil, err
	}
	if len(dst)-start > MaxMessageSize {
		return nil, nil, nil, ErrMessageTooLarge
	}
	hs.msgIdx++
	send, recv = hs.maybeSplit()
	return dst, send, recv, nil
}

// ReadMessage processes the next incoming handshake message and appends
// its payload to dst. Any error is final: the state cannot be reused.
func (hs *HandshakeState) ReadMessage(dst, msg []byte) (payload []byte, send, recv *CipherState, err error) {
	if err := hs.checkTurn(false); err != nil {
		return nil, nil, nil, err
	}
	defer func() {
		if err != nil {
			hs.failed = true
		}
	}()
	if len(msg) > MaxMessageSize {
		return nil, nil, nil, ErrMessageTooLarge
	}

	for _, t := range patternIK[hs.msgIdx] {
		switch t {
		case tokE:
			if len(msg) < KeySize {
				return nil, nil, nil, ErrShortMessage
			}
			hs.re = append([]byte(nil), msg[:KeySize]...)
			msg = msg[KeySize:]
			hs.ss.mixHash(hs.re)
		case tokS:
			n := KeySize
			if hs.ss.cs.HasKey() {
				n += TagSize
			}
			if len(msg) < n {
				return nil, nil, nil, ErrShortMessage
			}
			rs, err := hs.ss.decryptAndHash(nil, msg[:n])
			if err != nil {
				return nil, nil, nil, err
			}
			hs.rs = rs
			msg = msg[n:]
		default:
			if err = hs.mixDH(t); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	if dst, err = hs.ss.decryptAndHash(dst, msg); err != nil {
		return nil, nil, nil, err
	}
	hs.msgIdx++
	send, recv = hs.maybeSplit()
	return dst, send, recv, nil
}

// mixDH performs the DH named by the token. The first letter is the
// initiator's key, the second the responder's (§7.1).
func (hs *HandshakeState) mixDH(t token) error {
	var local *KeyPair
	var remote []byte
	switch t {
	case tokEE:
		local, remote = hs.e, hs.re
	case tokSS:
		local, remote = &hs.s, hs.rs
	case tokES:
		if hs.initiator {
			local, remote = hs.e, hs.rs
		} else {
			local, remote = &hs.s, hs.re
		}
	case tokSE:
		if hs.initiator {
			local, remote = &hs.s, hs.re
		} else {
			local, remote = hs.e, hs.rs
		}
	}
	if local == nil || len(remote) != KeySize {
		return ErrInvalidPublicKey
	}
	shared, err := dh(local, remote)
	if err != nil {
		return err
	}
	hs.ss.mixKey(shared)
	return nil
}

func (hs *HandshakeState) maybeSplit() (send, recv *CipherState) {
	if !hs.Complete() {
		return nil, nil
	}
	c1, c2 := hs.ss.split()
	// Ephemeral private key is no longer needed.
	if hs.e != nil {
		hs.e.Private = [KeySize]byte{}
	}
	if hs.initiator {
		return c1, c2
	}
	return c2, c1
}
