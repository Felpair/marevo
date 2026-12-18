package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"github.com/Felpair/marevo/internal/frame"
)

// Header masking hides everything a passive observer could key on in the
// cleartext parts of a packet: the type byte, the reserved bytes, the
// receiver index and the counter of data packets, and the ephemeral public
// key of each handshake message (an X25519 public key is not uniform — its
// top bit is always clear — so it is masked too). After masking, every
// byte of every packet is indistinguishable from random to anyone without
// the mask key, and handshake messages carry random-length padding, so
// they have no fixed size either.
//
// The mask key is derived from the node's static public key. Every client
// knows it (Noise IK), an observer does not — unless it holds a client's
// configuration, the same trust model as an obfs4 bridge cert. Masking is
// not encryption in the security sense and adds no authentication: the
// AEAD still authenticates the unmasked header, and handshake messages are
// authenticated by Noise.
//
// Mechanism (as QUIC header protection): a 16-byte sample of AEAD output at
// a fixed offset (maskSampleOff) is encrypted with AES-256 under the mask
// key; the result, extended by encrypting sample⊕1 and sample⊕3, is XORed
// over the first bytes of the packet. The sample is AEAD ciphertext in
// every packet type, so it is pseudo-random and never masked itself.
//
//	init: [type pad16 rsv | e(32)] masked, sample in Noise's encrypted s
//	resp: [type rsv pad16 | client index(4) | e(32)] masked, sample in the
//	      encrypted payload
//	data: [type rsv[3] | receiver index | counter] masked, sample in the
//	      AEAD ciphertext; data packets are at least minMaskedPacket long
//	      (small plaintexts get a PADDING frame)
//
// The masked region never reaches the sample: init masks 36 bytes, resp
// 40, data 16, and the sample starts at byte 40.
const (
	maskSampleOff   = 40
	maskSampleLen   = 16
	minMaskedPacket = maskSampleOff + maskSampleLen // 56

	// minDataPlaintext makes a data packet reach minMaskedPacket:
	// header(16) + plaintext + tag(16) >= 56.
	minDataPlaintext = minMaskedPacket - DataOverhead // 24

	initMaskLen = initHeaderSize + 32 // header + ephemeral
	respMaskLen = respHeaderSize + 32
	dataMaskLen = dataHeaderSize

	// maxHandshakePad bounds the random padding on handshake messages.
	maxHandshakePad = 256
)

var errMasked = errors.New("session: packet not maskable")

// headerMask holds the per-node mask cipher. Safe for concurrent use.
type headerMask struct {
	block cipher.Block
}

// newHeaderMask derives the mask key from the node's static public key.
func newHeaderMask(nodePublic []byte) *headerMask {
	key, err := hkdf.Key(sha256.New, nodePublic, []byte("marevo header mask"), "v1", 32)
	if err != nil {
		panic("session: hkdf: " + err.Error()) // cannot fail for these sizes
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		panic("session: aes: " + err.Error())
	}
	return &headerMask{block: b}
}

// maskScratch holds the per-call buffers. Encrypt is an interface call,
// so stack buffers passed to it escape; pooling them keeps masking free of
// allocations on the data path.
type maskScratch struct {
	in [16]byte
	ks [48]byte
}

var maskScratchPool = sync.Pool{New: func() any { return new(maskScratch) }}

// keystream fills sc.ks (n bytes rounded up to 16-byte blocks) from p's
// sample.
func (m *headerMask) keystream(sc *maskScratch, p []byte, n int) {
	copy(sc.in[:], p[maskSampleOff:maskSampleOff+maskSampleLen])
	for off, i := 0, byte(0); off < n; off, i = off+16, i+1 {
		sc.in[15] ^= i // sample, sample⊕1, sample⊕3: distinct blocks
		m.block.Encrypt(sc.ks[off:off+16], sc.in[:])
	}
}

// mask masks a packet in place. p must be a complete, unmasked packet of
// at least minMaskedPacket bytes with a known type in p[0].
func (m *headerMask) mask(p []byte) error {
	if len(p) < minMaskedPacket {
		return errMasked
	}
	n := maskLen(p[0])
	if n == 0 {
		return errMasked
	}
	sc := maskScratchPool.Get().(*maskScratch)
	m.keystream(sc, p, n)
	for i := 0; i < n; i++ {
		p[i] ^= sc.ks[i]
	}
	maskScratchPool.Put(sc)
	return nil
}

// unmask unmasks a received packet in place and reports whether it looks
// like a marevo packet (known type, length enough). A false result leaves
// p in an unspecified state; drop it. The checks here are only a cheap
// filter — authentication is the AEAD's and Noise's job.
func (m *headerMask) unmask(p []byte) bool {
	if len(p) < minMaskedPacket {
		return false
	}
	sc := maskScratchPool.Get().(*maskScratch)
	defer maskScratchPool.Put(sc)
	// One block decides the type; only handshakes need the other two.
	m.keystream(sc, p, 16)
	n := maskLen(p[0] ^ sc.ks[0])
	if n == 0 {
		return false
	}
	if n > 16 {
		m.keystream(sc, p, n)
	}
	for i := 0; i < n; i++ {
		p[i] ^= sc.ks[i]
	}
	return true
}

func maskLen(t byte) int {
	switch t {
	case typeInit:
		return initMaskLen
	case typeResp:
		return respMaskLen
	case typeData:
		return dataMaskLen
	}
	return 0
}

// Handshake padding. The pad length travels in header bytes 2..3 (masked);
// the padding itself is random bytes appended after the Noise message.

// appendHandshakePad sets the pad length in msg's header and appends that
// many random bytes. Called before masking.
func appendHandshakePad(msg []byte, rnd io.Reader, maxPad int) ([]byte, error) {
	var b [2]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return nil, err
	}
	pad := int(binary.BigEndian.Uint16(b[:])) % (maxPad + 1)
	binary.BigEndian.PutUint16(msg[2:4], uint16(pad))
	start := len(msg)
	msg = append(msg, make([]byte, pad)...)
	if _, err := io.ReadFull(rnd, msg[start:]); err != nil {
		return nil, err
	}
	return msg, nil
}

// finishHandshake pads and masks an outgoing handshake message (built by
// Noise with its unmasked header). rnd nil means crypto/rand.
func (m *headerMask) finishHandshake(msg []byte, rnd io.Reader) ([]byte, error) {
	if rnd == nil {
		rnd = cryptorand.Reader
	}
	msg, err := appendHandshakePad(msg, rnd, maxHandshakePad)
	if err != nil {
		return nil, err
	}
	if err := m.mask(msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// handshakeBody checks an unmasked handshake packet of the given base size
// (initSize or respSize) and returns it without its padding, or nil if the
// header or length is wrong. Byte 1 must be zero; bytes 2..3 hold the pad.
func handshakeBody(p []byte, typ byte, base int) []byte {
	if len(p) < base || p[0] != typ || p[1] != 0 {
		return nil
	}
	pad := int(binary.BigEndian.Uint16(p[2:4]))
	if len(p) != base+pad {
		return nil
	}
	return p[:base]
}

// padDataPlaintext extends a data plaintext that is too short for masking
// with a PADDING frame (which needs at least frame.HeaderSize bytes).
func padDataPlaintext(pt []byte, curLen int) []byte {
	if curLen >= minDataPlaintext {
		return pt
	}
	gap := max(minDataPlaintext-curLen, frame.HeaderSize)
	if padded, err := frame.AppendPadding(pt, gap); err == nil {
		return padded
	}
	return pt
}
