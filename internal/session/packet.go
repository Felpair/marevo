package session

import (
	"encoding/binary"
	"fmt"

	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/frame"
)

// Packet types. On the wire every packet is masked (mask.go); the layouts
// below are the unmasked form. The first byte is the type; byte 1 is
// reserved (zero); in handshake messages bytes 2..3 carry the padding
// length, in data packets they are reserved (zero).
const (
	typeInit   byte = 1 // client → server, Noise message 1
	typeResp   byte = 2 // server → client, Noise message 2
	typeCookie byte = 3 // reserved: DoS cookie reply (УС-04)
	typeData   byte = 4 // encrypted frames
)

// Packet layouts (all integers big-endian):
//
//	init: type rsv pad(2) | noise msg1 = e(32) s(32+16) payload(13+16) | random(pad)
//	      payload = client timestamp unix-nanos(8) | client index(4) | flags(1)
//	resp: type rsv pad(2) | receiver = client index(4) | noise msg2 = e(32) payload(4+16) | random(pad)
//	      payload = server index(4)
//	data: type rsv[3] | receiver index(4) | counter(8) | AEAD(frames) | tag(16)
//	      frames are padded to at least minDataPlaintext bytes
//
// Session indexes and the init flags travel inside the encrypted handshake
// payloads, so they are authenticated; the cleartext receiver index only
// routes packets. The flags byte marks a rekey (REKEY-SPEC.md §4): the node
// must not mistake a rekey for a reconnect and tear down the live session,
// and an on-path attacker must not be able to flip that bit, so it lives in
// the AEAD-protected payload, not the cleartext header.
const (
	initHeaderSize  = 4
	respHeaderSize  = 8
	dataHeaderSize  = 16
	initPayloadSize = 13 // 8 timestamp + 4 client index + 1 flags
	respPayloadSize = 4

	// Init payload flag bits.
	initFlagRekey byte = 1 << 0 // this handshake rekeys an existing session

	initSize = initHeaderSize + crypto.KeySize + crypto.KeySize + crypto.TagSize + initPayloadSize + crypto.TagSize
	respSize = respHeaderSize + crypto.KeySize + respPayloadSize + crypto.TagSize

	// DataOverhead is what a data packet adds on top of its frames.
	DataOverhead = dataHeaderSize + crypto.TagSize

	// Stop using a key long before the nonce space runs out; rekey (later)
	// or a new handshake is required past this point.
	rejectAfterMessages = 1 << 60
)

// prologue binds the frame format and wire version into the handshake:
// peers with different versions fail the handshake instead of misparsing.
// "m1" is the masked wire format (mask.go).
var prologue = []byte(fmt.Sprintf("marevo/%d/m1", frame.Version))

// packetType reports the type of an unmasked packet, or 0 if its reserved
// bytes are wrong.
func packetType(p []byte) byte {
	if len(p) < 4 || p[1] != 0 {
		return 0
	}
	switch p[0] {
	case typeData:
		if p[2]|p[3] != 0 {
			return 0
		}
	case typeInit, typeResp:
	default:
		return 0
	}
	return p[0]
}

func putDataHeader(dst []byte, receiver uint32, counter uint64) {
	dst[0], dst[1], dst[2], dst[3] = typeData, 0, 0, 0
	binary.BigEndian.PutUint32(dst[4:8], receiver)
	binary.BigEndian.PutUint64(dst[8:16], counter)
}
