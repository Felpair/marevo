package frame

import "fmt"

// Type identifies a frame. Types 0x00–0x7F are mandatory: a peer that does
// not know one must reject the packet. Types 0x80–0xFF are extensions:
// unknown ones are skipped, which lets new features roll out gradually.
type Type uint8

const (
	Padding      Type = 0x00 // filler for the shaper, ignored on receive
	Data         Type = 0x01 // stream bytes (stream mode)
	OpenStream   Type = 0x02 // open a stream; payload is the target address
	CloseStream  Type = 0x03 // close a stream; FlagReset = abort, payload = error code
	WindowUpdate Type = 0x04 // flow control credit for a stream or for stream 0
	Datagram     Type = 0x05 // UDP datagram of a UDP association
	IPPacket     Type = 0x06 // raw IP packet (IP mode)
	Ping         Type = 0x07 // liveness and RTT; payload is an opaque 8-byte value
	Pong         Type = 0x08 // answer to Ping with the same payload
	Rekey        Type = 0x09 // sender switches to the next key after this packet
	Close        Type = 0x0A // close the session; payload = error code + reason
)

// IsExtension reports whether t is in the skippable extension range.
func (t Type) IsExtension() bool { return t >= 0x80 }

func (t Type) String() string {
	if info := lookup(t); info != nil {
		return info.name
	}
	return fmt.Sprintf("TYPE(%#02x)", uint8(t))
}

// Flags are per-type bits; each type declares which bits it allows.
type Flags uint8

const (
	FlagFin   Flags = 0x01 // DATA: last bytes of the stream in this direction
	FlagReset Flags = 0x01 // CLOSE_STREAM: abort instead of graceful close
	FlagAck   Flags = 0x02 // OPEN_STREAM: the stream was accepted by the peer
)

type streamRule uint8

const (
	streamNone     streamRule = iota // must be 0 (connection-level frame)
	streamRequired                   // must be non-zero
	streamAny                        // 0 = connection, otherwise a stream
)

type typeInfo struct {
	name   string
	flags  Flags // allowed flag bits
	stream streamRule
	minLen int
	maxLen int // -1 = up to MaxPayloadSize
}

// MaxAddressSize bounds the target address in OPEN_STREAM.
const MaxAddressSize = 1 + 1 + 255 + 2 // kind, length, host, port

var registry [256]*typeInfo

func register(t Type, info typeInfo) {
	if registry[t] != nil {
		panic("frame: type registered twice: " + info.name)
	}
	registry[t] = &info
}

func lookup(t Type) *typeInfo { return registry[t] }

func init() {
	register(Padding, typeInfo{name: "PADDING", stream: streamNone, maxLen: -1})
	register(Data, typeInfo{name: "DATA", flags: FlagFin, stream: streamRequired, maxLen: -1})
	register(OpenStream, typeInfo{name: "OPEN_STREAM", flags: FlagAck, stream: streamRequired, maxLen: MaxAddressSize})
	register(CloseStream, typeInfo{name: "CLOSE_STREAM", flags: FlagReset, stream: streamRequired, maxLen: 4})
	register(WindowUpdate, typeInfo{name: "WINDOW_UPDATE", stream: streamAny, minLen: 4, maxLen: 4})
	register(Datagram, typeInfo{name: "DATAGRAM", stream: streamRequired, maxLen: -1})
	register(IPPacket, typeInfo{name: "IP_PACKET", stream: streamNone, minLen: 20, maxLen: -1})
	register(Ping, typeInfo{name: "PING", stream: streamNone, minLen: 8, maxLen: 8})
	register(Pong, typeInfo{name: "PONG", stream: streamNone, minLen: 8, maxLen: 8})
	register(Rekey, typeInfo{name: "REKEY", stream: streamNone, minLen: 1, maxLen: 1})
	register(Close, typeInfo{name: "CLOSE", stream: streamNone, minLen: 4, maxLen: 4 + 256})
}
