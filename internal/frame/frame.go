// Package frame defines the Marevo frame format: the unit that the session
// layer encrypts and the transports carry. One encrypted packet holds one or
// more frames back to back.
package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Version is the frame format version. It is bound into the Noise prologue,
// so peers with different versions fail the handshake instead of misparsing.
const Version = 1

const (
	// HeaderSize: type(1) flags(1) stream(4) length(2).
	HeaderSize = 8
	// MaxPacketSize is the largest plaintext of one encrypted packet:
	// the Noise limit of 65535 bytes minus the 16-byte AEAD tag.
	MaxPacketSize = 65535 - 16
	// MaxPayloadSize is the largest payload of a single frame.
	MaxPayloadSize = MaxPacketSize - HeaderSize
)

var (
	ErrShortBuffer  = errors.New("frame: truncated frame")
	ErrTooLarge     = errors.New("frame: payload too large")
	ErrUnknownType  = errors.New("frame: unknown mandatory frame type")
	ErrInvalidFrame = errors.New("frame: invalid frame")
)

// Frame is a decoded frame. After Decode, Payload aliases the input buffer:
// copy it if the frame must outlive the buffer.
type Frame struct {
	Type     Type
	Flags    Flags
	StreamID uint32
	Payload  []byte
}

// Len is the encoded size of the frame.
func (f *Frame) Len() int { return HeaderSize + len(f.Payload) }

func (f *Frame) String() string {
	return fmt.Sprintf("%s{flags=%#02x stream=%d len=%d}", f.Type, uint8(f.Flags), f.StreamID, len(f.Payload))
}

// Validate checks the frame against the rules of its type.
func (f *Frame) Validate() error {
	if len(f.Payload) > MaxPayloadSize {
		return ErrTooLarge
	}
	info := lookup(f.Type)
	if info == nil {
		if f.Type.IsExtension() {
			return nil // unknown extensions are not checked, only skipped
		}
		return fmt.Errorf("%w: %#02x", ErrUnknownType, uint8(f.Type))
	}
	if f.Flags&^info.flags != 0 {
		return fmt.Errorf("%w: %s: undefined flags %#02x", ErrInvalidFrame, f.Type, uint8(f.Flags&^info.flags))
	}
	switch info.stream {
	case streamNone:
		if f.StreamID != 0 {
			return fmt.Errorf("%w: %s must use stream 0", ErrInvalidFrame, f.Type)
		}
	case streamRequired:
		if f.StreamID == 0 {
			return fmt.Errorf("%w: %s needs a stream id", ErrInvalidFrame, f.Type)
		}
	}
	n := len(f.Payload)
	if n < info.minLen || (info.maxLen >= 0 && n > info.maxLen) {
		return fmt.Errorf("%w: %s payload length %d", ErrInvalidFrame, f.Type, n)
	}
	return nil
}

// Append validates f and appends its encoding to dst.
func Append(dst []byte, f *Frame) ([]byte, error) {
	if err := f.Validate(); err != nil {
		return dst, err
	}
	var h [HeaderSize]byte
	h[0] = byte(f.Type)
	h[1] = byte(f.Flags)
	binary.BigEndian.PutUint32(h[2:6], f.StreamID)
	binary.BigEndian.PutUint16(h[6:8], uint16(len(f.Payload)))
	dst = append(dst, h[:]...)
	return append(dst, f.Payload...), nil
}

// Decode parses one frame from the start of b and returns it together with
// the number of bytes consumed. The frame is validated; Payload aliases b.
func Decode(b []byte) (Frame, int, error) {
	if len(b) < HeaderSize {
		return Frame{}, 0, ErrShortBuffer
	}
	n := int(binary.BigEndian.Uint16(b[6:8]))
	if n > MaxPayloadSize {
		return Frame{}, 0, ErrTooLarge
	}
	if len(b) < HeaderSize+n {
		return Frame{}, 0, ErrShortBuffer
	}
	f := Frame{
		Type:     Type(b[0]),
		Flags:    Flags(b[1]),
		StreamID: binary.BigEndian.Uint32(b[2:6]),
		Payload:  b[HeaderSize : HeaderSize+n : HeaderSize+n],
	}
	if err := f.Validate(); err != nil {
		return Frame{}, 0, err
	}
	return f, HeaderSize + n, nil
}

// DecodePacket calls fn for every frame of a decrypted packet in order.
// PADDING and unknown extension frames are skipped. The whole packet must
// consist of well-formed frames, otherwise the error is returned and the
// session should be closed: a decrypted packet cannot be damaged by the
// network, so a parse error means a bug or a hostile peer.
func DecodePacket(packet []byte, fn func(Frame) error) error {
	if len(packet) > MaxPacketSize {
		return ErrTooLarge
	}
	for len(packet) > 0 {
		f, n, err := Decode(packet)
		if err != nil {
			return err
		}
		packet = packet[n:]
		if f.Type == Padding || lookup(f.Type) == nil {
			continue
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

// AppendPadding appends a PADDING frame that occupies exactly size bytes
// (size >= HeaderSize). Used by the shaper to reach a target packet length.
func AppendPadding(dst []byte, size int) ([]byte, error) {
	if size < HeaderSize || size-HeaderSize > MaxPayloadSize {
		return dst, fmt.Errorf("%w: padding size %d", ErrInvalidFrame, size)
	}
	start := len(dst)
	dst = append(dst, make([]byte, size)...)
	dst[start] = byte(Padding)
	binary.BigEndian.PutUint16(dst[start+6:start+8], uint16(size-HeaderSize))
	return dst, nil
}
