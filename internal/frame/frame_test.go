package frame

import (
	"bytes"
	"errors"
	"testing"
)

func valid() []Frame {
	return []Frame{
		{Type: Padding, Payload: make([]byte, 10)},
		{Type: Data, StreamID: 1, Payload: []byte("hello")},
		{Type: Data, Flags: FlagFin, StreamID: 1},
		{Type: OpenStream, StreamID: 3, Payload: []byte{1, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187}},
		{Type: OpenStream, Flags: FlagAck, StreamID: 3},
		{Type: CloseStream, Flags: FlagReset, StreamID: 3, Payload: []byte{0, 0, 0, 1}},
		{Type: WindowUpdate, StreamID: 0, Payload: []byte{0, 1, 0, 0}},
		{Type: WindowUpdate, StreamID: 5, Payload: []byte{0, 1, 0, 0}},
		{Type: Datagram, StreamID: 7, Payload: []byte{1, 2, 3}},
		{Type: IPPacket, Payload: make([]byte, 40)},
		{Type: Ping, Payload: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		{Type: Pong, Payload: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		{Type: Rekey, Payload: []byte{0}},
		{Type: Close, Payload: []byte{0, 0, 0, 0, 'b', 'y', 'e'}},
		{Type: Data, StreamID: 1, Payload: make([]byte, MaxPayloadSize)},
	}
}

func TestRoundTrip(t *testing.T) {
	for _, f := range valid() {
		b, err := Append(nil, &f)
		if err != nil {
			t.Fatalf("%v: %v", &f, err)
		}
		if len(b) != f.Len() {
			t.Fatalf("%v: encoded %d bytes, Len()=%d", &f, len(b), f.Len())
		}
		got, n, err := Decode(b)
		if err != nil || n != len(b) {
			t.Fatalf("%v: decode n=%d err=%v", &f, n, err)
		}
		if got.Type != f.Type || got.Flags != f.Flags || got.StreamID != f.StreamID || !bytes.Equal(got.Payload, f.Payload) {
			t.Fatalf("mismatch: got %v want %v", &got, &f)
		}
	}
}

func TestInvalid(t *testing.T) {
	cases := []struct {
		name string
		f    Frame
		want error
	}{
		{"data on stream 0", Frame{Type: Data}, ErrInvalidFrame},
		{"ping on a stream", Frame{Type: Ping, StreamID: 1, Payload: make([]byte, 8)}, ErrInvalidFrame},
		{"short ping", Frame{Type: Ping, Payload: make([]byte, 7)}, ErrInvalidFrame},
		{"undefined flag", Frame{Type: Data, Flags: 0x80, StreamID: 1}, ErrInvalidFrame},
		{"rekey without reason", Frame{Type: Rekey}, ErrInvalidFrame},
		{"rekey oversized", Frame{Type: Rekey, Payload: []byte{1, 2}}, ErrInvalidFrame},
		{"tiny ip packet", Frame{Type: IPPacket, Payload: make([]byte, 19)}, ErrInvalidFrame},
		{"unknown mandatory", Frame{Type: 0x7F}, ErrUnknownType},
		{"too large", Frame{Type: Data, StreamID: 1, Payload: make([]byte, MaxPayloadSize+1)}, ErrTooLarge},
	}
	for _, c := range cases {
		if _, err := Append(nil, &c.f); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", c.name, c.want, err)
		}
	}
}

func TestTruncated(t *testing.T) {
	f := Frame{Type: Data, StreamID: 1, Payload: []byte("hello")}
	b, _ := Append(nil, &f)
	for i := 0; i < len(b); i++ {
		if _, _, err := Decode(b[:i]); !errors.Is(err, ErrShortBuffer) {
			t.Fatalf("prefix %d: want ErrShortBuffer, got %v", i, err)
		}
	}
}

func TestDecodePacket(t *testing.T) {
	var pkt []byte
	pkt, _ = Append(pkt, &Frame{Type: Ping, Payload: make([]byte, 8)})
	pkt, _ = AppendPadding(pkt, 100)
	pkt, _ = Append(pkt, &Frame{Type: 0x90, Payload: []byte("future")}) // unknown extension
	pkt, _ = Append(pkt, &Frame{Type: Data, StreamID: 9, Payload: []byte("x")})

	var got []Type
	if err := DecodePacket(pkt, func(f Frame) error { got = append(got, f.Type); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != Ping || got[1] != Data {
		t.Fatalf("got %v, want [PING DATA]", got)
	}

	// A trailing garbage byte invalidates the whole packet.
	if err := DecodePacket(append(pkt, 0xFF), func(Frame) error { return nil }); err == nil {
		t.Fatal("trailing garbage accepted")
	}
}

func TestPaddingExactSize(t *testing.T) {
	for _, size := range []int{HeaderSize, 9, 1200} {
		b, err := AppendPadding([]byte{0xAA}, size)
		if err != nil || len(b) != 1+size {
			t.Fatalf("size %d: len=%d err=%v", size, len(b), err)
		}
		if _, n, err := Decode(b[1:]); err != nil || n != size {
			t.Fatalf("size %d: decode n=%d err=%v", size, n, err)
		}
	}
	if _, err := AppendPadding(nil, HeaderSize-1); err == nil {
		t.Fatal("padding smaller than a header accepted")
	}
}

func TestPayloadAliasesInput(t *testing.T) {
	b, _ := Append(nil, &Frame{Type: Data, StreamID: 1, Payload: []byte("abc")})
	f, _, _ := Decode(b)
	// Appending to the payload must not overwrite the following bytes of b.
	_ = append(f.Payload, 'z')
	if cap(f.Payload) != len(f.Payload) {
		t.Fatal("payload capacity leaks into the rest of the buffer")
	}
}

// FuzzDecode: arbitrary input never panics, and every frame that decodes
// re-encodes to the same bytes.
func FuzzDecode(f *testing.F) {
	for _, fr := range valid()[:14] {
		b, _ := Append(nil, &fr)
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte{0x01, 0, 0, 0, 0, 1, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, in []byte) {
		fr, n, err := Decode(in)
		if err != nil {
			return
		}
		out, err := Append(nil, &fr)
		if err != nil {
			t.Fatalf("decoded frame does not re-encode: %v", err)
		}
		if !bytes.Equal(out, in[:n]) {
			t.Fatalf("re-encode mismatch")
		}
		_ = DecodePacket(in, func(Frame) error { return nil })
	})
}

func BenchmarkDecodePacket(b *testing.B) {
	var pkt []byte
	for i := 0; i < 8; i++ {
		pkt, _ = Append(pkt, &Frame{Type: Data, StreamID: 1, Payload: make([]byte, 1400)})
	}
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = DecodePacket(pkt, func(Frame) error { return nil })
	}
}
