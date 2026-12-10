package session

import (
	"encoding/binary"
	"testing"

	"github.com/Felpair/marevo/internal/crypto"
)

// handshakePair returns two transport cipher states that can talk, via a
// full Noise IK handshake, with no network.
func handshakePair(tb testing.TB) (send, recv *crypto.CipherState) {
	is, _ := crypto.GenerateKeyPair(nil)
	rs, _ := crypto.GenerateKeyPair(nil)
	init, err := crypto.NewHandshake(crypto.Config{Initiator: true, Static: is, RemoteStatic: rs.Public[:], Prologue: prologue})
	if err != nil {
		tb.Fatal(err)
	}
	resp, _ := crypto.NewHandshake(crypto.Config{Static: rs, Prologue: prologue})
	m1, _, _, _ := init.WriteMessage(nil, nil)
	if _, _, _, err := resp.ReadMessage(nil, m1); err != nil {
		tb.Fatal(err)
	}
	m2, rSend, rRecv, _ := resp.WriteMessage(nil, nil)
	_, iSend, iRecv, _ := init.ReadMessage(nil, m2)
	_ = rSend
	_ = iRecv
	return iSend, rRecv // initiator sends, responder receives
}

// BenchmarkOpenBatch measures AEAD-decrypt throughput of one received batch
// at several worker counts, isolated from the network. It shows how the
// crypto parallelism scales with free cores; the end-to-end gain then
// depends on spare CPU (see testbed/README.md).
func BenchmarkOpenBatch(b *testing.B) {
	send, recv := handshakePair(b)
	const batch, size = 64, 1360
	pkts := make([][]byte, batch)
	for i := range pkts {
		var hdr [dataHeaderSize]byte
		putDataHeader(hdr[:], 7, uint64(i))
		out := append([]byte(nil), hdr[:]...)
		out, _ = send.EncryptWithNonce(out, uint64(i), hdr[:], make([]byte, size))
		pkts[i] = out
	}

	for _, w := range []int{1, 2, 4} {
		b.Run(workerName(w), func(b *testing.B) {
			old := cryptoWorkers
			cryptoWorkers = w
			defer func() { cryptoWorkers = old }()
			arena := make([]byte, batch*(size+DataOverhead))
			b.SetBytes(int64(batch * size))
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				parallelFor(batch, func(i int) {
					off := i * (size + DataOverhead)
					hdr := pkts[i][:dataHeaderSize]
					nonce := binary.BigEndian.Uint64(pkts[i][8:16])
					_, err := recv.DecryptWithNonce(arena[off:off:off+size+DataOverhead], nonce, hdr, pkts[i][dataHeaderSize:])
					if err != nil {
						b.Fatal(err)
					}
				})
			}
		})
	}
}

func workerName(w int) string {
	return map[int]string{1: "workers=1", 2: "workers=2", 4: "workers=4"}[w]
}
