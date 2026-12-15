package crypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Vector format: https://github.com/noiseprotocol/noise_wiki/wiki/Test-vectors
type vectorFile struct {
	Vectors []vector `json:"vectors"`
}

type vector struct {
	ProtocolName     string    `json:"protocol_name"`
	Fail             bool      `json:"fail"`
	InitPrologue     hexBytes  `json:"init_prologue"`
	InitStatic       hexBytes  `json:"init_static"`
	InitEphemeral    hexBytes  `json:"init_ephemeral"`
	InitRemoteStatic hexBytes  `json:"init_remote_static"`
	RespPrologue     hexBytes  `json:"resp_prologue"`
	RespStatic       hexBytes  `json:"resp_static"`
	RespEphemeral    hexBytes  `json:"resp_ephemeral"`
	HandshakeHash    hexBytes  `json:"handshake_hash"`
	Messages         []message `json:"messages"`
}

type message struct {
	Payload    hexBytes `json:"payload"`
	Ciphertext hexBytes `json:"ciphertext"`
}

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d, err := hex.DecodeString(s)
	*h = d
	return err
}

func mustKeyPair(t *testing.T, priv []byte) KeyPair {
	t.Helper()
	var p [KeySize]byte
	copy(p[:], priv)
	kp, err := KeyPairFromPrivate(p)
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "noise", "*.txt"))
	if len(files) == 0 {
		t.Skip("no vector files in testdata/noise")
	}
	var out []vector
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var vf vectorFile
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, v := range vf.Vectors {
			if v.ProtocolName == ProtocolName && !v.Fail {
				out = append(out, v)
			}
		}
	}
	if len(out) == 0 {
		t.Fatalf("no %s vectors found", ProtocolName)
	}
	return out
}

func TestNoiseVectors(t *testing.T) {
	for i, v := range loadVectors(t) {
		ie := mustKeyPair(t, v.InitEphemeral)
		re := mustKeyPair(t, v.RespEphemeral)
		init, err := NewHandshake(Config{
			Initiator:    true,
			Prologue:     v.InitPrologue,
			Static:       mustKeyPair(t, v.InitStatic),
			RemoteStatic: v.InitRemoteStatic,
			Ephemeral:    &ie,
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := NewHandshake(Config{
			Prologue:  v.RespPrologue,
			Static:    mustKeyPair(t, v.RespStatic),
			Ephemeral: &re,
		})
		if err != nil {
			t.Fatal(err)
		}

		var iSend, iRecv, rSend, rRecv *CipherState
		for j, m := range v.Messages {
			initSends := j%2 == 0
			var ct, pt []byte
			switch {
			case j == 0:
				ct, _, _, err = init.WriteMessage(nil, m.Payload)
				if err == nil {
					pt, _, _, err = resp.ReadMessage(nil, ct)
				}
			case j == 1:
				ct, rSend, rRecv, err = resp.WriteMessage(nil, m.Payload)
				if err == nil {
					pt, iSend, iRecv, err = init.ReadMessage(nil, ct)
				}
			case initSends:
				ct, err = iSend.Encrypt(nil, nil, m.Payload)
				if err == nil {
					pt, err = rRecv.Decrypt(nil, nil, ct)
				}
			default:
				ct, err = rSend.Encrypt(nil, nil, m.Payload)
				if err == nil {
					pt, err = iRecv.Decrypt(nil, nil, ct)
				}
			}
			if err != nil {
				t.Fatalf("vector %d message %d: %v", i, j, err)
			}
			if !bytes.Equal(ct, m.Ciphertext) {
				t.Fatalf("vector %d message %d: ciphertext mismatch\n got %x\nwant %x", i, j, ct, m.Ciphertext)
			}
			if !bytes.Equal(pt, m.Payload) {
				t.Fatalf("vector %d message %d: payload mismatch", i, j)
			}
			if j == 1 && len(v.HandshakeHash) > 0 {
				if !bytes.Equal(init.HandshakeHash(), v.HandshakeHash) ||
					!bytes.Equal(resp.HandshakeHash(), v.HandshakeHash) {
					t.Fatalf("vector %d: handshake hash mismatch", i)
				}
			}
		}
		if is := mustKeyPair(t, v.InitStatic); !bytes.Equal(resp.PeerStatic(), is.Public[:]) {
			t.Fatalf("vector %d: responder learned the wrong initiator key", i)
		}
	}
}

// pair runs a full handshake between fresh random keys.
func pair(t *testing.T) (iSend, iRecv, rSend, rRecv *CipherState) {
	t.Helper()
	is, _ := GenerateKeyPair(nil)
	rs, _ := GenerateKeyPair(nil)
	init, err := NewHandshake(Config{Initiator: true, Static: is, RemoteStatic: rs.Public[:], Prologue: []byte("marevo/1")})
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := NewHandshake(Config{Static: rs, Prologue: []byte("marevo/1")})

	m1, _, _, err := init.WriteMessage(nil, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = resp.ReadMessage(nil, m1); err != nil {
		t.Fatal(err)
	}
	m2, rSend, rRecv, err := resp.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, iSend, iRecv, err = init.ReadMessage(nil, m2); err != nil {
		t.Fatal(err)
	}
	return
}

func TestRoundTrip(t *testing.T) {
	iSend, iRecv, rSend, rRecv := pair(t)
	for i := 0; i < 100; i++ {
		ct, _ := iSend.Encrypt(nil, nil, []byte("ping"))
		if pt, err := rRecv.Decrypt(nil, nil, ct); err != nil || string(pt) != "ping" {
			t.Fatalf("i→r %d: %v", i, err)
		}
		ct, _ = rSend.Encrypt(nil, nil, []byte("pong"))
		if pt, err := iRecv.Decrypt(nil, nil, ct); err != nil || string(pt) != "pong" {
			t.Fatalf("r→i %d: %v", i, err)
		}
	}
}

func TestTamperedHandshakeFails(t *testing.T) {
	is, _ := GenerateKeyPair(nil)
	rs, _ := GenerateKeyPair(nil)
	init, _ := NewHandshake(Config{Initiator: true, Static: is, RemoteStatic: rs.Public[:]})
	m1, _, _, _ := init.WriteMessage(nil, []byte("x"))

	for _, pos := range []int{0, 40, len(m1) - 1} { // e, encrypted s, payload tag
		resp, _ := NewHandshake(Config{Static: rs})
		bad := append([]byte(nil), m1...)
		bad[pos] ^= 1
		if _, _, _, err := resp.ReadMessage(nil, bad); err == nil {
			t.Fatalf("flipped byte %d accepted", pos)
		}
		// A failed state must refuse further use.
		if _, _, _, err := resp.WriteMessage(nil, nil); !errors.Is(err, ErrHandshakeFailed) {
			t.Fatalf("state reusable after failure: %v", err)
		}
	}
}

func TestWrongResponderKeyFails(t *testing.T) {
	is, _ := GenerateKeyPair(nil)
	rs, _ := GenerateKeyPair(nil)
	other, _ := GenerateKeyPair(nil)
	init, _ := NewHandshake(Config{Initiator: true, Static: is, RemoteStatic: other.Public[:]})
	resp, _ := NewHandshake(Config{Static: rs})
	m1, _, _, _ := init.WriteMessage(nil, nil)
	if _, _, _, err := resp.ReadMessage(nil, m1); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
}

func TestPrologueMismatchFails(t *testing.T) {
	is, _ := GenerateKeyPair(nil)
	rs, _ := GenerateKeyPair(nil)
	init, _ := NewHandshake(Config{Initiator: true, Static: is, RemoteStatic: rs.Public[:], Prologue: []byte("v1")})
	resp, _ := NewHandshake(Config{Static: rs, Prologue: []byte("v2")})
	m1, _, _, _ := init.WriteMessage(nil, nil)
	if _, _, _, err := resp.ReadMessage(nil, m1); err == nil {
		t.Fatal("prologue mismatch accepted")
	}
}

func TestOutOfTurn(t *testing.T) {
	rs, _ := GenerateKeyPair(nil)
	resp, _ := NewHandshake(Config{Static: rs})
	if _, _, _, err := resp.WriteMessage(nil, nil); !errors.Is(err, ErrOutOfTurn) {
		t.Fatalf("want ErrOutOfTurn, got %v", err)
	}
}

func TestLowOrderEphemeralRejected(t *testing.T) {
	rs, _ := GenerateKeyPair(nil)
	resp, _ := NewHandshake(Config{Static: rs})
	msg := make([]byte, 32+48+16) // all-zero e is a low-order point
	if _, _, _, err := resp.ReadMessage(nil, msg); !errors.Is(err, ErrWeakKey) {
		t.Fatalf("want ErrWeakKey, got %v", err)
	}
}

func TestReservedNonce(t *testing.T) {
	iSend, _, _, _ := pair(t)
	iSend.n = reservedNonce
	if _, err := iSend.Encrypt(nil, nil, []byte("x")); !errors.Is(err, ErrNonceExhausted) {
		t.Fatalf("want ErrNonceExhausted, got %v", err)
	}
}

func TestRekeyBothSides(t *testing.T) {
	iSend, _, _, rRecv := pair(t)
	if err := iSend.Rekey(); err != nil {
		t.Fatal(err)
	}
	ct, _ := iSend.Encrypt(nil, nil, []byte("after"))
	if _, err := rRecv.Decrypt(nil, nil, ct); err == nil {
		t.Fatal("old key decrypted after peer rekeyed")
	}
	_ = rRecv.Rekey()
	if pt, err := rRecv.Decrypt(nil, nil, ct); err != nil || string(pt) != "after" {
		t.Fatalf("rekeyed decrypt failed: %v", err)
	}
}

func TestDatagramOutOfOrder(t *testing.T) {
	iSend, _, _, rRecv := pair(t)
	var w ReplayWindow
	cts := make([][]byte, 5)
	for n := range cts {
		cts[n], _ = iSend.EncryptWithNonce(nil, uint64(n), nil, []byte{byte(n)})
	}
	for _, n := range []int{3, 0, 4, 1, 2, 3} {
		pt, err := rRecv.DecryptWithNonce(nil, uint64(n), nil, cts[n])
		if err != nil || pt[0] != byte(n) {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !w.Update(uint64(n)) && n != 3 {
			t.Fatalf("n=%d rejected", n)
		}
	}
}

func TestCipherStateZero(t *testing.T) {
	iSend, _, _, rRecv := pair(t)
	ct, err := iSend.Encrypt(nil, nil, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rRecv.Decrypt(nil, nil, ct); err != nil {
		t.Fatal(err)
	}

	rRecv.Zero()
	if rRecv.HasKey() {
		t.Fatal("HasKey true after Zero")
	}
	if got := rRecv.Nonce(); got != 0 {
		t.Fatalf("Nonce after Zero = %d, want 0", got)
	}
	if _, err := rRecv.Decrypt(nil, nil, ct); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Decrypt after Zero: %v, want ErrNoKey", err)
	}
	if _, err := rRecv.Encrypt(nil, nil, []byte("x")); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Encrypt after Zero: %v, want ErrNoKey", err)
	}
	if _, err := rRecv.DecryptWithNonce(nil, 0, nil, ct); !errors.Is(err, ErrNoKey) {
		t.Fatalf("DecryptWithNonce after Zero: %v, want ErrNoKey", err)
	}

	// Double Zero and nil receiver are safe.
	rRecv.Zero()
	var nilCS *CipherState
	nilCS.Zero()
	if nilCS.HasKey() {
		t.Fatal("nil HasKey true")
	}
}
