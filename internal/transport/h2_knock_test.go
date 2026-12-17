package transport

import (
	"bytes"
	"testing"
	"time"
)

func TestKnockSecretFromPassphrase(t *testing.T) {
	s1 := SecretFromPassphrase("correct horse battery staple")
	if len(s1) != 32 {
		t.Fatalf("secret length = %d, want 32", len(s1))
	}
	// Deterministic for the same passphrase.
	if !bytes.Equal(s1, SecretFromPassphrase("correct horse battery staple")) {
		t.Fatal("SecretFromPassphrase not deterministic")
	}
	// Different passphrase → different secret.
	if bytes.Equal(s1, SecretFromPassphrase("wrong passphrase")) {
		t.Fatal("different passphrases produced the same secret")
	}
	// Independent of the public-key-derived fallback.
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i)
	}
	if bytes.Equal(s1, SecretFromKey(pub)) {
		t.Fatal("passphrase secret collides with key-derived secret")
	}
}

func TestKnockTokenValidation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	secret := SecretFromPassphrase("shared-knock")
	tok := knockToken(secret, now)

	if !knockValid(secret, tok, now) {
		t.Fatal("fresh token rejected")
	}
	// Previous window still accepted (clock skew tolerance).
	if !knockValid(secret, tok, now.Add(knockWindow)) {
		t.Fatal("previous-window token rejected")
	}
	// Too old → rejected.
	if knockValid(secret, tok, now.Add(3*knockWindow)) {
		t.Fatal("stale token accepted")
	}
	// A token made with a different secret must not validate — the point of
	// a real shared secret over the public-key-derived one.
	other := SecretFromPassphrase("different-knock")
	if knockValid(secret, knockToken(other, now), now) {
		t.Fatal("token from a different secret validated")
	}
}
