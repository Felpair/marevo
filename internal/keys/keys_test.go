package keys

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.key")
	kp, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := SavePrivate(path, kp); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != kp {
		t.Fatal("loaded key differs")
	}
	if err := SavePrivate(path, kp); err == nil {
		t.Fatal("existing key file overwritten")
	}
}

func TestInsecureFileRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	kp, _ := Generate()
	_ = SavePrivate(path, kp)
	_ = os.Chmod(path, 0o644)
	if _, err := LoadPrivate(path); !errors.Is(err, ErrInsecureFile) {
		t.Fatalf("want ErrInsecureFile, got %v", err)
	}
}

func TestDecode(t *testing.T) {
	kp, _ := Generate()
	k, err := Decode("  " + Encode(kp.Public) + "\n")
	if err != nil || k != kp.Public {
		t.Fatalf("round trip failed: %v", err)
	}
	for _, bad := range []string{"", "not base64!", "AAAA"} {
		if _, err := Decode(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
