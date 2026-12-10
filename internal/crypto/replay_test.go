package crypto

import "testing"

func TestReplayWindow(t *testing.T) {
	var w ReplayWindow
	for n := uint64(0); n < 5000; n++ {
		if !w.Update(n) {
			t.Fatalf("in-order %d rejected", n)
		}
	}
	if w.Update(4999) || w.Update(4000) {
		t.Fatal("duplicate accepted")
	}
	if w.Update(4999 - ReplayWindowSize) {
		t.Fatal("too old accepted")
	}
}

func TestReplayWindowReorder(t *testing.T) {
	var w ReplayWindow
	w.Update(3000)
	// Everything inside the window and not yet seen is accepted once.
	for n := uint64(3000 - ReplayWindowSize + 1); n < 3000; n++ {
		if !w.Update(n) {
			t.Fatalf("late %d rejected", n)
		}
		if w.Update(n) {
			t.Fatalf("replay %d accepted", n)
		}
	}
}

func TestReplayWindowBigJump(t *testing.T) {
	var w ReplayWindow
	for n := uint64(0); n < 100; n++ {
		w.Update(n)
	}
	w.Update(1 << 40) // jump clears the whole ring
	if !w.Update(1<<40 - 1) {
		t.Fatal("packet just below the jump rejected")
	}
	if w.Update(50) {
		t.Fatal("ancient packet accepted after jump")
	}
	if w.Update(reservedNonce) {
		t.Fatal("reserved nonce accepted")
	}
}

func TestReplayCheckDoesNotRecord(t *testing.T) {
	var w ReplayWindow
	w.Update(10)
	if !w.Check(5) || !w.Check(5) {
		t.Fatal("Check must not record")
	}
}

func FuzzReplayWindow(f *testing.F) {
	f.Add(uint64(0), uint64(1), uint64(0))
	f.Fuzz(func(t *testing.T, a, b, c uint64) {
		var w ReplayWindow
		seen := map[uint64]bool{}
		for _, n := range []uint64{a, b, c, a, b, c} {
			ok := w.Update(n)
			if ok && seen[n] {
				t.Fatalf("replay of %d accepted", n)
			}
			if ok {
				seen[n] = true
			}
		}
	})
}
