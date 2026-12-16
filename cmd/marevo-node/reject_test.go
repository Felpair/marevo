package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Felpair/marevo/internal/session"
)

func TestRejReasonsNote(t *testing.T) {
	var c rejReasons
	c.note(session.ErrNotAuthorized)
	c.note(fmt.Errorf("wrapped: %w", session.ErrClockSkew))
	c.note(context.DeadlineExceeded)
	c.note(errors.New("some decode error")) // → malformed
	c.obfs.Add(1)

	got := map[string]uint64{}
	c.totals(got)
	want := map[string]uint64{
		"unknown_key": 1, "clock_skew": 1, "timeout": 1, "malformed": 1, "obfs": 1,
	}
	for reason, w := range want {
		if got[reason] != w {
			t.Errorf("reason %q = %d, want %d", reason, got[reason], w)
		}
	}
}

func TestRejReasonsTotalsAccumulate(t *testing.T) {
	var a, b rejReasons
	a.note(session.ErrNotAuthorized)
	b.note(session.ErrNotAuthorized)
	b.note(session.ErrNotAuthorized)
	by := map[string]uint64{}
	a.totals(by)
	b.totals(by)
	if by["unknown_key"] != 3 {
		t.Fatalf("unknown_key = %d, want 3 (summed across transports)", by["unknown_key"])
	}
}
