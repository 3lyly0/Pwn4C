package cmd

import (
	"testing"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

func TestAckContiguousStopsAtGap(t *testing.T) {
	seen := map[uint32]drone.CriticalFrame{
		1: {Seq: 1},
		2: {Seq: 2},
		4: {Seq: 4},
	}
	if got := contiguousThrough(seen, 1); got != 2 {
		t.Fatalf("through = %d, want 2", got)
	}
	if got := contiguousThrough(seen, 3); got != 2 {
		t.Fatalf("gap start = %d, want 2", got)
	}
	seen[3] = drone.CriticalFrame{Seq: 3}
	if got := contiguousThrough(seen, 1); got != 4 {
		t.Fatalf("filled = %d, want 4", got)
	}
	if got := contiguousThrough(map[uint32]drone.CriticalFrame{}, 1); got != 0 {
		t.Fatalf("empty = %d, want 0", got)
	}
}
