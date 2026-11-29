package console

import (
	"testing"
	"time"

	"github.com/3lyly0/Pwn4C/internal/updater"
)

func TestPendingUpdateNoticeEmpty(t *testing.T) {
	s := &shellState{}
	if got := s.pendingUpdateNotice(); got != "" {
		t.Fatalf("notice = %q", got)
	}
}

func TestPendingUpdateNoticeOnce(t *testing.T) {
	ch := make(chan *updater.Release, 1)
	s := &shellState{updateCh: ch}
	ch <- &updater.Release{Manifest: &updater.Manifest{Version: "v1.2.3"}}
	want := "Update available: pwn4c v1.2.3 (run: pwn4c update)"
	if got := s.pendingUpdateNotice(); got != want {
		t.Fatalf("notice = %q, want %q", got, want)
	}
	if got := s.pendingUpdateNotice(); got != "" {
		t.Fatalf("notice repeated: %q", got)
	}
}

func TestPendingUpdateNoticeNilRelease(t *testing.T) {
	ch := make(chan *updater.Release, 1)
	ch <- nil
	s := &shellState{updateCh: ch}
	if got := s.pendingUpdateNotice(); got != "" {
		t.Fatalf("notice = %q", got)
	}
	if !s.updateNotified {
		t.Fatal("nil release did not mark the notice as handled")
	}
}

func TestPendingUpdateNoticeDoesNotBlock(t *testing.T) {
	ch := make(chan *updater.Release)
	s := &shellState{updateCh: ch}
	done := make(chan string, 1)
	go func() { done <- s.pendingUpdateNotice() }()
	select {
	case got := <-done:
		if got != "" {
			t.Fatalf("notice = %q", got)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("pendingUpdateNotice blocked on an empty channel")
	}
}
