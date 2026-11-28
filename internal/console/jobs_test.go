package console

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestJobLifecycleAndKill(t *testing.T) {
	m := NewManager()
	started := make(chan struct{})
	snap, err := m.Start(KindHarvest, func(ctx context.Context, log func(string), setProgress func(string)) error {
		log("hello")
		setProgress("pulling")
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap.ID != "job-1" || snap.Kind != KindHarvest || snap.Status != StatusRunning {
		t.Fatalf("snap = %+v", snap)
	}
	<-started
	list := m.List(snap.Started.Add(2 * time.Second))
	if len(list) != 1 || list[0].Progress != "pulling" || list[0].Elapsed(list[0].Started.Add(2*time.Second)) != 2*time.Second {
		t.Fatalf("list = %+v", list)
	}
	text := FormatJobs(list, list[0].Started.Add(2*time.Second))
	if !strings.Contains(text, "ID") || !strings.Contains(text, "job-1") || !strings.Contains(text, "harvest") || !strings.Contains(text, "running") || !strings.Contains(text, "pulling") {
		t.Fatalf("table:\n%s", text)
	}
	replay, live, detach, err := m.Attach("job-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(replay) != 1 || replay[0] != "hello" {
		t.Fatalf("replay = %v", replay)
	}
	m.logForTest("job-1", "after")
	got := readOne(t, live)
	if got != "after" {
		t.Fatalf("live = %q", got)
	}
	detach()
	detach()
	m.logForTest("job-1", "ignored")
	select {
	case extra, ok := <-live:
		if ok {
			t.Fatalf("detach still delivered %q", extra)
		}
	case <-time.After(50 * time.Millisecond):
	}
	if err := m.Kill("job-1"); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, m, "job-1", StatusCanceled)
	if err := m.Kill("job-1"); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("second kill = %v", err)
	}
	if _, _, _, err := m.Attach("job-missing"); err == nil {
		t.Fatal("expected missing job error")
	}
}

func TestJobSuccessAndFailure(t *testing.T) {
	m := NewManager()
	if _, err := m.Start(Kind("nope"), func(context.Context, func(string), func(string)) error { return nil }); err == nil {
		t.Fatal("unknown kind started")
	}
	done := make(chan struct{})
	if _, err := m.Start(KindWifiConnect, func(context.Context, func(string), func(string)) error {
		close(done)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	<-done
	waitStatus(t, m, "job-1", StatusCompleted)
	if _, err := m.Start(KindUpgrade, func(context.Context, func(string), func(string)) error {
		return errors.New("boom")
	}); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, m, "job-2", StatusFailed)
	found := false
	for _, s := range m.List(time.Now()) {
		if s.ID == "job-2" && s.Progress == "boom" && s.Kind == KindUpgrade {
			found = true
		}
	}
	if !found {
		t.Fatalf("list = %+v", m.List(time.Now()))
	}
}

func TestJobRingKeepsTail(t *testing.T) {
	m := NewManager()
	ready := make(chan struct{})
	_, err := m.Start(KindMonitor, func(ctx context.Context, log func(string), _ func(string)) error {
		for i := 0; i < jobLogCap+5; i++ {
			log(string(rune('A' + i)))
		}
		close(ready)
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	<-ready
	replay, _, detach, err := m.Attach("job-1")
	if err != nil {
		t.Fatal(err)
	}
	detach()
	if len(replay) != jobLogCap {
		t.Fatalf("len = %d", len(replay))
	}
	// 69 lines, letters A.. with rune('A'+i). The ring keeps the last 64,
	// which are i=5..68. rune('A'+5) == 'F'. rune('A'+68) == 'A'+68.
	if replay[0] != string(rune('A'+5)) || replay[len(replay)-1] != string(rune('A'+68)) {
		t.Fatalf("head=%q tail=%q", replay[0], replay[len(replay)-1])
	}
	_ = m.Kill("job-1")
}

func TestAttachAfterFinishReplaysAndClosesLive(t *testing.T) {
	m := NewManager()
	_, err := m.Start(KindMonitor, func(_ context.Context, log func(string), _ func(string)) error {
		log("only")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	waitStatus(t, m, "job-1", StatusCompleted)
	replay, live, detach, err := m.Attach("job-1")
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	if len(replay) != 1 || replay[0] != "only" {
		t.Fatalf("replay = %v", replay)
	}
	select {
	case _, ok := <-live:
		if ok {
			t.Fatal("live should already be closed")
		}
	case <-time.After(time.Second):
		t.Fatal("live was not closed")
	}
}

func readOne(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case s := <-ch:
		return s
	case <-time.After(time.Second):
		t.Fatal("timeout")
		return ""
	}
}

func waitStatus(t *testing.T, m *Manager, id string, want Status) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		for _, s := range m.List(time.Now()) {
			if s.ID == id && s.Status == want {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("job %s never became %s (%+v)", id, want, m.List(time.Now()))
}
