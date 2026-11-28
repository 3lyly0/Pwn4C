package console

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

// TestKillAbortsReconnectBackoff proves the runners pass the job context into
// session.Once/Call. A job that is sleeping in the reconnect backoff must
// unwind as soon as `kill` cancels it.
func TestKillAbortsReconnectBackoff(t *testing.T) {
	session := drone.NewReconnecting(&drone.ControlClient{}, drone.ReconnectConfig{
		Addr: "192.0.2.10:4444",
		Dial: func(context.Context, string) (*drone.ControlClient, error) {
			return nil, errors.New("dial failed")
		},
		Discover: func(time.Duration) ([]drone.DiscoveredDrone, error) {
			return nil, errors.New("no drones")
		},
	})
	t.Cleanup(func() { _ = session.Close() })

	var buf bytes.Buffer
	s := &shellState{jobs: NewManager(), out: &buf, session: session}
	s.startHarvest(6, "", "hs.hc22000", 60, false)

	// Let the runner hit the transport error and enter the 500ms backoff.
	time.Sleep(100 * time.Millisecond)
	if err := s.jobs.Kill("job-1"); err != nil {
		t.Fatalf("kill: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		for _, snap := range s.jobs.List(time.Now()) {
			if snap.ID != "job-1" || snap.Status == StatusRunning {
				continue
			}
			if snap.Status != StatusCanceled {
				t.Fatalf("status = %s (%s), want canceled", snap.Status, snap.Progress)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("job did not stop after kill: %+v", s.jobs.List(time.Now()))
}

func TestCancelAllStopsRunningJobs(t *testing.T) {
	m := NewManager()
	started := make(chan struct{}, 1)
	if _, err := m.Start(KindMonitor, func(ctx context.Context, log func(string), setProgress func(string)) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	<-started
	if n := m.CancelAll(); n != 1 {
		t.Fatalf("CancelAll = %d, want 1", n)
	}
	if !m.Wait(time.Second) {
		t.Fatal("jobs did not stop")
	}
	snaps := m.List(time.Now())
	if len(snaps) != 1 || snaps[0].Status != StatusCanceled {
		t.Fatalf("list = %+v", snaps)
	}
	if n := m.CancelAll(); n != 0 {
		t.Fatalf("second CancelAll = %d, want 0", n)
	}
}

func TestAttachMissingJobReturns(t *testing.T) {
	var buf bytes.Buffer
	s := &shellState{jobs: NewManager(), out: &buf}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.doAttach("job-missing")
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("attach did not return for a missing job")
	}
	if !strings.Contains(buf.String(), "not found") {
		t.Fatalf("output:\n%s", buf.String())
	}
}
