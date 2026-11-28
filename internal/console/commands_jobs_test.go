package console

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/3lyly0/Pwn4C/internal/config"
)

func TestDispatchJobsAttachAndKill(t *testing.T) {
	m := NewManager()
	released := make(chan struct{})
	if _, err := m.Start(KindHopper, func(ctx context.Context, log func(string), setProgress func(string)) error {
		log("hopping")
		setProgress("channels=1,6,11")
		close(released)
		<-ctx.Done()
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	<-released
	var buf bytes.Buffer
	s := &shellState{jobs: m, out: &buf}
	if !s.dispatch("jobs") {
		t.Fatal("jobs should not exit the shell")
	}
	text := buf.String()
	if !strings.Contains(text, "job-1") || !strings.Contains(text, "hopper") || !strings.Contains(text, "running") {
		t.Fatalf("jobs output:\n%s", text)
	}
	buf.Reset()
	stop := make(chan struct{})
	go func() {
		time.Sleep(20 * time.Millisecond)
		close(stop)
	}()
	s.followAttach("job-1", stop)
	if !strings.Contains(buf.String(), "hopping") || !strings.Contains(buf.String(), "Detached") {
		t.Fatalf("attach output:\n%s", buf.String())
	}
	if !s.dispatch("kill job-1") {
		t.Fatal("kill should not exit")
	}
	waitStatus(t, m, "job-1", StatusCanceled)
	if strings.Contains(buf.String(), "not running") && !strings.Contains(buf.String(), "canceled job-1") {
		t.Fatalf("kill output:\n%s", buf.String())
	}
}

func TestDispatchProfileRoundTrip(t *testing.T) {
	t.Setenv("PWN4C_CONFIG_DIR", t.TempDir())
	var buf bytes.Buffer
	s := &shellState{
		jobs:     NewManager(),
		out:      &buf,
		selected: &shellNet{bssid: "aa:bb:cc:dd:ee:ff", channel: 6},
		channels: []int{6, 11},
		dwellMs:  250,
		persist:  true,
		ttlSec:   90,
		band:     "2.4",
		droneID:  "drone-a",
	}
	if !s.dispatch("profile save lab bench") {
		t.Fatal("save should not exit")
	}
	if !strings.Contains(buf.String(), "saved lab") {
		t.Fatalf("save output:\n%s", buf.String())
	}

	var loaded bytes.Buffer
	l := &shellState{jobs: NewManager(), out: &loaded}
	if !l.dispatch("profile load lab") {
		t.Fatal("load should not exit")
	}
	if l.selected == nil || l.selected.bssid != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("selected = %+v", l.selected)
	}
	if len(l.channels) != 2 || l.channels[0] != 6 || l.channels[1] != 11 ||
		!l.persist || l.ttlSec != 90 || l.droneID != "drone-a" {
		t.Fatalf("loaded state: channels=%v persist=%t ttl=%d drone=%q",
			l.channels, l.persist, l.ttlSec, l.droneID)
	}

	loaded.Reset()
	if !l.dispatch("profile list") {
		t.Fatal("list should not exit")
	}
	if !strings.Contains(loaded.String(), "lab") {
		t.Fatalf("list output:\n%s", loaded.String())
	}

	if !l.dispatch("profile delete lab") {
		t.Fatal("delete should not exit")
	}
	if _, err := config.Load("lab"); err == nil {
		t.Fatal("profile still loads after delete")
	}
}
