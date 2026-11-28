package console

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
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
