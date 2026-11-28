package console

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const jobLogCap = 64

type Kind string

const (
	KindHarvest     Kind = "harvest"
	KindWifiConnect Kind = "wifi_connect"
	KindUpgrade     Kind = "upgrade"
	KindHopper      Kind = "hopper"
	KindMonitor     Kind = "monitor"
)

type Status string

const (
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusCanceled  Status = "canceled"
)

type Snapshot struct {
	ID       string
	Kind     Kind
	Status   Status
	Started  time.Time
	Ended    time.Time
	Progress string
}

func (s Snapshot) Elapsed(now time.Time) time.Duration {
	end := s.Ended
	if end.IsZero() {
		end = now
	}
	d := end.Sub(s.Started)
	if d < 0 {
		return 0
	}
	return d
}

type subscriber struct {
	ch   chan string
	dead bool
}

type job struct {
	snap   Snapshot
	cancel context.CancelFunc
	logs   []string
	subs   []*subscriber
}

type Manager struct {
	mu   sync.Mutex
	next int
	jobs []*job
}

func NewManager() *Manager {
	return &Manager{}
}

func validKind(k Kind) bool {
	switch k {
	case KindHarvest, KindWifiConnect, KindUpgrade, KindHopper, KindMonitor:
		return true
	default:
		return false
	}
}

func (m *Manager) Start(kind Kind, run func(ctx context.Context, log func(string), setProgress func(string)) error) (Snapshot, error) {
	if !validKind(kind) {
		return Snapshot{}, fmt.Errorf("unknown job kind %q", kind)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.next++
	j := &job{
		snap: Snapshot{
			ID:      fmt.Sprintf("job-%d", m.next),
			Kind:    kind,
			Status:  StatusRunning,
			Started: time.Now(),
		},
		cancel: cancel,
	}
	m.jobs = append(m.jobs, j)
	snap := j.snap
	m.mu.Unlock()

	go func() {
		err := run(ctx, func(line string) { m.appendLog(j, line) }, func(p string) { m.setProgress(j, p) })
		m.finish(j, ctx, err)
	}()
	return snap, nil
}

func (m *Manager) appendLog(j *job, line string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j.logs = append(j.logs, line)
	if len(j.logs) > jobLogCap {
		j.logs = append([]string(nil), j.logs[len(j.logs)-jobLogCap:]...)
	}
	for _, sub := range j.subs {
		if sub.dead {
			continue
		}
		select {
		case sub.ch <- line:
		default:
		}
	}
}

func (m *Manager) setProgress(j *job, p string) {
	m.mu.Lock()
	j.snap.Progress = p
	m.mu.Unlock()
}

func (m *Manager) finish(j *job, ctx context.Context, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Kill cancels the job context. Whatever error the runner unwound with
	// (often the transport error it was blocked on), a killed job is canceled.
	if cerr := ctx.Err(); cerr != nil {
		err = cerr
	}
	switch {
	case errors.Is(err, context.Canceled):
		j.snap.Status = StatusCanceled
	case err != nil:
		j.snap.Status = StatusFailed
		j.snap.Progress = err.Error()
	default:
		j.snap.Status = StatusCompleted
	}
	j.snap.Ended = time.Now()
	for _, sub := range j.subs {
		if !sub.dead {
			sub.dead = true
			close(sub.ch)
		}
	}
}

func (m *Manager) List(now time.Time) []Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Snapshot, len(m.jobs))
	for i, j := range m.jobs {
		out[i] = j.snap
	}
	_ = now
	return out
}

func (m *Manager) find(id string) *job {
	for _, j := range m.jobs {
		if j.snap.ID == id {
			return j
		}
	}
	return nil
}

func (m *Manager) Kill(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.find(id)
	if j == nil {
		return fmt.Errorf("job %q not found", id)
	}
	if j.snap.Status != StatusRunning {
		return fmt.Errorf("job %s is not running", id)
	}
	j.cancel()
	return nil
}

// CancelAll cancels every running job and returns how many were running. It is
// used on shell exit, before the control socket is closed, so a job blocked in
// a reconnect backoff unwinds instead of racing the session teardown.
func (m *Manager) CancelAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, j := range m.jobs {
		if j.snap.Status == StatusRunning {
			j.cancel()
			n++
		}
	}
	return n
}

// Wait blocks until no job is running or timeout elapses. It reports whether
// every job stopped in time.
func (m *Manager) Wait(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		m.mu.Lock()
		running := false
		for _, j := range m.jobs {
			if j.snap.Status == StatusRunning {
				running = true
				break
			}
		}
		m.mu.Unlock()
		if !running {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (m *Manager) Attach(id string) (replay []string, live <-chan string, detach func(), err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.find(id)
	if j == nil {
		return nil, nil, nil, fmt.Errorf("job %q not found", id)
	}
	replay = append([]string(nil), j.logs...)
	ch := make(chan string, jobLogCap)
	sub := &subscriber{ch: ch}
	if j.snap.Status != StatusRunning {
		close(ch)
		return replay, ch, func() {}, nil
	}
	j.subs = append(j.subs, sub)
	var once sync.Once
	detach = func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if sub.dead {
				return
			}
			sub.dead = true
			close(sub.ch)
		})
	}
	return replay, ch, detach, nil
}

func (m *Manager) logForTest(id, line string) {
	m.mu.Lock()
	j := m.find(id)
	m.mu.Unlock()
	if j == nil {
		return
	}
	m.appendLog(j, line)
}

func FormatJobs(snaps []Snapshot, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-8s %-14s %-10s %-8s %s\n", "ID", "KIND", "STATUS", "ELAPSED", "PROGRESS")
	for _, s := range snaps {
		fmt.Fprintf(&b, "%-8s %-14s %-10s %-8s %s\n",
			s.ID, s.Kind, s.Status, s.Elapsed(now).Truncate(time.Second), s.Progress)
	}
	return b.String()
}
