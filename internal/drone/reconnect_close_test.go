package drone

import (
	"bufio"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClosedSessionRefusesCommands(t *testing.T) {
	var dials atomic.Int32
	r := NewReconnecting(&ControlClient{}, ReconnectConfig{
		Addr: "192.0.2.10:4444",
		Dial: func(context.Context, string) (*ControlClient, error) {
			dials.Add(1)
			return nil, errors.New("must not dial")
		},
		Discover: func(time.Duration) ([]DiscoveredDrone, error) {
			return nil, errors.New("no drones")
		},
	})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	var ran atomic.Int32
	fn := func(*ControlClient) error {
		ran.Add(1)
		return nil
	}
	if err := r.Once(context.Background(), fn); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("Once = %v, want ErrClientClosed", err)
	}
	if err := r.Call(context.Background(), fn); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("Call = %v, want ErrClientClosed", err)
	}
	if err := r.Ensure(context.Background()); !errors.Is(err, ErrClientClosed) {
		t.Fatalf("Ensure = %v, want ErrClientClosed", err)
	}
	if got := ran.Load(); got != 0 {
		t.Fatalf("fn ran %d times after Close", got)
	}
	if got := dials.Load(); got != 0 {
		t.Fatalf("Dial ran %d times after Close", got)
	}
	if r.Current() != nil {
		t.Fatal("Current() is non-nil after Close")
	}
}

func TestCloseDuringRedialDoesNotInstall(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		_ = serverConn.Close()
		_ = clientConn.Close()
	})
	fresh := &ControlClient{conn: clientConn, reader: bufio.NewReader(clientConn)}
	r := NewReconnecting(nil, ReconnectConfig{
		Addr: "192.0.2.10:4444",
		Dial: func(context.Context, string) (*ControlClient, error) {
			once.Do(func() { close(entered) })
			<-release
			return fresh, nil
		},
		Discover: func(time.Duration) ([]DiscoveredDrone, error) {
			return nil, errors.New("no drones")
		},
	})
	done := make(chan error, 1)
	go func() { done <- r.Ensure(context.Background()) }()
	<-entered
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrClientClosed) {
		t.Fatalf("Ensure = %v, want ErrClientClosed", err)
	}
	if r.Current() != nil {
		t.Fatal("a socket was installed after Close")
	}
}

func TestConcurrentCallsShareOneRedial(t *testing.T) {
	initial := &ControlClient{}
	var dials atomic.Int32
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		_ = serverConn.Close()
		_ = clientConn.Close()
	})
	fresh := &ControlClient{conn: clientConn, reader: bufio.NewReader(clientConn)}

	release := make(chan struct{})
	r := NewReconnecting(initial, ReconnectConfig{
		Addr: "192.0.2.10:4444",
		Dial: func(context.Context, string) (*ControlClient, error) {
			dials.Add(1)
			<-release
			return fresh, nil
		},
		Discover: func(time.Duration) ([]DiscoveredDrone, error) {
			return nil, errors.New("no drones")
		},
	})
	t.Cleanup(func() { _ = r.Close() })

	// Both callers fail on the same socket before either may redial, which is
	// the exact race the single-flight lock has to absorb.
	var inFn sync.WaitGroup
	inFn.Add(2)
	fn := func(c *ControlClient) error {
		if c == initial {
			inFn.Done()
			inFn.Wait()
			return errors.New("read response: EOF")
		}
		return nil
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- r.Call(context.Background(), fn)
		}()
	}
	deadline := time.Now().Add(time.Second)
	for dials.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials while the first redial is in flight = %d, want 1", got)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Call: %v", err)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want exactly one shared redial", got)
	}
	if r.Current() != fresh {
		t.Fatal("the shared client was not installed")
	}
}
