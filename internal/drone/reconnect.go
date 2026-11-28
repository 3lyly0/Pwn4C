package drone

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	reconnectDialTimeout    = 5 * time.Second
	reconnectDiscoverWait   = 2 * time.Second
	reconnectInitialBackoff = 500 * time.Millisecond
	reconnectMaxBackoff     = 5 * time.Second
)

// ErrClientClosed is returned by every command after ReconnectingClient.Close.
// Close is terminal: the session never redials again.
var ErrClientClosed = errors.New("drone: control session closed")

// ReconnectConfig describes how a ReconnectingClient finds its drone again
// after the control socket drops. Dial, Discover and Sleep are injectable so
// the redial loop can be tested without a radio or a daemon.
type ReconnectConfig struct {
	Addr     string
	DroneID  string
	Discover func(timeout time.Duration) ([]DiscoveredDrone, error)
	Dial     func(ctx context.Context, addr string) (*ControlClient, error)
	Sleep    func(ctx context.Context, d time.Duration) error
}

// ReconnectingClient wraps one ControlClient and is the only type that
// redials. ControlClient.Do stays a single-socket operation.
type ReconnectingClient struct {
	mu        sync.Mutex
	inner     *ControlClient
	addr      string
	droneID   string
	down      bool
	closed    bool
	listeners []func(AsyncEvent)

	// reconnectMu serializes redial attempts. The daemon accepts one control
	// client at a time, so a second caller waits for the in-flight attempt
	// instead of opening a competing socket.
	reconnectMu sync.Mutex

	discover func(timeout time.Duration) ([]DiscoveredDrone, error)
	dial     func(ctx context.Context, addr string) (*ControlClient, error)
	sleep    func(ctx context.Context, d time.Duration) error
}

// NewReconnecting wraps inner. A nil Dial means ConnectControl; a nil Discover
// means Discover(timeout, ""); a nil Sleep waits on a timer or the context.
func NewReconnecting(inner *ControlClient, cfg ReconnectConfig) *ReconnectingClient {
	r := &ReconnectingClient{
		inner:    inner,
		addr:     cfg.Addr,
		droneID:  cfg.DroneID,
		discover: cfg.Discover,
		dial:     cfg.Dial,
		sleep:    cfg.Sleep,
	}
	if r.discover == nil {
		r.discover = func(timeout time.Duration) ([]DiscoveredDrone, error) {
			return Discover(timeout, "")
		}
	}
	if r.dial == nil {
		r.dial = ConnectControl
	}
	if r.sleep == nil {
		r.sleep = sleepContext
	}
	if inner != nil {
		r.install(inner)
	}
	return r
}

// Current returns the live client, or nil when the session has no socket.
func (r *ReconnectingClient) Current() *ControlClient {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inner
}

// Close closes the current socket and marks the session closed. It is terminal:
// every later Once, Call, or Ensure returns ErrClientClosed and never redials.
func (r *ReconnectingClient) Close() error {
	r.mu.Lock()
	r.closed = true
	c := r.inner
	r.inner = nil
	r.down = true
	r.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

// AddListener registers a fan-out callback for unsolicited daemon events.
func (r *ReconnectingClient) AddListener(fn func(AsyncEvent)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.listeners = append(r.listeners, fn)
	r.mu.Unlock()
}

// SetDroneID narrows UDP discovery to one drone.
func (r *ReconnectingClient) SetDroneID(id string) {
	r.mu.Lock()
	r.droneID = id
	r.mu.Unlock()
}

// Ensure redials only when the session is known to be down, has no socket, or
// the socket was detached by a failed round trip. A live socket makes this a
// no-op and sends no request.
func (r *ReconnectingClient) Ensure(ctx context.Context) error {
	r.mu.Lock()
	closed := r.closed
	c := r.inner
	down := r.down
	r.mu.Unlock()
	if closed {
		return ErrClientClosed
	}
	if !down && c != nil && c.usable() {
		return nil
	}
	return r.reconnect(ctx)
}

// Once runs fn one time. A transport error marks the session down and redials,
// then returns the original error; fn is not run a second time.
func (r *ReconnectingClient) Once(ctx context.Context, fn func(*ControlClient) error) error {
	c, err := r.client(ctx)
	if err != nil {
		return err
	}
	err = fn(c)
	if err == nil {
		return nil
	}
	if !transient(err) {
		return err
	}
	r.markDownIfCurrent(c)
	_ = r.reconnect(ctx)
	return err
}

// Call is Once plus one retry: after a transport error it redials and runs fn
// once more.
func (r *ReconnectingClient) Call(ctx context.Context, fn func(*ControlClient) error) error {
	c, err := r.client(ctx)
	if err != nil {
		return err
	}
	err = fn(c)
	if err == nil {
		return nil
	}
	if !transient(err) {
		return err
	}
	r.markDownIfCurrent(c)
	if rerr := r.reconnect(ctx); rerr != nil {
		return err
	}
	c, cerr := r.client(ctx)
	if cerr != nil {
		return err
	}
	return fn(c)
}

// client returns a client for fn to use. It never returns nil with a nil error:
// when the session has no socket at all it dials first, and when the session is
// closed it returns ErrClientClosed instead of invoking fn(nil).
func (r *ReconnectingClient) client(ctx context.Context) (*ControlClient, error) {
	r.mu.Lock()
	closed := r.closed
	c := r.inner
	r.mu.Unlock()
	if closed {
		return nil, ErrClientClosed
	}
	if c != nil {
		return c, nil
	}
	if err := r.reconnect(ctx); err != nil {
		return nil, err
	}
	r.mu.Lock()
	c = r.inner
	closed = r.closed
	r.mu.Unlock()
	if closed || c == nil {
		return nil, ErrClientClosed
	}
	return c, nil
}

// markDownIfCurrent flags the session down only when c is still the installed
// client. If another caller already replaced it, the transport error belongs to
// the retired socket and must not trigger a second redial.
func (r *ReconnectingClient) markDownIfCurrent(c *ControlClient) {
	r.mu.Lock()
	if r.inner == c && !r.closed {
		r.down = true
	}
	r.mu.Unlock()
}

// install makes c the live client and fans unsolicited events out to every
// listener. The listener slice is copied under r.mu at event time, so a later
// AddListener takes effect without reinstalling.
func (r *ReconnectingClient) install(c *ControlClient) {
	r.mu.Lock()
	r.inner = c
	r.mu.Unlock()
	if c == nil {
		return
	}
	c.OnEvent = func(ev AsyncEvent) {
		r.mu.Lock()
		fns := make([]func(AsyncEvent), len(r.listeners))
		copy(fns, r.listeners)
		r.mu.Unlock()
		for _, fn := range fns {
			fn(ev)
		}
	}
}

// reconnect loops until it installs a live client or ctx is done. Attempts are
// serialized by reconnectMu, so concurrent callers share one dial. r.mu is
// never held across Dial, Discover, Sleep, or a ControlClient lock.
func (r *ReconnectingClient) reconnect(ctx context.Context) error {
	r.reconnectMu.Lock()
	defer r.reconnectMu.Unlock()

	// Another caller may have restored the socket while this one waited for
	// the in-flight attempt. Re-check before dialing again.
	r.mu.Lock()
	closed := r.closed
	c := r.inner
	down := r.down
	r.mu.Unlock()
	if closed {
		return ErrClientClosed
	}
	if !down && c != nil && c.usable() {
		return nil
	}

	backoff := reconnectInitialBackoff
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return ErrClientClosed
		}
		addr := r.addr
		droneID := r.droneID
		r.mu.Unlock()

		dialCtx, cancel := context.WithTimeout(ctx, reconnectDialTimeout)
		c, err := r.dial(dialCtx, addr)
		cancel()
		if err != nil {
			if found, foundAddr := r.discoverDrone(ctx, droneID); found != nil {
				c = found
				if foundAddr != addr {
					r.mu.Lock()
					r.addr = foundAddr
					r.mu.Unlock()
				}
			}
		}
		if c != nil {
			if !r.swap(c) {
				return ErrClientClosed
			}
			return nil
		}
		if serr := r.sleep(ctx, backoff); serr != nil {
			return serr
		}
		backoff = nextBackoff(backoff)
	}
}

// discoverDrone probes UDP and dials the first announce that matches droneID.
func (r *ReconnectingClient) discoverDrone(ctx context.Context, droneID string) (*ControlClient, string) {
	drones, err := r.discover(reconnectDiscoverWait)
	if err != nil {
		return nil, ""
	}
	for _, d := range drones {
		if droneID != "" && d.Announce.DroneID != droneID {
			continue
		}
		port := d.Port
		if port == 0 {
			port = DefaultControlPort
		}
		next := net.JoinHostPort(d.IP, strconv.Itoa(port))
		dialCtx, cancel := context.WithTimeout(ctx, reconnectDialTimeout)
		c, derr := r.dial(dialCtx, next)
		cancel()
		if derr == nil && c != nil {
			return c, next
		}
	}
	return nil, ""
}

// swap installs c, clears the down flag, closes the previous socket when it is
// a different client, and re-arms the listener fan-out. It refuses to install
// after Close and closes the freshly dialed socket instead.
func (r *ReconnectingClient) swap(c *ControlClient) bool {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = c.Close()
		return false
	}
	old := r.inner
	r.inner = c
	r.down = false
	r.mu.Unlock()
	if old != nil && old != c {
		_ = old.Close()
	}
	r.install(c)
	return true
}

// transient reports whether err means the socket is gone rather than the
// command failing. Context cancellation is caller intent, not a transport
// failure.
func transient(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "EOF"),
		strings.Contains(msg, "read response"),
		strings.Contains(msg, "write command"),
		strings.Contains(msg, "control connection closed"),
		strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "broken pipe"),
		strings.Contains(msg, "use of closed network connection"):
		return true
	default:
		return false
	}
}

// nextBackoff doubles d and caps it at five seconds.
func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > reconnectMaxBackoff {
		d = reconnectMaxBackoff
	}
	return d
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
