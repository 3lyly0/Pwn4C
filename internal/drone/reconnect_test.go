package drone

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"github.com/3lyly0/Pwn4C/internal/protocol/wire"
)

func TestNextBackoffCapsAtFiveSeconds(t *testing.T) {
	got := []time.Duration{
		nextBackoff(500 * time.Millisecond),
		nextBackoff(time.Second),
		nextBackoff(2 * time.Second),
		nextBackoff(4 * time.Second),
		nextBackoff(5 * time.Second),
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("step %d = %v, want %v (all %v)", i, got[i], want[i], got)
		}
	}
}

func TestReconnectDiscoversWhenTheLastAddressFails(t *testing.T) {
	var mu sync.Mutex
	var dials []string
	var slept []time.Duration
	good := &ControlClient{}
	cfg := ReconnectConfig{
		Addr:    "192.0.2.10:4444",
		DroneID: "drone-a",
		Dial: func(_ context.Context, addr string) (*ControlClient, error) {
			mu.Lock()
			dials = append(dials, addr)
			mu.Unlock()
			if addr == "192.0.2.20:4444" {
				return good, nil
			}
			return nil, errors.New("dial failed")
		},
		Discover: func(time.Duration) ([]DiscoveredDrone, error) {
			return []DiscoveredDrone{{
				IP: "192.0.2.20", Port: 4444,
				Announce: AnnounceResponse{DroneID: "drone-a"},
			}}, nil
		},
		Sleep: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			slept = append(slept, d)
			mu.Unlock()
			return nil
		},
	}
	r := NewReconnecting(nil, cfg)
	t.Cleanup(func() { _ = r.Close() })
	if err := r.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.Current() != good {
		t.Fatalf("Current() = %p, want %p", r.Current(), good)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"192.0.2.10:4444", "192.0.2.20:4444"}
	if len(dials) != len(want) {
		t.Fatalf("dials = %v, want %v", dials, want)
	}
	for i := range want {
		if dials[i] != want[i] {
			t.Fatalf("dial %d = %q, want %q", i, dials[i], want[i])
		}
	}
	if len(slept) != 0 {
		t.Fatalf("slept = %v, want none", slept)
	}
}

func TestReconnectSleepsBetweenFailedRounds(t *testing.T) {
	var slept []time.Duration
	cfg := ReconnectConfig{
		Addr: "192.0.2.10:4444",
		Dial: func(context.Context, string) (*ControlClient, error) {
			return nil, errors.New("dial failed")
		},
		Discover: func(time.Duration) ([]DiscoveredDrone, error) {
			return nil, errors.New("no drones")
		},
		Sleep: func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			if len(slept) == 4 {
				return context.DeadlineExceeded
			}
			return nil
		},
	}
	r := NewReconnecting(nil, cfg)
	err := r.Ensure(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Ensure err = %v, want deadline exceeded", err)
	}
	want := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second}
	if len(slept) != len(want) {
		t.Fatalf("slept = %v, want %v", slept, want)
	}
	for i := range want {
		if slept[i] != want[i] {
			t.Fatalf("sleep %d = %v, want %v", i, slept[i], want[i])
		}
	}
}

func TestCanceledIsNotATransportError(t *testing.T) {
	var dialed atomic.Bool
	r := NewReconnecting(&ControlClient{}, ReconnectConfig{
		Addr: "192.0.2.10:4444",
		Dial: func(context.Context, string) (*ControlClient, error) {
			dialed.Store(true)
			return nil, errors.New("must not dial")
		},
	})
	err := r.Once(context.Background(), func(*ControlClient) error {
		return context.Canceled
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Once err = %v, want canceled", err)
	}
	if dialed.Load() {
		t.Fatal("Dial ran for a cancelled command")
	}
}

func TestOnceDoesNotRepeatAWrite(t *testing.T) {
	t.Setenv("PWN4C_PSK", "")
	oldPSK := DefaultPSK
	DefaultPSK = ""
	t.Cleanup(func() { DefaultPSK = oldPSK })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepts atomic.Int32
	stop := make(chan struct{})
	go func() {
		first, err := ln.Accept()
		if err != nil {
			return
		}
		accepts.Add(1)
		_ = first.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := wire.ReadFrame(first); err != nil {
			return
		}
		_ = first.Close()
		second, err := ln.Accept()
		if err != nil {
			return
		}
		accepts.Add(1)
		// Keep the second socket open and silent. A second GET_STATUS would
		// block here because ConnectControl writes nothing.
		<-stop
		_ = second.Close()
	}()
	t.Cleanup(func() { close(stop) })

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	r := NewReconnecting(client, ReconnectConfig{Addr: ln.Addr().String()})
	t.Cleanup(func() { _ = r.Close() })

	firstErr := r.Once(context.Background(), func(c *ControlClient) error {
		_, err := c.GetStatus(context.Background())
		return err
	})
	if firstErr == nil {
		t.Fatal("Once succeeded; the server never replied")
	}
	deadline := time.Now().Add(time.Second)
	for accepts.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := accepts.Load(); got != 2 {
		t.Fatalf("accepts = %d, want 2", got)
	}
}

type reauthOutcome struct {
	nonces []string
	err    error
}

func TestReauthOnSecondConnection(t *testing.T) {
	t.Setenv("PWN4C_PSK", "")
	oldPSK := DefaultPSK
	DefaultPSK = "secret"
	t.Cleanup(func() { DefaultPSK = oldPSK })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	out := make(chan reauthOutcome, 1)
	go func() {
		nonces, err := serveReauth(ln)
		out <- reauthOutcome{nonces: nonces, err: err}
	}()

	client, err := ConnectControl(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := NewReconnecting(client, ReconnectConfig{Addr: ln.Addr().String()})
	defer r.Close()

	var mu sync.Mutex
	var events []string
	r.AddListener(func(ev AsyncEvent) {
		mu.Lock()
		events = append(events, ev.Event)
		mu.Unlock()
	})

	statuses := 0
	call := func() error {
		return r.Call(context.Background(), func(c *ControlClient) error {
			if _, err := c.GetStatus(context.Background()); err != nil {
				return err
			}
			statuses++
			return nil
		})
	}
	if err := call(); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if err := call(); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if statuses != 2 {
		t.Fatalf("statuses = %d, want 2", statuses)
	}

	result := <-out
	if result.err != nil {
		t.Fatalf("server: %v", result.err)
	}
	if len(result.nonces) != 2 || result.nonces[0] != "n-1" || result.nonces[1] != "n-2" {
		t.Fatalf("nonces = %v", result.nonces)
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, name := range events {
		if name == "CRITICAL_FRAME" {
			found = true
		}
	}
	if !found {
		t.Fatalf("listener events = %v, want CRITICAL_FRAME", events)
	}
}

func serveReauth(ln net.Listener) ([]string, error) {
	var nonces []string
	for i := 0; i < 2; i++ {
		c, err := ln.Accept()
		if err != nil {
			return nonces, err
		}
		nonce := fmt.Sprintf("n-%d", i+1)
		nonces = append(nonces, nonce)
		err = serveReauthConn(c, nonce, i == 1)
		_ = c.Close()
		if err != nil {
			return nonces, err
		}
	}
	return nonces, nil
}

func serveReauthConn(c net.Conn, nonce string, pushEvent bool) error {
	for {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		frame, err := wire.ReadFrame(c)
		if err != nil {
			return nil
		}
		req := frame.GetRequest()
		if req == nil {
			return fmt.Errorf("frame is not a request")
		}
		switch {
		case req.GetGetChallenge() != nil:
			if err := writeFrameErr(c, challengeFrame(req.GetId(), nonce)); err != nil {
				return err
			}
		case req.GetAuth() != nil:
			mac := hmac.New(sha256.New, []byte("secret"))
			mac.Write([]byte(nonce))
			want := hex.EncodeToString(mac.Sum(nil))
			if req.GetAuth().GetHmac() != want {
				return fmt.Errorf("bad hmac")
			}
			if err := writeFrameErr(c, authOKFrame(req.GetId())); err != nil {
				return err
			}
		case req.GetGetStatus() != nil:
			if pushEvent {
				if err := writeFrameErr(c, criticalEventFrame()); err != nil {
					return err
				}
			}
			if err := writeFrameErr(c, idleResponse(req.GetId())); err != nil {
				return err
			}
			return nil
		default:
			return fmt.Errorf("unexpected command")
		}
	}
}

func challengeFrame(id, nonce string) *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
		Id: id, Status: protocolv1.Status_STATUS_OK,
		Data: &protocolv1.Response_Challenge{Challenge: &protocolv1.ChallengeData{
			AuthRequired: true, Nonce: nonce,
		}},
	}}}
}

func authOKFrame(id string) *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
		Id: id, Status: protocolv1.Status_STATUS_OK,
		Data: &protocolv1.Response_Auth{Auth: &protocolv1.AuthData{Authenticated: true}},
	}}}
}

func criticalEventFrame() *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Event{Event: &protocolv1.Event{
		Event: "CRITICAL_FRAME",
		Data: &protocolv1.Event_CriticalFrame{CriticalFrame: &protocolv1.CriticalFrameEvent{
			Seq: 1, Kind: "pmkid", Channel: 6, FrameLen: 4, FrameHex: "aabbccdd",
		}},
	}}}
}

func writeFrameErr(c net.Conn, frame *protocolv1.Frame) error {
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	return wire.WriteFrame(c, frame)
}

func TestScriptedResumeDoesNotDropFrames(t *testing.T) {
	t.Setenv("PWN4C_PSK", "")
	oldPSK := DefaultPSK
	DefaultPSK = ""
	t.Cleanup(func() { DefaultPSK = oldPSK })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverErr := make(chan error, 1)
	go func() { serverErr <- serveResume(ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	r := NewReconnecting(client, ReconnectConfig{Addr: ln.Addr().String()})
	defer r.Close()

	var cur CriticalCursor
	var seqs []uint32
	deadline := time.Now().Add(2 * time.Second)
	for cur.LastAcked < 5 && time.Now().Before(deadline) {
		var fresh []CriticalFrame
		err := r.Call(context.Background(), func(c *ControlClient) error {
			f, err := cur.Pull(context.Background(), c)
			if err != nil {
				return err
			}
			fresh = f
			return nil
		})
		if err != nil {
			t.Fatalf("pull: %v", err)
		}
		if len(fresh) > 4 {
			t.Fatalf("page cap exceeded: %d frames", len(fresh))
		}
		for _, f := range fresh {
			seqs = append(seqs, f.Seq)
		}
		if len(fresh) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if cur.LastAcked != 5 {
		t.Fatalf("LastAcked = %d, want 5 (seqs %v)", cur.LastAcked, seqs)
	}
	want := []uint32{1, 2, 3, 4, 5}
	if len(seqs) != len(want) {
		t.Fatalf("seqs = %v, want %v", seqs, want)
	}
	for i := range want {
		if seqs[i] != want[i] {
			t.Fatalf("seqs = %v, want %v", seqs, want)
		}
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func serveResume(ln net.Listener) error {
	unacked := map[uint32]bool{1: true, 2: true}
	for connIdx := 0; connIdx < 2; connIdx++ {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		if connIdx == 1 {
			unacked[5] = true
		}
		done := false
		for !done {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			frame, err := wire.ReadFrame(c)
			if err != nil {
				done = true
				break
			}
			req := frame.GetRequest()
			if req == nil {
				_ = c.Close()
				return fmt.Errorf("frame is not a request")
			}
			switch {
			case req.GetGetCriticalFrames() != nil:
				page := make([]uint32, 0, len(unacked))
				for seq := range unacked {
					page = append(page, seq)
				}
				sort.Slice(page, func(i, j int) bool { return page[i] < page[j] })
				if len(page) > 4 {
					page = page[:4]
				}
				if err := writeFrameErr(c, critPage(req.GetId(), page...)); err != nil {
					return err
				}
			case req.GetAckCriticalFrames() != nil:
				through := req.GetAckCriticalFrames().GetThroughSeq()
				for seq := range unacked {
					if seq <= through {
						delete(unacked, seq)
					}
				}
				if err := writeFrameErr(c, critAck(req.GetId(), through, uint32(len(unacked)))); err != nil {
					return err
				}
				if connIdx == 0 && through >= 2 {
					unacked[3] = true
					unacked[4] = true
					done = true
				}
				if connIdx == 1 && through >= 5 {
					done = true
				}
			default:
				_ = c.Close()
				return fmt.Errorf("unexpected command")
			}
		}
		_ = c.Close()
	}
	return nil
}

func TestMockCriticalResume(t *testing.T) {
	startCriticalDaemon(t, false)
	client := dialDaemon(t)
	session := NewReconnecting(client, ReconnectConfig{Addr: "127.0.0.1"})
	t.Cleanup(func() { _ = session.Close() })

	if err := session.Once(context.Background(), func(c *ControlClient) error {
		return c.StartMonitorOpts(context.Background(), 6, true, 30)
	}); err != nil {
		t.Fatal(err)
	}

	var cur CriticalCursor
	seen := map[uint32]int{}
	pull := func() error {
		return session.Call(context.Background(), func(c *ControlClient) error {
			fresh, err := cur.Pull(context.Background(), c)
			if err != nil {
				return err
			}
			for _, f := range fresh {
				seen[f.Seq]++
			}
			return nil
		})
	}
	collect := func(want uint32) {
		deadline := time.Now().Add(2 * time.Second)
		for cur.LastAcked < want && time.Now().Before(deadline) {
			if err := pull(); err != nil {
				t.Fatal(err)
			}
			if cur.LastAcked < want {
				time.Sleep(20 * time.Millisecond)
			}
		}
	}

	collect(2)
	current := session.Current()
	if current == nil {
		t.Fatal("no current client")
	}
	current.mu.Lock()
	if current.conn != nil {
		_ = current.conn.Close()
	}
	current.mu.Unlock()

	// Force the redial even when the first phase already acked everything.
	if err := pull(); err != nil {
		t.Fatalf("resume pull: %v", err)
	}
	collect(4)

	for seq := uint32(1); seq <= 4; seq++ {
		if seen[seq] != 1 {
			t.Fatalf("seq %d observed %d times (all %v)", seq, seen[seq], seen)
		}
	}

	var pending uint32
	if err := session.Call(context.Background(), func(c *ControlClient) error {
		page, err := c.GetCriticalFrames(context.Background(), 4)
		if err != nil {
			return err
		}
		pending = page.Pending
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("pending = %d, want 0", pending)
	}
}
