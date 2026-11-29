package drone

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"github.com/3lyly0/Pwn4C/internal/protocol/wire"
)

// ControlClient manages the TCP control connection with pwn4cd
type ControlClient struct {
	conn   net.Conn
	reader *bufio.Reader
	addr   string
	mu     sync.Mutex
	msgSeq int

	// OnEvent, when set, receives unsolicited daemon events (e.g.
	// BUFFER_OVERFLOW). When nil they are logged to stderr.
	OnEvent func(AsyncEvent)
	pending []AsyncEvent
}

// AsyncEvent is an unsolicited newline-delimited JSON event pushed by the
// daemon on the control channel (identifiable by a non-empty "event" field
// and a null "id").
type AsyncEvent struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// ControlError details
type ControlError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// BaseResponse represents standard response from drone
type BaseResponse struct {
	ID     string          `json:"id"`
	Status string          `json:"status"` // "ok" or "error"
	Data   json.RawMessage `json:"data,omitempty"`
	Error  *ControlError   `json:"error,omitempty"`
}

func (c *ControlClient) Addr() string {
	return c.addr
}

// Close closes the control connection
func (c *ControlClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// usable reports whether the socket is still attached. A failed round trip
// detaches it (fail), so a session can tell a live client from a dead one
// without racing the connection pointer.
func (c *ControlClient) usable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

// Do sends the proto request and waits for the matching reply.
// The command string comes from the oneof. id is assigned here.
func (c *ControlClient) Do(ctx context.Context, req *protocolv1.Request) (*BaseResponse, error) {
	if _, _, err := protocolv1.CommandOf(req); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.msgSeq++
	id := fmt.Sprintf("cmd-%d", c.msgSeq)
	c.mu.Unlock()

	req.Id = id
	frame := &protocolv1.Frame{Body: &protocolv1.Frame_Request{Request: req}}
	var buf bytes.Buffer
	if err := wire.WriteFrame(&buf, frame); err != nil {
		return nil, fmt.Errorf("marshal command: %w", err)
	}
	return c.roundTrip(ctx, id, buf.Bytes())
}

func (c *ControlClient) roundTrip(ctx context.Context, id string, payload []byte) (*BaseResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil, fmt.Errorf("control connection closed")
	}
	conn := c.conn
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		deadline := time.Unix(0, 1)
		_ = conn.SetReadDeadline(deadline)
		_ = conn.SetWriteDeadline(deadline)
	})
	defer func() {
		stopped := stop()
		if !stopped {
			<-done
		}
		_ = conn.SetReadDeadline(time.Time{})
		_ = conn.SetWriteDeadline(time.Time{})
	}()

	if _, err := conn.Write(payload); err != nil {
		if ctx.Err() != nil {
			c.fail(ctx)
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("write command: %w", err)
	}

	// Read frames until the response matching id arrives. The daemon may
	// interleave unsolicited events (e.g. BUFFER_OVERFLOW) with command
	// replies; those must be consumed and skipped rather than mistaken for
	// the reply, which would desynchronize the stream by one message.
	for {
		frame, err := wire.ReadFrame(c.reader)
		if err != nil {
			if ctx.Err() != nil {
				c.fail(ctx)
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("read response: %w", err)
		}
		switch b := frame.Body.(type) {
		case *protocolv1.Frame_Event:
			c.noteEvent(asyncFrom(b.Event))
			continue
		case *protocolv1.Frame_Response:
			if b.Response.GetId() != id {
				continue
			}
			return baseFrom(b.Response)
		default:
			return nil, fmt.Errorf("empty frame")
		}
	}
}

func baseFrom(resp *protocolv1.Response) (*BaseResponse, error) {
	out := &BaseResponse{ID: resp.GetId(), Status: wire.StatusString(resp.GetStatus())}
	if resp.GetStatus() == protocolv1.Status_STATUS_ERROR {
		out.Error = &ControlError{Code: resp.GetError().GetCode(), Message: resp.GetError().GetMessage()}
		return out, nil
	}
	raw, err := wire.DataJSON(wire.ResponseData(resp))
	if err != nil {
		return nil, err
	}
	out.Data = raw
	return out, nil
}

func asyncFrom(ev *protocolv1.Event) AsyncEvent {
	raw, err := wire.DataJSON(wire.EventData(ev))
	if err != nil {
		raw = json.RawMessage([]byte("{}"))
	}
	return AsyncEvent{Event: ev.GetEvent(), Data: raw}
}

// fail closes the socket after a cancelled wait so the next Do cannot
// parse a reply that belongs to the cancelled command. mu is already held.
func (c *ControlClient) fail(ctx context.Context) {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	_ = ctx
}

func (c *ControlClient) queueProgress(ev AsyncEvent) {
	if ev.Event != "WIFI_CONNECT_PROGRESS" && ev.Event != "UPGRADE_PROGRESS" {
		return
	}
	c.pending = append(c.pending, ev)
	if len(c.pending) > 32 {
		c.pending = append([]AsyncEvent(nil), c.pending[len(c.pending)-32:]...)
	}
}

func (c *ControlClient) noteEvent(ev AsyncEvent) {
	c.queueProgress(ev)
	if c.OnEvent != nil {
		c.OnEvent(ev)
	} else if ev.Event != "WIFI_CONNECT_PROGRESS" && ev.Event != "UPGRADE_PROGRESS" {
		fmt.Fprintf(os.Stderr, "[drone] event %s: %s\n", ev.Event, string(ev.Data))
	}
}

// onData returns (finished, err). finished stops the wait. err nil means success.
// The op id is checked inside onData. Events that arrive inside Do are queued;
// this drains that queue first. onData for a queued event runs with mu held.
func (c *ControlClient) waitTerminal(ctx context.Context, eventName string, onData func(json.RawMessage) (bool, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return fmt.Errorf("control connection closed")
	}
	done, err := c.drainPending(eventName, onData)
	if done || err != nil {
		return err
	}
	conn := c.conn
	stopDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopDone)
		deadline := time.Unix(0, 1)
		_ = conn.SetReadDeadline(deadline)
		_ = conn.SetWriteDeadline(deadline)
	})
	defer func() {
		stopped := stop()
		if !stopped {
			<-stopDone
		}
		_ = conn.SetReadDeadline(time.Time{})
		_ = conn.SetWriteDeadline(time.Time{})
	}()

	for {
		if err := ctx.Err(); err != nil {
			c.fail(ctx)
			return err
		}
		frame, err := wire.ReadFrame(c.reader)
		if err != nil {
			if ctx.Err() != nil {
				c.fail(ctx)
				return ctx.Err()
			}
			return fmt.Errorf("read response: %w", err)
		}
		switch b := frame.Body.(type) {
		case *protocolv1.Frame_Event:
			ev := asyncFrom(b.Event)
			if c.OnEvent != nil {
				c.OnEvent(ev)
			}
			if ev.Event != eventName {
				c.queueProgress(ev)
				continue
			}
			finished, herr := onData(ev.Data)
			if finished || herr != nil {
				return herr
			}
			continue
		case *protocolv1.Frame_Response:
			/* A command reply during a wait is for some other reader. Keep the
			 * logic single-threaded: this client does not send during a wait,
			 * so a response here is stale and is skipped. */
			continue
		}
	}
}

func (c *ControlClient) drainPending(eventName string, onData func(json.RawMessage) (bool, error)) (bool, error) {
	kept := make([]AsyncEvent, 0, len(c.pending))
	var finished bool
	var err error
	for _, ev := range c.pending {
		if ev.Event != eventName {
			kept = append(kept, ev)
			continue
		}
		done, herr := onData(ev.Data)
		if herr != nil {
			err = herr
			finished = true
			continue
		}
		if done {
			finished = true
		}
	}
	c.pending = kept
	return finished, err
}
