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

	"github.com/3lyly0/Pwn4C/internal/protocol/ndjson"
	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// ControlClient manages the TCP control connection with pwn4cd
type ControlClient struct {
	conn   net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
	msgSeq int

	// OnEvent, when set, receives unsolicited daemon events (e.g.
	// BUFFER_OVERFLOW). When nil they are logged to stderr.
	OnEvent func(AsyncEvent)
}

// AsyncEvent is an unsolicited newline-delimited JSON event pushed by the
// daemon on the control channel (identifiable by a non-empty "event" field
// and a null "id").
type AsyncEvent struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// CommandRequest represents an outgoing JSON command
type CommandRequest struct {
	ID      string                 `json:"id"`
	Command string                 `json:"command"`
	Params  map[string]interface{} `json:"params,omitempty"`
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

// Close closes the control connection
func (c *ControlClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// SendCommand sends a command and returns the JSON response.
// Tasks 3–6 call this. Task 7 deletes it.
func (c *ControlClient) SendCommand(cmd string, params map[string]interface{}) (*BaseResponse, error) {
	c.mu.Lock()
	c.msgSeq++
	id := fmt.Sprintf("cmd-%d", c.msgSeq)
	c.mu.Unlock()

	payload, err := json.Marshal(CommandRequest{ID: id, Command: cmd, Params: params})
	if err != nil {
		return nil, fmt.Errorf("marshal command: %w", err)
	}
	return c.roundTrip(context.Background(), id, payload)
}

// Do sends the proto request and waits for the matching reply.
// The command string comes from the oneof. id is assigned here.
func (c *ControlClient) Do(ctx context.Context, req *protocolv1.Request) (*BaseResponse, error) {
	command, params, err := protocolv1.CommandOf(req)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.msgSeq++
	id := fmt.Sprintf("cmd-%d", c.msgSeq)
	c.mu.Unlock()

	payload, err := ndjson.MarshalRequest(id, command, params)
	if err != nil {
		return nil, fmt.Errorf("marshal command: %w", err)
	}
	return c.roundTrip(ctx, id, payload)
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

	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		if ctx.Err() != nil {
			c.fail(ctx)
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("write command: %w", err)
	}

	// Read lines until the response matching id arrives. The daemon may
	// interleave unsolicited events (e.g. BUFFER_OVERFLOW) with command
	// replies; those must be consumed and skipped rather than mistaken for
	// the reply, which would desynchronize the stream by one message.
	for {
		line, err := c.reader.ReadBytes('\n')
		if err != nil {
			if ctx.Err() != nil {
				c.fail(ctx)
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("read response: %w", err)
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}

		var envelope struct {
			ID     json.RawMessage `json:"id"`
			Event  string          `json:"event"`
			Status string          `json:"status"`
		}
		if err := json.Unmarshal(line, &envelope); err != nil {
			return nil, fmt.Errorf("unmarshal response (%s): %w", string(line), err)
		}
		if envelope.Event != "" {
			var ev AsyncEvent
			if err := json.Unmarshal(line, &ev); err == nil {
				if c.OnEvent != nil {
					c.OnEvent(ev)
				} else {
					fmt.Fprintf(os.Stderr, "[drone] event %s: %s\n", ev.Event, string(ev.Data))
				}
			}
			continue
		}

		// Not a command response (no status): skip defensively.
		if envelope.Status == "" {
			continue
		}
		var resp BaseResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			return nil, fmt.Errorf("unmarshal response (%s): %w", string(line), err)
		}
		if resp.ID != id {
			// Stale reply for an earlier request; keep waiting for ours.
			continue
		}
		if err := ctx.Err(); err != nil {
			c.fail(ctx)
			return nil, err
		}
		return &resp, nil
	}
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
