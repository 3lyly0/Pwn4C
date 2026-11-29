package drone

import (
	"bytes"
	"net"
	"testing"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"github.com/3lyly0/Pwn4C/internal/protocol/wire"
)

// writeFrame writes one Wire v2 frame to a test server's connection.
func writeFrame(t *testing.T, c net.Conn, frame *protocolv1.Frame) {
	t.Helper()
	if err := wire.WriteFrame(c, frame); err != nil {
		t.Errorf("write frame: %v", err)
	}
}

func writeFrames(t *testing.T, c net.Conn, frames ...*protocolv1.Frame) {
	t.Helper()
	var buf bytes.Buffer
	for _, frame := range frames {
		if err := wire.WriteFrame(&buf, frame); err != nil {
			t.Errorf("write frame: %v", err)
			return
		}
	}
	if _, err := c.Write(buf.Bytes()); err != nil {
		t.Errorf("write frames: %v", err)
	}
}

// readRequestID reads one Wire v2 request frame and returns its id. It is safe
// to call from a test server goroutine because it reports errors with Errorf.
func readRequestID(t *testing.T, c net.Conn) string {
	t.Helper()
	frame, err := wire.ReadFrame(c)
	if err != nil {
		t.Errorf("read request: %v", err)
		return ""
	}
	req := frame.GetRequest()
	if req == nil {
		t.Errorf("frame is not a request: %v", frame)
		return ""
	}
	return req.GetId()
}
