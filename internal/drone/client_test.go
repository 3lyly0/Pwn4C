package drone

import (
	"bufio"
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

func bufioReader(conn net.Conn) *bufio.Reader { return bufio.NewReader(conn) }

func extractID(line []byte) string {
	m := regexp.MustCompile(`"id":"([^"]+)"`).FindSubmatch(line)
	if m == nil {
		return ""
	}
	return string(m[1])
}

func TestConnectControlHonorsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ConnectControl(ctx, "127.0.0.1:1")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ConnectControl err = %v, want canceled", err)
	}
}

func TestDoCancelUnblocksRead(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufioReader(conn)}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = client.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Do err = %v, want deadline exceeded", err)
	}
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("server did not accept")
	}

	_, err = client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err == nil {
		t.Fatal("Do after cancel succeeded; the connection should be closed")
	}
	if !strings.Contains(err.Error(), "control connection closed") {
		t.Fatalf("Do err = %v, want control connection closed", err)
	}
}

func TestDoSkipsEventThenMatchesID(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotEvent := make(chan AsyncEvent, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		id := extractID(buf[:n])
		_, _ = c.Write([]byte("{\"id\":null,\"event\":\"BUFFER_OVERFLOW\",\"data\":{\"dropped_frames\":3,\"buffer_size_bytes\":262144,\"channel\":6}}\n"))
		_, _ = c.Write([]byte("{\"id\":\"" + id + "\",\"status\":\"ok\",\"data\":{\"state\":\"idle\"}}\n"))
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufioReader(conn)}
	client.OnEvent = func(ev AsyncEvent) { gotEvent <- ev }
	defer client.Close()

	resp, err := client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != "ok" || resp.ID == "" {
		t.Fatalf("resp = %+v", resp)
	}
	select {
	case ev := <-gotEvent:
		if ev.Event != "BUFFER_OVERFLOW" {
			t.Fatalf("event = %s", ev.Event)
		}
	case <-time.After(time.Second):
		t.Fatal("event was not delivered")
	}
}

func TestDoReturnsMatchedReplyAfterCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		id := extractID(buf[:n])
		_, _ = c.Write([]byte("{\"id\":null,\"event\":\"BUFFER_OVERFLOW\",\"data\":{\"dropped_frames\":3,\"buffer_size_bytes\":262144,\"channel\":6}}\n"))
		_, _ = c.Write([]byte("{\"id\":\"" + id + "\",\"status\":\"ok\",\"data\":{\"state\":\"idle\"}}\n"))

		n, _ = c.Read(buf)
		id2 := extractID(buf[:n])
		_, _ = c.Write([]byte("{\"id\":\"" + id2 + "\",\"status\":\"ok\",\"data\":{\"state\":\"idle\"}}\n"))
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufioReader(conn)}
	client.OnEvent = func(ev AsyncEvent) { cancel() }
	defer client.Close()

	resp, err := client.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err != nil {
		t.Fatalf("Do after cancel-on-event: %v", err)
	}
	if resp.Status != "ok" || resp.ID == "" {
		t.Fatalf("resp = %+v", resp)
	}

	resp, err = client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err != nil {
		t.Fatalf("second Do: %v", err)
	}
	if resp.Status != "ok" {
		t.Fatalf("second resp = %+v", resp)
	}
}
