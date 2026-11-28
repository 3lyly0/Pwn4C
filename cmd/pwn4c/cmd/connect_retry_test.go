package cmd

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

// jsonID extracts the value of the "id" field from one NDJSON request line.
func jsonID(line string) string {
	i := strings.Index(line, `"id":"`)
	if i < 0 {
		return ""
	}
	rest := line[i+6:]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func writeLine(c net.Conn, s string) {
	_, _ = c.Write([]byte(s + "\n"))
}

// TestAbortStationAttemptReconnectsAfterWaitTimeout reproduces the
// connect --retry failure mode: a WaitWifiConnect timeout closes the control
// socket, so the retry must re-dial and send WIFI_DISCONNECT before the next
// attempt instead of reusing the dead client.
func TestAbortStationAttemptReconnectsAfterWaitTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	disconnectID := make(chan string, 1)
	go func() {
		// First connection: accept WIFI_CONNECT, emit one non-terminal
		// progress event, then hold the socket until the client's wait
		// deadline closes it.
		c1, err := ln.Accept()
		if err != nil {
			return
		}
		r1 := bufio.NewReader(c1)
		line, _ := r1.ReadString('\n')
		id := jsonID(line)
		writeLine(c1, `{"id":"`+id+`","status":"ok","data":{"accepted":true,"op":"wifi_connect","op_id":7,"connecting":true,"ssid":"lab","share":true}}`)
		writeLine(c1, `{"id":null,"event":"WIFI_CONNECT_PROGRESS","data":{"op_id":7,"state":"applying","progress_pct":25,"ssid":"lab","share":true,"terminal":false,"ok":false,"error_code":"","message":""}}`)
		_, _ = c1.Read(make([]byte, 1))
		_ = c1.Close()

		// Second connection: the re-dial. It must carry WIFI_DISCONNECT,
		// then serve the GET_STATUS that proves the client is usable.
		c2, err := ln.Accept()
		if err != nil {
			return
		}
		defer c2.Close()
		r2 := bufio.NewReader(c2)
		line, _ = r2.ReadString('\n')
		disconnectID <- jsonID(line)
		writeLine(c2, `{"id":"`+jsonID(line)+`","status":"ok","data":{"connected":false}}`)

		line, _ = r2.ReadString('\n')
		writeLine(c2, `{"id":"`+jsonID(line)+`","status":"ok","data":{"state":"idle"}}`)
		_, _ = r2.ReadString('\n')
	}()

	client, err := drone.ConnectControl(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	op, err := client.WifiConnect(context.Background(), "lab", "", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer waitCancel()
	err = client.WaitWifiConnect(waitCtx, op.OpID, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait err = %v", err)
	}
	if !retryableWaitError(err) || !connectionLost(err) {
		t.Fatalf("deadline not classified as a lost, retryable connection")
	}

	recovered := abortStationAttempt(client, addr)
	if recovered == nil {
		t.Fatal("abortStationAttempt returned nil")
	}
	if recovered == client {
		t.Fatal("expected a re-dialed client after the wait timeout")
	}
	defer recovered.Close()

	select {
	case id := <-disconnectID:
		if id == "" {
			t.Fatal("WIFI_DISCONNECT had no id")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon never received WIFI_DISCONNECT on the re-dialed client")
	}

	if _, err := recovered.GetStatus(context.Background()); err != nil {
		t.Fatalf("status after recovery: %v", err)
	}
}
