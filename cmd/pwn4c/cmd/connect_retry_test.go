package cmd

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"github.com/3lyly0/Pwn4C/internal/protocol/wire"
)

func readRequest(t *testing.T, c net.Conn) *protocolv1.Request {
	t.Helper()
	frame, err := wire.ReadFrame(c)
	if err != nil {
		t.Errorf("read request: %v", err)
		return nil
	}
	req := frame.GetRequest()
	if req == nil {
		t.Errorf("frame is not a request: %v", frame)
	}
	return req
}

func writeResponse(t *testing.T, c net.Conn, resp *protocolv1.Response) {
	t.Helper()
	if err := wire.WriteFrame(c, &protocolv1.Frame{
		Body: &protocolv1.Frame_Response{Response: resp},
	}); err != nil {
		t.Errorf("write response: %v", err)
	}
}

func writeEvent(t *testing.T, c net.Conn, ev *protocolv1.Event) {
	t.Helper()
	if err := wire.WriteFrame(c, &protocolv1.Frame{
		Body: &protocolv1.Frame_Event{Event: ev},
	}); err != nil {
		t.Errorf("write event: %v", err)
	}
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
		req := readRequest(t, c1)
		if req == nil {
			_ = c1.Close()
			return
		}
		writeResponse(t, c1, &protocolv1.Response{
			Id: req.GetId(), Status: protocolv1.Status_STATUS_OK,
			Data: &protocolv1.Response_WifiConnect{WifiConnect: &protocolv1.WifiConnectData{
				Accepted: true, Op: "wifi_connect", OpId: 7,
				Connecting: true, Ssid: "lab", Share: true,
			}},
		})
		writeEvent(t, c1, &protocolv1.Event{
			Event: "WIFI_CONNECT_PROGRESS",
			Data: &protocolv1.Event_WifiConnectProgress{WifiConnectProgress: &protocolv1.WifiConnectProgress{
				OpId: 7, State: "applying", ProgressPct: 25, Ssid: "lab", Share: true,
			}},
		})
		_, _ = c1.Read(make([]byte, 1))
		_ = c1.Close()

		// Second connection: the re-dial. It must carry WIFI_DISCONNECT,
		// then serve the GET_STATUS that proves the client is usable.
		c2, err := ln.Accept()
		if err != nil {
			return
		}
		defer c2.Close()
		req = readRequest(t, c2)
		if req == nil {
			return
		}
		disconnectID <- req.GetId()
		writeResponse(t, c2, &protocolv1.Response{
			Id: req.GetId(), Status: protocolv1.Status_STATUS_OK,
			Data: &protocolv1.Response_WifiDisconnect{WifiDisconnect: &protocolv1.WifiDisconnectData{
				Connected: false,
			}},
		})

		req = readRequest(t, c2)
		if req == nil {
			return
		}
		writeResponse(t, c2, &protocolv1.Response{
			Id: req.GetId(), Status: protocolv1.Status_STATUS_OK,
			Data: &protocolv1.Response_StatusData{StatusData: &protocolv1.StatusData{
				State: "idle",
			}},
		})
		_, _ = c2.Read(make([]byte, 1))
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
