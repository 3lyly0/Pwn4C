package drone

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

func TestGetCriticalFramesSkipsEvent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotAck := make(chan *protocolv1.Request, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, &protocolv1.Frame{Body: &protocolv1.Frame_Event{Event: &protocolv1.Event{
			Event: "CRITICAL_FRAME",
			Data: &protocolv1.Event_CriticalFrame{CriticalFrame: &protocolv1.CriticalFrameEvent{
				Seq: 1, Kind: "pmkid", Channel: 6, FrameLen: 4,
				FrameHex: "aabbccdd", Dropped: 0,
			}},
		}}})
		writeFrame(t, c, &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
			Id: id, Status: protocolv1.Status_STATUS_OK,
			Data: &protocolv1.Response_CriticalFrames{CriticalFrames: &protocolv1.CriticalFramesData{
				Pending: 1, Dropped: 0, Returned: 1,
				Frames: []*protocolv1.CriticalFrame{{
					Seq: 1, Kind: "pmkid", Channel: 6, FrameLen: 4, FrameHex: "aabbccdd",
				}},
			}},
		}}})
		id2, req := readReq(t, c)
		gotAck <- req
		writeFrame(t, c, &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
			Id: id2, Status: protocolv1.Status_STATUS_OK,
			Data: &protocolv1.Response_AckCriticalFrames{AckCriticalFrames: &protocolv1.AckCriticalFramesData{
				AckedThrough: 1, Pending: 0, Dropped: 0,
			}},
		}}})
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	var saw bool
	client.OnEvent = func(ev AsyncEvent) {
		if ev.Event == "CRITICAL_FRAME" {
			saw = true
		}
	}
	page, err := client.GetCriticalFrames(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if !saw {
		t.Fatal("event was not delivered")
	}
	if page.Pending != 1 || page.Returned != 1 || len(page.Frames) != 1 {
		t.Fatalf("page = %+v", page)
	}
	if page.Frames[0].Seq != 1 || page.Frames[0].Kind != "pmkid" || page.Frames[0].FrameHex != "aabbccdd" {
		t.Fatalf("frame = %+v", page.Frames[0])
	}
	ack, err := client.AckCriticalFrames(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if ack.AckedThrough != 1 || ack.Pending != 0 {
		t.Fatalf("ack = %+v", ack)
	}
	req := <-gotAck
	if req.GetAckCriticalFrames() == nil || req.GetAckCriticalFrames().GetThroughSeq() != 1 {
		t.Fatalf("ack request = %v", req)
	}
}

func startCriticalDaemon(t *testing.T, dropUDP bool) {
	t.Helper()
	bin := os.Getenv("PWN4CD_BIN")
	if bin == "" {
		bin = filepath.Join("..", "..", "daemon", "pwn4cd")
	}
	if _, err := os.Stat(bin); err != nil {
		if os.Getenv("PWN4C_REQUIRE_DAEMON") == "1" {
			t.Fatalf("pwn4cd binary required at %s: %v", bin, err)
		}
		t.Skip("pwn4cd not built")
	}
	cmd := exec.Command(bin, "--mock")
	cmd.Env = append(os.Environ(), "PWN4C_MOCK_OP_STEP_MS=0")
	if dropUDP {
		cmd.Env = append(cmd.Env, "PWN4C_MOCK_UDP_DROP=1")
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
}

func dialDaemon(t *testing.T) *ControlClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var client *ControlClient
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		client, err = ConnectControl(ctx, "127.0.0.1")
		if err == nil {
			return client
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(err)
	return nil
}

func waitCritical(t *testing.T, client *ControlClient, n uint32) *CriticalFramesData {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(2 * time.Second)
	var page *CriticalFramesData
	var err error
	for time.Now().Before(deadline) {
		page, err = client.GetCriticalFrames(ctx, 4)
		if err != nil {
			t.Fatal(err)
		}
		if page.Pending >= n {
			return page
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pending = %d, want >= %d", page.Pending, n)
	return page
}

func TestMockCriticalFramesSurviveUDPDrop(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: DefaultStreamPort})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	startCriticalDaemon(t, true)
	client := dialDaemon(t)
	defer client.Close()
	if err := client.StartMonitor(context.Background(), 6); err != nil {
		t.Fatal(err)
	}
	page := waitCritical(t, client, 4)
	if page.Dropped != 0 || page.Returned != 4 {
		t.Fatalf("page = %+v", page)
	}
	if page.Frames[0].Kind != "pmkid" || page.Frames[0].FrameLen != 161 {
		t.Fatalf("first = %+v", page.Frames[0])
	}
	kinds := []string{page.Frames[1].Kind, page.Frames[2].Kind, page.Frames[3].Kind}
	for _, k := range kinds {
		if k != "eapol" {
			t.Fatalf("kinds = %v", kinds)
		}
	}
	buf := make([]byte, 2048)
	/* Arm the deadline only after the critical frames are in. Datagrams that
	 * arrived during the wait are still queued; a deadline set at the start
	 * of the test would already have expired and hide a drop-switch failure. */
	_ = udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := udp.ReadFrom(buf); err == nil {
		t.Fatal("UDP delivered a datagram while PWN4C_MOCK_UDP_DROP=1")
	}
	units, err := client.GetAllHandshakes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != 2 {
		t.Fatalf("handshakes = %d", len(units))
	}
	ack, err := client.AckCriticalFrames(context.Background(), page.Frames[3].Seq)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Pending != 0 {
		t.Fatalf("ack pending = %d", ack.Pending)
	}
}

func TestMockCriticalFramesPersistAcrossDisconnect(t *testing.T) {
	startCriticalDaemon(t, false)
	client := dialDaemon(t)
	if err := client.StartMonitorOpts(context.Background(), 6, true, 30); err != nil {
		t.Fatal(err)
	}
	page := waitCritical(t, client, 4)
	first := page.Frames[0].Seq
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	client = dialDaemon(t)
	defer client.Close()
	st, err := client.GetStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.MonitorActive || !st.MonitorPersist {
		t.Fatalf("status = %+v", st)
	}
	page = waitCritical(t, client, 4)
	if page.Frames[0].Seq != first || page.Frames[0].Kind != "pmkid" {
		t.Fatalf("after reconnect = %+v", page.Frames[0])
	}
	ack, err := client.AckCriticalFrames(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Pending != 0 || ack.AckedThrough != 4 {
		t.Fatalf("ack = %+v", ack)
	}
}
