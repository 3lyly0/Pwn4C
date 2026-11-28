package drone

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"github.com/3lyly0/Pwn4C/internal/protocol/wire"
)

func readReq(t *testing.T, c net.Conn) (id string, req *protocolv1.Request) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	frame, err := wire.ReadFrame(c)
	if err != nil {
		t.Fatalf("read request: %v", err)
	}
	req = frame.GetRequest()
	if req == nil {
		t.Fatalf("frame is not a request: %v", frame)
	}
	return req.GetId(), req
}

func wifiConnectReply(id, ssid string, opID int32, share bool) *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
		Id: id, Status: protocolv1.Status_STATUS_OK,
		Data: &protocolv1.Response_WifiConnect{WifiConnect: &protocolv1.WifiConnectData{
			Accepted: true, Op: "wifi_connect", OpId: opID,
			Connecting: true, Ssid: ssid, Share: share,
		}},
	}}}
}

func wifiProgress(opID int32, state string, pct int32, ssid string, share, terminal, ok bool, code, msg string) *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Event{Event: &protocolv1.Event{
		Event: "WIFI_CONNECT_PROGRESS",
		Data: &protocolv1.Event_WifiConnectProgress{WifiConnectProgress: &protocolv1.WifiConnectProgress{
			OpId: opID, State: state, ProgressPct: pct, Ssid: ssid, Share: share,
			Terminal: terminal, Ok: ok, ErrorCode: code, Message: msg,
		}},
	}}}
}

func upgradeReply(id string, opID int32) *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
		Id: id, Status: protocolv1.Status_STATUS_OK,
		Data: &protocolv1.Response_Upgrade{Upgrade: &protocolv1.UpgradeData{
			Accepted: true, Op: "upgrade", OpId: opID,
			Message: "upgrade accepted", Rebooting: false,
		}},
	}}}
}

func upgradeProgress(opID int32, state string, pct, done, total int32, terminal, ok, rebooting bool) *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Event{Event: &protocolv1.Event{
		Event: "UPGRADE_PROGRESS",
		Data: &protocolv1.Event_UpgradeProgress{UpgradeProgress: &protocolv1.UpgradeProgress{
			OpId: opID, State: state, ProgressPct: pct, BytesDone: done,
			BytesTotal: total, Terminal: terminal, Ok: ok, Rebooting: rebooting,
		}},
	}}}
}

func TestWaitWifiConnectProgressAndTerminal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, wifiConnectReply(id, "lab", 7, true))
		writeFrame(t, c, wifiProgress(7, "applying", 25, "lab", true, false, false, "", ""))
		writeFrame(t, c, wifiProgress(7, "connected", 100, "lab", true, true, true, "", ""))
		id2, _ := readReq(t, c)
		writeFrame(t, c, idleResponse(id2))
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()

	op, err := client.WifiConnect(context.Background(), "lab", "", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if !op.Accepted || op.OpID != 7 || op.Op != "wifi_connect" {
		t.Fatalf("op = %+v", op)
	}
	var states []string
	err = client.WaitWifiConnect(context.Background(), op.OpID, func(p WifiConnectProgress) {
		states = append(states, p.State)
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(states, ",") != "applying,connected" {
		t.Fatalf("states = %v", states)
	}
	resp, err := client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err != nil || resp.Status != "ok" {
		t.Fatalf("status after wait: %v %+v", err, resp)
	}
}

func TestWaitWifiConnectTerminalErrorKeepsSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, wifiConnectReply(id, "mock-fail", 3, false))
		writeFrame(t, c, wifiProgress(3, "failed", 50, "mock-fail", false, true, false,
			"INTERFACE_ERROR", "station profile was not applied"))
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	op, err := client.WifiConnect(context.Background(), "mock-fail", "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	err = client.WaitWifiConnect(context.Background(), op.OpID, nil)
	if err == nil || !strings.Contains(err.Error(), "INTERFACE_ERROR") {
		t.Fatalf("err = %v", err)
	}
}

func TestWaitWifiConnectCancelClosesSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, wifiConnectReply(id, "lab", 1, true))
		writeFrame(t, c, wifiProgress(1, "applying", 25, "lab", true, false, false, "", ""))
		// Hold the socket open until the cancelled wait closes it.
		_, _ = c.Read(make([]byte, 1))
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	op, err := client.WifiConnect(context.Background(), "lab", "", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	err = client.WaitWifiConnect(ctx, op.OpID, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	_, err = client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err == nil || !strings.Contains(err.Error(), "control connection closed") {
		t.Fatalf("Do after cancel = %v", err)
	}
}

func TestWifiConnectRejectsLegacyReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
			Id: id, Status: protocolv1.Status_STATUS_OK,
			Data: &protocolv1.Response_WifiConnect{WifiConnect: &protocolv1.WifiConnectData{
				Connecting: true, Ssid: "lab", Share: true,
			}},
		}}})
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	_, err = client.WifiConnect(context.Background(), "lab", "", "", "", true)
	if err == nil || !strings.Contains(err.Error(), "did not accept") {
		t.Fatalf("err = %v", err)
	}
}

func startMockDaemon(t *testing.T) {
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
	cmd.Env = append(os.Environ(), "PWN4C_MOCK_OP_STEP_MS=200")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
}

func TestMockWifiConnectAllowsStatusThenCompletes(t *testing.T) {
	startMockDaemon(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var client *ControlClient
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		client, err = ConnectControl(ctx, "127.0.0.1")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	t0 := time.Now()
	op, err := client.WifiConnect(ctx, "mock-uplink", "12345678", "", "psk2", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetStatus(ctx); err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatalf("GET_STATUS during connect took %s", time.Since(t0))
	}
	_, err = client.WifiConnect(ctx, "other", "12345678", "", "", true)
	if err == nil || !strings.Contains(err.Error(), "ALREADY_RUNNING") {
		t.Fatalf("second connect = %v", err)
	}
	var sawApplying bool
	err = client.WaitWifiConnect(ctx, op.OpID, func(p WifiConnectProgress) {
		if p.OpID != op.OpID {
			t.Errorf("progress op %d", p.OpID)
		}
		if p.State == "applying" {
			sawApplying = true
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawApplying {
		t.Fatal("no applying event")
	}

	op, err = client.WifiConnect(ctx, "mock-fail", "12345678", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	err = client.WaitWifiConnect(ctx, op.OpID, nil)
	if err == nil || !strings.Contains(err.Error(), "INTERFACE_ERROR") {
		t.Fatalf("fail path = %v", err)
	}
}

func TestWaitUpgradeProgressAndTerminal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, upgradeReply(id, 4))
		writeFrame(t, c, upgradeProgress(4, "downloading", 25, 131072, 524288, false, false, false))
		writeFrame(t, c, upgradeProgress(4, "rebooting", 100, 524288, 524288, true, true, true))
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	sum := strings.Repeat("ab", 32)
	op, err := client.Upgrade(context.Background(), "http://127.0.0.1/mock.bin", 524288, sum, "", "")
	if err != nil || op.OpID != 4 || op.Rebooting {
		t.Fatalf("op=%+v err=%v", op, err)
	}
	var pct []int32
	err = client.WaitUpgrade(context.Background(), op.OpID, func(p UpgradeProgress) {
		pct = append(pct, p.ProgressPct)
		if p.Terminal && !p.Rebooting {
			t.Errorf("terminal rebooting = false")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pct) != 2 || pct[0] != 25 || pct[1] != 100 {
		t.Fatalf("pct = %v", pct)
	}
}

func TestWaitUpgradeCancelClosesSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, upgradeReply(id, 9))
		writeFrame(t, c, upgradeProgress(9, "downloading", 10, 1, 524288, false, false, false))
		// Hold the socket open until the cancelled wait closes it.
		_, _ = c.Read(make([]byte, 1))
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	op, err := client.Upgrade(context.Background(), "http://127.0.0.1/mock.bin", 524288, strings.Repeat("ab", 32), "", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	err = client.WaitUpgrade(ctx, op.OpID, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	_, err = client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err == nil || !strings.Contains(err.Error(), "control connection closed") {
		t.Fatalf("Do after cancel = %v", err)
	}
}

func TestMockUpgradeAllowsStatusThenCompletes(t *testing.T) {
	startMockDaemon(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var client *ControlClient
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		client, err = ConnectControl(ctx, "127.0.0.1")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sum := strings.Repeat("ab", 32)
	t0 := time.Now()
	op, err := client.Upgrade(ctx, "http://127.0.0.1/mock.bin", 524288, sum, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if op.Rebooting {
		t.Fatal("accepted reply already rebooting")
	}
	if _, err := client.GetStatus(ctx); err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatalf("GET_STATUS during upgrade took %s", time.Since(t0))
	}
	var sawDownload bool
	if err := client.WaitUpgrade(ctx, op.OpID, func(p UpgradeProgress) {
		if p.State == "downloading" {
			sawDownload = true
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !sawDownload {
		t.Fatal("no downloading event")
	}
	op, err = client.Upgrade(ctx, "http://127.0.0.1/fail.bin", 524288, sum, "", "")
	if err != nil {
		t.Fatal(err)
	}
	err = client.WaitUpgrade(ctx, op.OpID, nil)
	if err == nil || !strings.Contains(err.Error(), "UPGRADE_DOWNLOAD_FAILED") {
		t.Fatalf("fail path = %v", err)
	}
}
