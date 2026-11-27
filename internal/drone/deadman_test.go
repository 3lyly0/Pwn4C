package drone

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func startIdleDaemon(t *testing.T) *exec.Cmd {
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
	cmd := exec.Command(bin, "--mock", "--idle-timeout", "2")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return cmd
}

func dialControl(t *testing.T) *ControlClient {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var client *ControlClient
	var err error
	for time.Now().Before(deadline) {
		attempt, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		client, err = ConnectControl(attempt, "127.0.0.1")
		cancel()
		if err == nil {
			return client
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("connect: %v", err)
	return nil
}

func drainStream(t *testing.T, udp *net.UDPConn, d time.Duration) int {
	t.Helper()
	_ = udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	end := time.Now().Add(d)
	n := 0
	buf := make([]byte, 65535)
	for time.Now().Before(end) {
		_, _, err := udp.ReadFromUDP(buf)
		if err == nil {
			n++
			continue
		}
		_ = udp.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	}
	if n < 2 {
		t.Fatalf("stream never started (%d datagrams)", n)
	}
	return n
}

func TestDeadmanPersistVsIdle(t *testing.T) {
	t.Run("StreamDoesNotRefresh", func(t *testing.T) {
		startIdleDaemon(t)
		udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: 5555})
		if err != nil {
			t.Fatalf("bind stream: %v", err)
		}
		defer udp.Close()
		client := dialControl(t)
		if _, err := client.SendCommand("START_MONITOR", map[string]interface{}{"channel": 6}); err != nil {
			t.Fatalf("start: %v", err)
		}
		drainStream(t, udp, 4*time.Second)
		if _, err := client.GetStatus(context.Background()); err == nil {
			t.Fatal("GET_STATUS succeeded after 4s with no control traffic")
		}
		_ = client.Close()
		again := dialControl(t)
		defer again.Close()
		st, err := again.GetStatus(context.Background())
		if err != nil {
			t.Fatalf("reconnect status: %v", err)
		}
		if st.State != "idle" || st.MonitorActive {
			t.Fatalf("status after idle = %+v, want idle", st)
		}
	})

	t.Run("PersistTTLKeepsMonitor", func(t *testing.T) {
		startIdleDaemon(t)
		udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: 5555})
		if err != nil {
			t.Fatalf("bind stream: %v", err)
		}
		defer udp.Close()
		client := dialControl(t)
		if _, err := client.SendCommand("START_MONITOR", map[string]interface{}{
			"channel": 6, "persist": true, "ttl_sec": 30,
		}); err != nil {
			t.Fatalf("start: %v", err)
		}
		drainStream(t, udp, 4*time.Second)
		if _, err := client.GetStatus(context.Background()); err == nil {
			t.Fatal("original client still accepted a command")
		}
		_ = client.Close()
		again := dialControl(t)
		defer again.Close()
		st, err := again.GetStatus(context.Background())
		if err != nil {
			t.Fatalf("reconnect status: %v", err)
		}
		if !st.MonitorActive || !st.MonitorPersist || st.MonitorTTLSec != 30 || st.State != "monitor" {
			t.Fatalf("persisted status = %+v", st)
		}
	})

	t.Run("PersistWithoutTTLTearsDown", func(t *testing.T) {
		startIdleDaemon(t)
		udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: 5555})
		if err != nil {
			t.Fatalf("bind stream: %v", err)
		}
		defer udp.Close()
		client := dialControl(t)
		if _, err := client.SendCommand("START_MONITOR", map[string]interface{}{
			"channel": 6, "persist": true, "ttl_sec": 0,
		}); err != nil {
			t.Fatalf("start: %v", err)
		}
		drainStream(t, udp, 4*time.Second)
		if _, err := client.GetStatus(context.Background()); err == nil {
			t.Fatal("original client still accepted a command")
		}
		_ = client.Close()
		again := dialControl(t)
		defer again.Close()
		st, err := again.GetStatus(context.Background())
		if err != nil {
			t.Fatalf("reconnect status: %v", err)
		}
		if st.MonitorActive || st.State != "idle" {
			t.Fatalf("persist without ttl = %+v, want idle", st)
		}
	})
}
