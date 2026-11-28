//go:build integration
// +build integration

package drone

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func startMockDaemonForHotswap(t *testing.T) {
	t.Helper()
	bin := os.Getenv("PWN4CD_BIN")
	if bin == "" {
		bin = filepath.Join("..", "..", "daemon", "pwn4cd")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("pwn4cd binary required at %s: %v", bin, err)
	}
	cmd := exec.Command(bin, "--mock")
	cmd.Env = append(os.Environ(), "PWN4C_MOCK_OP_STEP_MS=100")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
}

func dialControlRetry(t *testing.T, target string) *ControlClient {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		client, err := ConnectControl(ctx, target)
		cancel()
		if err == nil {
			return client
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("connect: %v", lastErr)
	return nil
}

// TestDaemonHotswapReconnect drives an upgrade with target=daemon against a
// mock daemon, expects a hotswap terminal event, then drops the socket and
// verifies ReconnectingClient redials without a reboot.
func TestDaemonHotswapReconnect(t *testing.T) {
	if os.Getenv("PWN4C_REQUIRE_DAEMON") == "" {
		t.Skip("PWN4C_REQUIRE_DAEMON not set")
	}
	startMockDaemonForHotswap(t)

	target := "127.0.0.1"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client := dialControlRetry(t, target)

	st, err := client.GetStatus(ctx)
	if err != nil {
		client.Close()
		t.Fatalf("GetStatus: %v", err)
	}
	t.Logf("before hotswap: firmware=%s", st.FirmwareVersion)

	daemonBin := os.Getenv("PWN4CD_BIN")
	if daemonBin == "" {
		daemonBin = filepath.Join("..", "..", "daemon", "pwn4cd")
	}
	size, sha, err := ComputeImageMeta(daemonBin)
	if err != nil {
		client.Close()
		t.Fatalf("ComputeImageMeta: %v", err)
	}
	server, err := StartImageServer(daemonBin)
	if err != nil {
		client.Close()
		t.Fatalf("StartImageServer: %v", err)
	}
	defer server.Close()

	localIP, err := LocalIPFor(target)
	if err != nil {
		client.Close()
		t.Fatalf("LocalIPFor: %v", err)
	}
	imageURL := fmt.Sprintf("http://%s:%d/image", localIP, server.Port())

	op, err := client.Upgrade(ctx, imageURL, size, sha, "", "daemon")
	if err != nil {
		client.Close()
		t.Fatalf("Upgrade: %v", err)
	}

	sawHotswap := false
	err = client.WaitUpgrade(ctx, op.OpID, func(p UpgradeProgress) {
		if p.Hotswap {
			sawHotswap = true
		}
		t.Logf("progress: %s %d%%", p.State, p.ProgressPct)
	})
	if err != nil {
		client.Close()
		t.Fatalf("WaitUpgrade: %v", err)
	}
	if !sawHotswap {
		client.Close()
		t.Fatal("expected hotswap=true in terminal UpgradeProgress")
	}

	session := NewReconnecting(client, ReconnectConfig{Addr: target})
	defer session.Close()
	if err := client.Close(); err != nil {
		t.Fatalf("close stale client: %v", err)
	}

	reconnCtx, reconnCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer reconnCancel()
	if err := session.Ensure(reconnCtx); err != nil {
		t.Fatalf("reconnect after hotswap: %v", err)
	}
	if session.Current() == nil {
		t.Fatal("reconnect left no live client")
	}
	t.Log("reconnected successfully after daemon hot-swap")
}
