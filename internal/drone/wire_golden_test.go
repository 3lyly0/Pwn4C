package drone

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

func TestWireGolden(t *testing.T) {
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
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	var client *ControlClient
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		attempt, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		client, err = ConnectControl(attempt, "127.0.0.1")
		cancel()
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	stResp, err := client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err != nil {
		t.Fatalf("GET_STATUS: %v", err)
	}
	assertKeys(t, stResp.Data, []string{
		"state", "channel", "ap_channel", "sta_channel", "ap_iface", "sta_iface",
		"mac", "tx_power_dbm", "monitor_active", "monitor_persist", "monitor_ttl_sec",
		"tx_queue_depth", "tx_queue_max", "uptime_seconds", "cpu_temp_celsius",
		"free_ram_bytes", "firmware_version", "drone_id", "rx_frames", "tx_frames",
		"inject_frames", "inject_requested", "inject_dropped", "ring_overruns",
		"inject_failures", "kernel_drops", "iface_recoveries", "fw_tree_hash",
	})
	var st StatusData
	if err := json.Unmarshal(stResp.Data, &st); err != nil {
		t.Fatalf("status unmarshal: %v", err)
	}
	if st.State != "idle" || st.MonitorActive || st.MonitorPersist || st.TxQueueMax != 256 {
		t.Fatalf("idle status = %+v", st)
	}

	ht := "HT20"
	ch := int32(6)
	monResp, err := client.Do(context.Background(), &protocolv1.Request{
		Params: &protocolv1.Request_StartMonitor{StartMonitor: &protocolv1.StartMonitorParams{
			Channel: &ch,
			HtMode:  &ht,
		}},
	})
	if err != nil {
		t.Fatalf("START_MONITOR: %v", err)
	}
	assertKeys(t, monResp.Data, []string{
		"monitor_active", "channel", "stream_target", "persist", "ttl_sec",
	})
	var mon struct {
		MonitorActive bool   `json:"monitor_active"`
		Channel       int    `json:"channel"`
		StreamTarget  string `json:"stream_target"`
		Persist       bool   `json:"persist"`
		TTLSec        int    `json:"ttl_sec"`
	}
	if err := json.Unmarshal(monResp.Data, &mon); err != nil {
		t.Fatalf("monitor unmarshal: %v", err)
	}
	if !mon.MonitorActive || mon.Channel != 6 || mon.Persist || mon.TTLSec != 0 {
		t.Fatalf("monitor data = %+v", mon)
	}
	if _, _, err := net.SplitHostPort(mon.StreamTarget); err != nil {
		t.Fatalf("stream_target %q: %v", mon.StreamTarget, err)
	}

	var hs *HandshakesData
	ready := false
	for i := 0; i < 20; i++ {
		var err error
		hs, err = client.GetHandshakes(context.Background(), 0, false)
		if err != nil {
			t.Fatalf("GET_HANDSHAKES: %v", err)
		}
		if hs.Count >= 1 {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("no handshakes")
	}
	if hs.Count != 2 || hs.Tracked != 2 || hs.Truncated || len(hs.Handshakes) != 2 {
		t.Fatalf("harvest envelope = %+v", hs)
	}
	var pmkid, eapol *Handshake
	for i := range hs.Handshakes {
		h := &hs.Handshakes[i]
		if h.PMKID != "" && pmkid == nil {
			pmkid = h
		}
		if h.PMKID == "" && eapol == nil {
			eapol = h
		}
	}
	if pmkid == nil || eapol == nil {
		t.Fatalf("missing units: %+v", hs.Handshakes)
	}
	if pmkid.BSSID != "02:00:00:DE:AD:01" || pmkid.SSID != "mock-lab" ||
		pmkid.SSIDHex != "6d6f636b2d6c6162" || len(pmkid.PMKID) != 32 {
		t.Fatalf("pmkid unit = %+v", *pmkid)
	}
	if eapol.STA != "02:00:00:BE:EF:03" || eapol.MessagePair != 0 ||
		len(eapol.ANonce) != 64 || len(eapol.MIC) != 32 ||
		eapol.EAPOLLen != 99 || len(eapol.EAPOL) != 198 {
		t.Fatalf("eapol unit = %+v", *eapol)
	}
}

func assertKeys(t *testing.T, raw json.RawMessage, want []string) {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("object: %v", err)
	}
	if len(obj) != len(want) {
		t.Fatalf("key count = %d, want %d (%v)", len(obj), len(want), keysOf(obj))
	}
	for _, k := range want {
		if _, ok := obj[k]; !ok {
			t.Fatalf("missing key %q in %v", k, keysOf(obj))
		}
	}
}

func keysOf(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
