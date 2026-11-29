package ndjson

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func i32(v int32) *int32   { return &v }
func str(v string) *string { return &v }
func boolean(v bool) *bool { return &v }

func TestOptionalFieldsArePointers(t *testing.T) {
	var _ *bool = (&protocolv1.WifiConnectParams{}).Share
	var _ *int32 = (&protocolv1.SetChannelParams{}).Channel
	var _ *uint64 = (&protocolv1.StatusData{}).InjectFrames
}

func TestMarshalWifiConnect(t *testing.T) {
	raw, err := MarshalParams(&protocolv1.WifiConnectParams{
		Ssid:  str("TestNet"),
		Share: boolean(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); got != `{"share":true,"ssid":"TestNet"}` {
		t.Fatalf("params = %s", got)
	}

	raw, err = MarshalParams(&protocolv1.WifiConnectParams{
		Ssid:       str("TestNet"),
		Share:      boolean(false),
		Psk:        str("p@ssw0rd!"),
		Bssid:      str("aa:bb:cc:dd:ee:ff"),
		Encryption: str("sae-mixed"),
		Mac:        str("02:11:22:33:44:55"),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bssid":"aa:bb:cc:dd:ee:ff","encryption":"sae-mixed","mac":"02:11:22:33:44:55","psk":"p@ssw0rd!","share":false,"ssid":"TestNet"}`
	if string(raw) != want {
		t.Fatalf("params = %s", raw)
	}

	raw, err = MarshalParams(&protocolv1.WifiConnectParams{
		Ssid:  str("a<b&c>"),
		Share: boolean(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"ssid":"a<b&c>"`)) {
		t.Fatalf("protojson escaped a reserved char: %s", raw)
	}
}

func TestMarshalOmitsEmptyAndKeepsZero(t *testing.T) {
	raw, err := MarshalParams(&protocolv1.GetStatusParams{})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{}` {
		t.Fatalf("empty = %s", raw)
	}
	line, err := MarshalRequest("cmd-1", "GET_STATUS", &protocolv1.GetStatusParams{})
	if err != nil {
		t.Fatal(err)
	}
	if string(line) != `{"id":"cmd-1","command":"GET_STATUS"}` {
		t.Fatalf("envelope = %s", line)
	}

	raw, err = MarshalParams(&protocolv1.SetFilterParams{MgmtOnly: boolean(false)})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"mgmt_only":false}` {
		t.Fatalf("filter = %s", raw)
	}

	raw, err = MarshalParams(&protocolv1.HopStartParams{
		Channels: []int32{1, 6, 11},
		DwellMs:  i32(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"channels":[1,6,11],"dwell_ms":0}` {
		t.Fatalf("hop = %s", raw)
	}

	raw, err = MarshalParams(&protocolv1.SendInjectionParams{
		FrameHex:   str("aabb"),
		Count:      i32(1),
		IntervalMs: i32(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"count":1,"frame_hex":"aabb","interval_ms":0}` {
		t.Fatalf("inject = %s", raw)
	}

	raw, err = MarshalParams(&protocolv1.UpgradeParams{
		Url:    str("http://127.0.0.1/img"),
		Size:   i32(1048576),
		Sha256: str("ab"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"sha256":"ab","size":1048576,"url":"http://127.0.0.1/img"}` {
		t.Fatalf("upgrade = %s", raw)
	}
}

func TestStatusFieldNames(t *testing.T) {
	md := (&protocolv1.StatusData{}).ProtoReflect().Descriptor()
	got := map[string]bool{}
	for i := 0; i < md.Fields().Len(); i++ {
		got[string(md.Fields().Get(i).Name())] = true
	}
	want := []string{
		"state", "channel", "ap_channel", "sta_channel", "ap_iface", "sta_iface",
		"mac", "tx_power_dbm", "monitor_active", "monitor_persist", "monitor_ttl_sec",
		"tx_queue_depth", "tx_queue_max", "uptime_seconds", "cpu_temp_celsius",
		"free_ram_bytes", "firmware_version", "drone_id", "rx_frames", "tx_frames",
		"inject_frames", "inject_requested", "inject_dropped", "ring_overruns",
		"inject_failures", "kernel_drops", "iface_recoveries", "fw_tree_hash",
	}
	if len(got) != len(want) {
		t.Fatalf("field count = %d, want %d", len(got), len(want))
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("missing proto field %s", name)
		}
	}
}

func TestEveryDaemonCommandIsInTheSchema(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "daemon", "control", "dispatch.c"))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, m := range regexp.MustCompile(`pwn4c_v1_Request_([a-z0-9_]+)_tag`).FindAllSubmatch(src, -1) {
		found[string(m[1])] = true
	}
	if len(found) != len(schemaCommands) {
		t.Fatalf("dispatch has %d commands, schema table has %d", len(found), len(schemaCommands))
	}
	for _, c := range schemaCommands {
		tag := strings.ToLower(c.name)
		if !found[tag] {
			t.Fatalf("schema command %s has no dispatch arm (pwn4c_v1_Request_%s_tag)", c.name, tag)
		}
		got, params, err := protocolv1.CommandOf(c.req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.name {
			t.Fatalf("CommandOf = %s, want %s", got, c.name)
		}
		if params == nil {
			t.Fatalf("%s params message is nil", c.name)
		}
	}
	for _, c := range schemaCommands {
		req, err := protocolv1.RequestFor(c.name, []byte("{}"), "id")
		if err != nil {
			t.Fatalf("%s: RequestFor: %v", c.name, err)
		}
		name, err := protocolv1.CommandName(req)
		if err != nil || name != c.name {
			t.Fatalf("%s: CommandName = %s, %v", c.name, name, err)
		}
	}
	mainSrc, err := os.ReadFile(filepath.Join("..", "..", "..", "daemon", "main.c"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(mainSrc, []byte("ctrl_event_buffer_overflow")) {
		t.Fatal("daemon/main.c no longer emits BUFFER_OVERFLOW")
	}
	flushSrc, ferr := os.ReadFile(filepath.Join("..", "..", "..", "daemon", "critical", "flush.c"))
	if ferr != nil {
		t.Fatal(ferr)
	}
	if !bytes.Contains(flushSrc, []byte("ctrl_event_critical")) {
		t.Fatal("flush.c does not emit CRITICAL_FRAME")
	}
	ev := &protocolv1.Event{}
	if ev.ProtoReflect().Descriptor().Oneofs().Len() != 1 {
		t.Fatal("Event needs a data oneof")
	}
}

// schemaCommands is the wire checklist. Keep it aligned with CommandOf.
var schemaCommands = []struct {
	name string
	req  *protocolv1.Request
}{
	{"GET_CHALLENGE", &protocolv1.Request{Params: &protocolv1.Request_GetChallenge{GetChallenge: &protocolv1.GetChallengeParams{}}}},
	{"AUTH", &protocolv1.Request{Params: &protocolv1.Request_Auth{Auth: &protocolv1.AuthParams{}}}},
	{"GET_STATUS", &protocolv1.Request{Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}}}},
	{"START_MONITOR", &protocolv1.Request{Params: &protocolv1.Request_StartMonitor{StartMonitor: &protocolv1.StartMonitorParams{}}}},
	{"STOP_MONITOR", &protocolv1.Request{Params: &protocolv1.Request_StopMonitor{StopMonitor: &protocolv1.StopMonitorParams{}}}},
	{"RESTORE_NORMAL", &protocolv1.Request{Params: &protocolv1.Request_RestoreNormal{RestoreNormal: &protocolv1.RestoreNormalParams{}}}},
	{"SET_CHANNEL", &protocolv1.Request{Params: &protocolv1.Request_SetChannel{SetChannel: &protocolv1.SetChannelParams{}}}},
	{"SET_FILTER", &protocolv1.Request{Params: &protocolv1.Request_SetFilter{SetFilter: &protocolv1.SetFilterParams{}}}},
	{"HOP_START", &protocolv1.Request{Params: &protocolv1.Request_HopStart{HopStart: &protocolv1.HopStartParams{}}}},
	{"HOP_STOP", &protocolv1.Request{Params: &protocolv1.Request_HopStop{HopStop: &protocolv1.HopStopParams{}}}},
	{"SEND_INJECTION", &protocolv1.Request{Params: &protocolv1.Request_SendInjection{SendInjection: &protocolv1.SendInjectionParams{}}}},
	{"SET_TX_POWER", &protocolv1.Request{Params: &protocolv1.Request_SetTxPower{SetTxPower: &protocolv1.SetTxPowerParams{}}}},
	{"SET_MAC", &protocolv1.Request{Params: &protocolv1.Request_SetMac{SetMac: &protocolv1.SetMacParams{}}}},
	{"REBOOT", &protocolv1.Request{Params: &protocolv1.Request_Reboot{Reboot: &protocolv1.RebootParams{}}}},
	{"GET_DIAGNOSTICS", &protocolv1.Request{Params: &protocolv1.Request_GetDiagnostics{GetDiagnostics: &protocolv1.GetDiagnosticsParams{}}}},
	{"GET_HANDSHAKES", &protocolv1.Request{Params: &protocolv1.Request_GetHandshakes{GetHandshakes: &protocolv1.GetHandshakesParams{}}}},
	{"GET_CLIENTS", &protocolv1.Request{Params: &protocolv1.Request_GetClients{GetClients: &protocolv1.GetClientsParams{}}}},
	{"START_ROGUE_AP", &protocolv1.Request{Params: &protocolv1.Request_StartRogueAp{StartRogueAp: &protocolv1.StartRogueApParams{}}}},
	{"STOP_ROGUE_AP", &protocolv1.Request{Params: &protocolv1.Request_StopRogueAp{StopRogueAp: &protocolv1.StopRogueApParams{}}}},
	{"GET_ROGUE_AP", &protocolv1.Request{Params: &protocolv1.Request_GetRogueAp{GetRogueAp: &protocolv1.GetRogueApParams{}}}},
	{"WIFI_SCAN", &protocolv1.Request{Params: &protocolv1.Request_WifiScan{WifiScan: &protocolv1.WifiScanParams{}}}},
	{"WIFI_CONNECT", &protocolv1.Request{Params: &protocolv1.Request_WifiConnect{WifiConnect: &protocolv1.WifiConnectParams{}}}},
	{"WIFI_STATUS", &protocolv1.Request{Params: &protocolv1.Request_WifiStatus{WifiStatus: &protocolv1.WifiStatusParams{}}}},
	{"WIFI_DISCONNECT", &protocolv1.Request{Params: &protocolv1.Request_WifiDisconnect{WifiDisconnect: &protocolv1.WifiDisconnectParams{}}}},
	{"UPGRADE", &protocolv1.Request{Params: &protocolv1.Request_Upgrade{Upgrade: &protocolv1.UpgradeParams{}}}},
	{"GET_CRITICAL_FRAMES", &protocolv1.Request{Params: &protocolv1.Request_GetCriticalFrames{GetCriticalFrames: &protocolv1.GetCriticalFramesParams{}}}},
	{"ACK_CRITICAL_FRAMES", &protocolv1.Request{Params: &protocolv1.Request_AckCriticalFrames{AckCriticalFrames: &protocolv1.AckCriticalFramesParams{}}}},
}

// Keep proto imported for the pointer assertion's documentation; MarshalParams
// returns the object protojson produced.
var _ proto.Message = (*protocolv1.Request)(nil)

func TestProgressEventSchema(t *testing.T) {
	wifi := (&protocolv1.WifiConnectProgress{}).ProtoReflect().Descriptor()
	for _, name := range []protoreflect.Name{
		"error_code", "message", "mock", "ok", "op_id",
		"progress_pct", "share", "ssid", "state", "terminal",
	} {
		if wifi.Fields().ByName(name) == nil {
			t.Fatalf("WifiConnectProgress missing %s", name)
		}
	}
	up := (&protocolv1.UpgradeProgress{}).ProtoReflect().Descriptor()
	for _, name := range []protoreflect.Name{
		"bytes_done", "bytes_total", "error_code", "message", "mock", "ok",
		"op_id", "progress_pct", "rebooting", "state", "terminal",
	} {
		if up.Fields().ByName(name) == nil {
			t.Fatalf("UpgradeProgress missing %s", name)
		}
	}
	data := (&protocolv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("data")
	if data == nil || data.Fields().ByName("wifi_connect_progress") == nil || data.Fields().ByName("upgrade_progress") == nil {
		t.Fatal("Event data oneof missing progress arms")
	}
	if data.Fields().ByName("wifi_connect_progress").Number() != 11 {
		t.Fatal("wifi_connect_progress field number")
	}
	if data.Fields().ByName("upgrade_progress").Number() != 12 {
		t.Fatal("upgrade_progress field number")
	}
	conn := (&protocolv1.WifiConnectData{}).ProtoReflect().Descriptor()
	if conn.Fields().ByName("connecting").Number() != 1 {
		t.Fatal("WifiConnectData.connecting was renumbered")
	}
	if conn.Fields().ByName("accepted").Number() != 5 || conn.Fields().ByName("op_id").Number() != 6 || conn.Fields().ByName("op").Number() != 7 {
		t.Fatal("WifiConnectData accepted fields")
	}
	ug := (&protocolv1.UpgradeData{}).ProtoReflect().Descriptor()
	if ug.Fields().ByName("message").Number() != 1 || ug.Fields().ByName("rebooting").Number() != 2 {
		t.Fatal("UpgradeData existing fields were renumbered")
	}
	if ug.Fields().ByName("accepted").Number() != 3 || ug.Fields().ByName("op").Number() != 5 || ug.Fields().ByName("mock").Number() != 6 {
		t.Fatal("UpgradeData accepted fields")
	}
}

func TestCriticalFrameSchema(t *testing.T) {
	req := (&protocolv1.Request{}).ProtoReflect().Descriptor().Oneofs().ByName("params")
	if req == nil {
		t.Fatal("Request.params oneof missing")
	}
	if req.Fields().ByName("get_critical_frames").Number() != 26 {
		t.Fatal("get_critical_frames field number")
	}
	if req.Fields().ByName("ack_critical_frames").Number() != 27 {
		t.Fatal("ack_critical_frames field number")
	}
	if req.Fields().ByName("upgrade").Number() != 25 {
		t.Fatal("upgrade was renumbered")
	}
	frame := (&protocolv1.CriticalFrame{}).ProtoReflect().Descriptor()
	for _, name := range []protoreflect.Name{"channel", "frame_hex", "frame_len", "kind", "seq"} {
		if frame.Fields().ByName(name) == nil {
			t.Fatalf("CriticalFrame missing %s", name)
		}
	}
	if frame.Fields().ByName("channel").Number() != 1 || frame.Fields().ByName("seq").Number() != 5 {
		t.Fatal("CriticalFrame field numbers")
	}
	page := (&protocolv1.CriticalFramesData{}).ProtoReflect().Descriptor()
	if page.Fields().ByName("dropped").Number() != 1 || page.Fields().ByName("frames").Number() != 2 ||
		page.Fields().ByName("pending").Number() != 3 || page.Fields().ByName("returned").Number() != 4 {
		t.Fatal("CriticalFramesData field numbers")
	}
	ack := (&protocolv1.AckCriticalFramesData{}).ProtoReflect().Descriptor()
	if ack.Fields().ByName("acked_through").Number() != 1 || ack.Fields().ByName("pending").Number() != 3 {
		t.Fatal("AckCriticalFramesData field numbers")
	}
	if (&protocolv1.AckCriticalFramesParams{}).ProtoReflect().Descriptor().Fields().ByName("through_seq").Number() != 1 {
		t.Fatal("AckCriticalFramesParams.through_seq")
	}
	data := (&protocolv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("data")
	if data.Fields().ByName("critical_frame") == nil || data.Fields().ByName("critical_frame").Number() != 13 {
		t.Fatal("critical_frame arm")
	}
	if data.Fields().ByName("upgrade_progress").Number() != 12 {
		t.Fatal("upgrade_progress was renumbered")
	}
	ev := (&protocolv1.CriticalFrameEvent{}).ProtoReflect().Descriptor()
	if ev.Fields().ByName("dropped").Number() != 2 || ev.Fields().ByName("seq").Number() != 6 {
		t.Fatal("CriticalFrameEvent field numbers")
	}
}

func TestWireV2Schema(t *testing.T) {
	frame := (&protocolv1.Frame{}).ProtoReflect().Descriptor()
	body := frame.Oneofs().ByName("body")
	if body == nil {
		t.Fatal("Frame.body oneof missing")
	}
	if body.Fields().ByName("request").Number() != 1 ||
		body.Fields().ByName("response").Number() != 2 ||
		body.Fields().ByName("event").Number() != 3 {
		t.Fatal("Frame.body field numbers")
	}
	req := (&protocolv1.Request{}).ProtoReflect().Descriptor()
	if req.Fields().ByName("id").Number() != 28 {
		t.Fatal("Request.id")
	}
	params := req.Oneofs().ByName("params")
	if params.Fields().ByName("get_challenge").Number() != 1 ||
		params.Fields().ByName("ack_critical_frames").Number() != 27 ||
		params.Fields().ByName("upgrade").Number() != 25 {
		t.Fatal("Request.params renumbered")
	}
	resp := (&protocolv1.Response{}).ProtoReflect().Descriptor()
	if resp.Fields().ByName("id").Number() != 1 ||
		resp.Fields().ByName("status").Number() != 2 ||
		resp.Fields().ByName("error").Number() != 3 {
		t.Fatal("Response header fields")
	}
	data := resp.Oneofs().ByName("data")
	want := []struct {
		name   protoreflect.Name
		number protoreflect.FieldNumber
	}{
		{"challenge", 10}, {"auth", 11}, {"status_data", 12},
		{"start_monitor", 13}, {"stop_monitor", 14}, {"restore_normal", 15},
		{"set_channel", 16}, {"set_filter", 17}, {"hop_start", 18},
		{"hop_stop", 19}, {"injection", 20}, {"tx_power", 21},
		{"mac", 22}, {"reboot", 23}, {"diagnostics", 24},
		{"handshakes", 25}, {"clients", 26}, {"rogue_ap", 27},
		{"wifi_scan", 28}, {"wifi_connect", 29}, {"wifi_status", 30},
		{"wifi_disconnect", 31}, {"upgrade", 32}, {"critical_frames", 33},
		{"ack_critical_frames", 34},
	}
	for _, w := range want {
		f := data.Fields().ByName(w.name)
		if f == nil || f.Number() != w.number {
			t.Fatalf("Response.data.%s", w.name)
		}
	}
	ev := (&protocolv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("data")
	if ev.Fields().ByName("buffer_overflow").Number() != 10 ||
		ev.Fields().ByName("critical_frame").Number() != 13 {
		t.Fatal("Event.data renumbered")
	}
	if protocolv1.Status_STATUS_OK != 1 || protocolv1.Status_STATUS_ERROR != 2 {
		t.Fatal("Status enum")
	}
}
