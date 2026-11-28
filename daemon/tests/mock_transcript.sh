#!/bin/bash
# daemon/tests/mock_transcript.sh
#
# Demonstrates mock mode end-to-end (including Phase 2, 3, and 4 features):
#   1. Build pwn4cd with native gcc
#   2. Start pwn4cd --mock --psk test-secret-key in background
#   3. Send a UDP DISCOVER packet, capture ANNOUNCE response (verify auth_required=true)
#   4. Connect TCP, verify unauthenticated command returns AUTH_REQUIRED
#   5. Perform GET_CHALLENGE + HMAC-SHA256 AUTH handshake, then send GET_STATUS
#   6. Send START_MONITOR, SET_FILTER, HOP_START, receive 48-bit timestamped datagrams on UDP :5555
#   7. Send HOP_STOP, STOP_MONITOR, RESTORE_NORMAL, and unknown command (expect INVALID_COMMAND)

set -euo pipefail

BINARY=./pwn4cd
LOG=/tmp/pwn4cd_mock_test.log
DISC_PORT=4440
CTRL_PORT=4444
STREAM_PORT=5555
TEST_PSK="pwn4c-phase4-secret"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " pwn4cd --mock end-to-end integration transcript"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# ── Step 1: Build ─────────────────────────────────────────────────────────── #
echo "[1] Building pwn4cd (native)..."
make --no-print-directory 2>&1 | tail -5
echo "    Binary: $(ls -lh $BINARY | awk '{print $5, $9}')"
echo ""

# ── Step 2: Start daemon in mock mode with PSK enabled ────────────────────── #
echo "[2] Starting pwn4cd --mock --psk $TEST_PSK..."
PWN4C_MOCK_OP_STEP_MS=150 $BINARY --mock --psk "$TEST_PSK" >"$LOG" 2>&1 &
DAEMON_PID=$!
sleep 0.4   # let it bind sockets

echo "    Daemon PID: $DAEMON_PID"
echo ""

trap 'rc=$?; kill $DAEMON_PID 2>/dev/null || true; wait $DAEMON_PID 2>/dev/null || true; echo; echo "[8] Daemon stopped"; exit $rc' EXIT

# ── Step 3: UDP Discovery ─────────────────────────────────────────────────── #
echo "[3] Sending DISCOVER broadcast to 127.0.0.1:$DISC_PORT..."
ANNOUNCE=$(python3 - <<'PYEOF'
import socket, json, time

disc = json.dumps({
    "type": "DISCOVER",
    "version": 2,
    "client": "pwn4c",
    "client_version": "1.0.0",
    "timestamp": int(time.time())
}).encode()

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(2.0)
sock.bind(('', 0))
sock.sendto(disc, ('127.0.0.1', 4440))
try:
    data, addr = sock.recvfrom(4096)
    parsed = json.loads(data.decode())
    assert parsed.get("type") == "ANNOUNCE", "Expected ANNOUNCE"
    assert parsed.get("version") == 2, "Expected protocol version 2"
    assert parsed.get("auth_required") is True, "Expected auth_required=True"
    print(json.dumps(parsed, indent=2))
finally:
    sock.close()
PYEOF
)
echo "$ANNOUNCE"
echo "    [assert ANNOUNCE + auth_required==True: PASS]"
echo ""

# ── Step 4 & 5: PSK Auth Handshake + Full Lifecycle ──────────────────────── #
echo "[4] Testing AUTH_REQUIRED guard, HMAC-SHA256 AUTH, Monitor, BPF Filter, Hopper & 48-bit Stream..."
python3 - <<PYEOF
import socket, time, json, hmac, hashlib, struct, os, sys

sys.path.insert(0, os.path.join(os.getcwd(), "tests"))
import wire_v2

ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ctrl.settimeout(5.0)
ctrl.connect(('127.0.0.1', $CTRL_PORT))

pending = b""

def read_one(timeout):
    global pending
    ctrl.settimeout(timeout)
    blob, pending = wire_v2.read_frame(ctrl, pending)
    return wire_v2.decode_frame(blob)

def send_cmd(cmd_obj):
    ctrl.sendall(wire_v2.encode_request(cmd_obj))
    while True:
        msg = read_one(5.0)
        if msg.get("event"):
            continue
        return msg

# 4a. Unauthenticated GET_STATUS must fail with AUTH_REQUIRED
unauth = send_cmd({"id": "cmd-0", "command": "GET_STATUS", "params": {}})
assert unauth["status"] == "error" and unauth["error"]["code"] == "AUTH_REQUIRED", f"Expected AUTH_REQUIRED, got {unauth}"
print("    [assert unauthenticated command blocked (AUTH_REQUIRED): PASS]")

# 4b. GET_CHALLENGE + AUTH with HMAC-SHA256
chal = send_cmd({"id": "cmd-1", "command": "GET_CHALLENGE", "params": {}})
assert chal["status"] == "ok", f"GET_CHALLENGE failed: {chal}"
nonce = chal["data"]["nonce"]
sig = hmac.new(b"$TEST_PSK", nonce.encode(), hashlib.sha256).hexdigest()

auth = send_cmd({"id": "cmd-2", "command": "AUTH", "params": {"hmac": sig}})
assert auth["status"] == "ok" and auth["data"]["authenticated"] is True, f"AUTH failed: {auth}"
print(f"    [assert HMAC-SHA256 AUTH succeeded (nonce={nonce[:8]}...): PASS]")

# 5. GET_STATUS
st = send_cmd({"id": "cmd-3", "command": "GET_STATUS", "params": {}})
assert st["status"] == "ok" and "ring_overruns" in st["data"] and "iface_recoveries" in st["data"], f"GET_STATUS invalid: {st}"
print("    [assert GET_STATUS telemetry fields present: PASS]")

# 6. Bind UDP stream receiver & START_MONITOR
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(('0.0.0.0', $STREAM_PORT))
udp.settimeout(3.0)

mon = send_cmd({"id": "cmd-4", "command": "START_MONITOR", "params": {"channel": 6, "ht_mode": "HT20"}})
assert mon["status"] == "ok" and mon["data"]["monitor_active"] is True
print("    [assert START_MONITOR ch=6: PASS]")

# Attach BPF filter (matching mock BSSID 02:00:00:de:ad:01). Send a real
# JSON boolean here: the Go CLI sends `true`, and json_get_int() used to
# reject it, silently leaving mgmt_only off.
flt = send_cmd({"id": "cmd-5", "command": "SET_FILTER", "params": {"mgmt_only": True, "bssid": "02:00:00:de:ad:01"}})
assert flt["status"] == "ok" and flt["data"]["filter_active"] is True
assert flt["data"]["mgmt_only"] is True, flt
print("    [assert SET_FILTER (mgmt_only + bssid): PASS]")

# Start autonomous hopping
hop = send_cmd({"id": "cmd-6", "command": "HOP_START", "params": {"channels": [1, 6, 11], "dwell_ms": 100}})
assert hop["status"] == "ok" and hop["data"]["hop_active"] is True
print("    [assert HOP_START ([1,6,11] @ 100ms): PASS]")

# Receive UDP datagrams and verify 16-byte header with 48-bit timestamp
datagrams_rx = 0
deadline = time.time() + 0.6
while time.time() < deadline:
    try:
        pkt, _ = udp.recvfrom(65535)
        datagrams_rx += 1
        seq, ts_lo32, frag_idx, frag_cnt, frame_len, ts_hi16 = struct.unpack('!IIHHHH', pkt[:16])
        ts_us48 = (ts_hi16 << 32) | ts_lo32
        if datagrams_rx <= 2:
            print(f"      dgram#{datagrams_rx}: seq={seq} ts_us48={ts_us48} frag={frag_idx+1}/{frag_cnt} len={frame_len}")
    except socket.timeout:
        break

assert datagrams_rx >= 2, f"Expected >=2 datagrams, got {datagrams_rx}"
print(f"    [assert UDP stream received {datagrams_rx} frames: PASS]")

# 7. Handshake harvesting: the daemon injects one synthetic beacon + M1/M2
# pair in mock mode, so a ready pair must show up without any radio.
hs = None
for _ in range(20):
    hs = send_cmd({"id": "cmd-hs", "command": "GET_HANDSHAKES", "params": {}})
    if hs.get("status") == "ok" and hs["data"]["count"] >= 1:
        break
    time.sleep(0.1)
assert hs["status"] == "ok", f"GET_HANDSHAKES failed: {hs}"
assert hs["data"]["count"] == 2, f"Expected 2 ready handshakes, got {hs}"
assert hs["data"]["tracked"] == 2, f"Expected 2 tracked slots, got {hs}"
units = hs["data"]["handshakes"]
pmkid_unit = next((u for u in units if u["pmkid"]), None)
eapol_unit = next((u for u in units if not u["pmkid"]), None)
assert pmkid_unit is not None and eapol_unit is not None, units
assert pmkid_unit["bssid"] == "02:00:00:DE:AD:01", pmkid_unit
assert pmkid_unit["ssid"] == "mock-lab", pmkid_unit
assert pmkid_unit["ssid_hex"] == "6d6f636b2d6c6162", pmkid_unit
assert len(pmkid_unit["pmkid"]) == 32, pmkid_unit
assert eapol_unit["sta"] == "02:00:00:BE:EF:03", eapol_unit
assert eapol_unit["message_pair"] == 0, eapol_unit
assert len(eapol_unit["anonce"]) == 64 and len(eapol_unit["mic"]) == 32, eapol_unit
assert len(eapol_unit["eapol"]) == 198 and eapol_unit["eapol_len"] == 99, eapol_unit
print("    [assert GET_HANDSHAKES: 1 PMKID + 1 M1+M2 pair: PASS]")

cf = None
for _ in range(20):
    cf = send_cmd({"id": "cmd-cf", "command": "GET_CRITICAL_FRAMES", "params": {"limit": 4}})
    if cf.get("status") == "ok" and cf["data"]["pending"] >= 4:
        break
    time.sleep(0.1)
assert cf["status"] == "ok", cf
assert cf["data"]["pending"] == 4, cf
assert cf["data"]["returned"] == 4, cf
assert cf["data"]["dropped"] == 0, cf
frames = cf["data"]["frames"]
assert [f["seq"] for f in frames] == [1, 2, 3, 4], frames
assert [f["kind"] for f in frames] == ["pmkid", "eapol", "eapol", "eapol"], frames
assert frames[0]["frame_len"] == 161 and frames[0]["channel"] == 6, frames[0]
assert frames[1]["frame_len"] == 139 and frames[2]["frame_len"] == 139 and frames[3]["frame_len"] == 139, frames
for f in frames:
    assert len(f["frame_hex"]) == f["frame_len"] * 2, f
    assert f["frame_hex"] == f["frame_hex"].lower(), f
    int(f["frame_hex"], 16)
print("    [assert GET_CRITICAL_FRAMES: 1 PMKID + 3 EAPOL: PASS]")

ack = send_cmd({"id": "cmd-cf-ack", "command": "ACK_CRITICAL_FRAMES", "params": {"through_seq": 4}})
assert ack["status"] == "ok" and ack["data"]["acked_through"] == 4 and ack["data"]["pending"] == 0, ack
again = send_cmd({"id": "cmd-cf-empty", "command": "GET_CRITICAL_FRAMES", "params": {}})
assert again["status"] == "ok" and again["data"]["pending"] == 0 and again["data"]["frames"] == [], again
print("    [assert ACK_CRITICAL_FRAMES frees the ring: PASS]")

bad = send_cmd({"id": "cmd-cf-bad", "command": "ACK_CRITICAL_FRAMES", "params": {}})
assert bad["status"] == "error" and bad["error"]["code"] == "INVALID_PARAMS", bad
print("    [assert ACK_CRITICAL_FRAMES requires through_seq: PASS]")

# The reset re-arms the mock injection, so it must run after the critical-ring
# assertions: a new injection would add four more frames to the ring.
hsr = send_cmd({"id": "cmd-hs-reset", "command": "GET_HANDSHAKES", "params": {"reset": True}})
assert hsr["status"] == "ok" and hsr["data"]["count"] == 0, hsr
print("    [assert GET_HANDSHAKES reset clears the table: PASS]")

# 7b. Station inventory: mock mode feeds one client that probes for the AP's
# SSID and associates, and one that only probes for a different network (the
# PNL case). Newest observation first.
cl = None
for _ in range(20):
    cl = send_cmd({"id": "cmd-cl", "command": "GET_CLIENTS", "params": {}})
    if cl.get("status") == "ok" and cl["data"]["count"] >= 2:
        break
    time.sleep(0.1)
assert cl["status"] == "ok", f"GET_CLIENTS failed: {cl}"
assert cl["data"]["count"] == 2, f"Expected 2 stations, got {cl}"
assert cl["data"]["tracked"] == 2, f"Expected 2 tracked slots, got {cl}"
stations = {c["sta"]: c for c in cl["data"]["clients"]}
assert set(stations) == {"02:00:00:BE:EF:02", "02:00:00:BE:EF:03"}, stations
assoc_sta = stations["02:00:00:BE:EF:02"]
probe_sta = stations["02:00:00:BE:EF:03"]
assert assoc_sta["bssid"] == "02:00:00:DE:AD:01", assoc_sta
assert assoc_sta["associated"] is True, assoc_sta
assert assoc_sta["probed"] is True, assoc_sta
assert assoc_sta["ssid"] == "mock-lab", assoc_sta
assert assoc_sta["ssid_hex"] == "6d6f636b2d6c6162", assoc_sta
assert assoc_sta["frames"] == 3, assoc_sta
assert probe_sta["associated"] is False, probe_sta
assert probe_sta["probed"] is True, probe_sta
assert probe_sta["ssid"] == "other-net", probe_sta
print("    [assert GET_CLIENTS: 1 associated + 1 PNL-only station: PASS]")

# Hop mutates d->channel once mock radio_set_channel records it. The twin
# refuses to start unless the monitor channel matches, so park on 6 first.
# The later HOP_STOP assertion still expects hop_active == false.
hop_park = send_cmd({"id": "cmd-hop-park", "command": "HOP_STOP", "params": {}})
assert hop_park["status"] == "ok" and hop_park["data"]["hop_active"] is False, hop_park
park = send_cmd({"id": "cmd-park-ch", "command": "SET_CHANNEL", "params": {"channel": 6}})
assert park["status"] == "ok" and park["data"]["channel"] == 6, park
print("    [assert hopper parked on channel 6 before rogue AP: PASS]")

# 7c. Evil twin: the daemon starts a hostapd AP on a dedicated __ap vif and
# reports it through GET_ROGUE_AP. In mock mode nothing touches a radio, but
# the state machine, validation and teardown are the real ones.
twin = send_cmd({"id": "cmd-twin", "command": "START_ROGUE_AP", "params": {
    "ssid": "mock-lab", "bssid": "02:00:00:de:ad:01", "channel": 6,
    "passphrase": "supersecret"}})
assert twin["status"] == "ok", twin
twin = twin["data"]
assert twin["active"] is True, twin
assert twin["ssid"] == "mock-lab", twin
assert twin["bssid"] == "02:00:00:DE:AD:01", twin
assert twin["channel"] == 6, twin
assert twin["security"] == "wpa2-psk", twin
assert twin["hidden"] is False, twin
assert twin["interface"] == "pwn4c-ap", twin
assert twin["ip"] == "192.168.66.1", twin
assert twin["clients"] == 2, twin
assert twin["hostapd"] is True and twin["dnsmasq"] is True, twin
assert twin["monitor_active"] is True, twin
print("    [assert START_ROGUE_AP: wpa2 twin on the monitor channel: PASS]")

twin_get = send_cmd({"id": "cmd-twin-get", "command": "GET_ROGUE_AP", "params": {}})
assert twin_get["status"] == "ok" and twin_get["data"]["active"] is True, twin_get
print("    [assert GET_ROGUE_AP reports the running twin: PASS]")

twin_dup = send_cmd({"id": "cmd-twin-dup", "command": "START_ROGUE_AP", "params": {
    "ssid": "other", "bssid": "02:00:00:de:ad:02", "channel": 6}})
assert twin_dup["status"] == "error" and twin_dup["error"]["code"] == "ALREADY_RUNNING", twin_dup
print("    [assert second START_ROGUE_AP is refused: PASS]")

# The twin pins the shared phy to its channel.
chan_move = send_cmd({"id": "cmd-twin-chan", "command": "SET_CHANNEL", "params": {"channel": 11}})
assert chan_move["status"] == "error" and chan_move["error"]["code"] == "ROGUE_AP_ACTIVE", chan_move
print("    [assert SET_CHANNEL is refused while the twin runs: PASS]")

twin_stop = send_cmd({"id": "cmd-twin-stop", "command": "STOP_ROGUE_AP", "params": {}})
assert twin_stop["status"] == "ok" and twin_stop["data"]["active"] is False, twin_stop
twin_gone = send_cmd({"id": "cmd-twin-gone", "command": "GET_ROGUE_AP", "params": {}})
assert twin_gone["status"] == "ok" and twin_gone["data"]["active"] is False, twin_gone
twin_stop2 = send_cmd({"id": "cmd-twin-stop2", "command": "STOP_ROGUE_AP", "params": {}})
assert twin_stop2["status"] == "ok" and twin_stop2["data"]["active"] is False, twin_stop2
print("    [assert STOP_ROGUE_AP stops and is idempotent: PASS]")

twin_bad = send_cmd({"id": "cmd-twin-bad", "command": "START_ROGUE_AP", "params": {
    "ssid": "mock-lab", "bssid": "02:00:00:de:ad:01", "channel": 6,
    "passphrase": "short"}})
assert twin_bad["status"] == "error" and twin_bad["error"]["code"] == "INVALID_PARAMS", twin_bad
print("    [assert short WPA passphrase is rejected: PASS]")

# Restart it so STOP_MONITOR can prove the teardown ordering: the twin must be
# gone before the radio is restored.
twin2 = send_cmd({"id": "cmd-twin2", "command": "START_ROGUE_AP", "params": {
    "ssid": "mock-lab", "bssid": "02:00:00:de:ad:01", "channel": 6,
    "passphrase": "supersecret"}})
assert twin2["status"] == "ok" and twin2["data"]["active"] is True, twin2
print("    [assert twin restart: PASS]")

hop_stop = send_cmd({"id": "cmd-7", "command": "HOP_STOP", "params": {}})
assert hop_stop["status"] == "ok" and hop_stop["data"]["hop_active"] is False
print("    [assert HOP_STOP: PASS]")

stop_mon = send_cmd({"id": "cmd-8", "command": "STOP_MONITOR", "params": {}})
assert stop_mon["status"] == "ok" and stop_mon["data"]["monitor_active"] is False
print("    [assert STOP_MONITOR: PASS]")

# STOP_MONITOR restores the radio, so it must also tear the twin down first.
twin_after = send_cmd({"id": "cmd-twin-after", "command": "GET_ROGUE_AP", "params": {}})
assert twin_after["status"] == "ok" and twin_after["data"]["active"] is False, twin_after
print("    [assert STOP_MONITOR tears down the twin: PASS]")

# The inventory must outlive the radio, so a client can stop the capture and
# still read who was there.
cl_after = send_cmd({"id": "cmd-cl-after", "command": "GET_CLIENTS", "params": {}})
assert cl_after["status"] == "ok" and cl_after["data"]["count"] == 2, cl_after
print("    [assert GET_CLIENTS survives STOP_MONITOR: PASS]")

cl_reset = send_cmd({"id": "cmd-cl-reset", "command": "GET_CLIENTS", "params": {"reset": True}})
assert cl_reset["status"] == "ok" and cl_reset["data"]["count"] == 0, cl_reset
print("    [assert GET_CLIENTS reset clears the table: PASS]")

rest = send_cmd({"id": "cmd-9", "command": "RESTORE_NORMAL", "params": {}})
assert rest["status"] == "ok" and rest["data"]["mode"] == "normal"
print("    [assert RESTORE_NORMAL: PASS]")

unk = send_cmd({"id": "cmd-10", "command": "FROBNICATE", "params": {}})
assert unk["status"] == "error" and unk["error"]["code"] == "INVALID_COMMAND"
print("    [assert INVALID_COMMAND handling: PASS]")

side = []

def cmd_until(obj, timeout=5.0):
    ctrl.sendall(wire_v2.encode_request(obj))
    deadline = time.time() + timeout
    while time.time() < deadline:
        msg = read_one(max(0.2, deadline - time.time()))
        if msg.get("event"):
            side.append(msg)
            continue
        if msg.get("id") == obj["id"] and "status" in msg:
            return msg
    raise SystemExit("timeout waiting for " + obj["id"])

def events_until_terminal(event_name, timeout=5.0):
    global side
    got = []
    kept = []
    for msg in side:
        if msg.get("event") == event_name:
            got.append(msg["data"])
        else:
            kept.append(msg)
    side = kept
    if got and got[-1].get("terminal") is True:
        return got
    deadline = time.time() + timeout
    while time.time() < deadline:
        msg = read_one(max(0.2, deadline - time.time()))
        if msg.get("event") != event_name:
            continue
        got.append(msg["data"])
        if msg["data"].get("terminal") is True:
            return got
    raise SystemExit("timeout waiting for terminal " + event_name)

miss = cmd_until({"id": "cmd-wifi-miss", "command": "WIFI_CONNECT", "params": {}})
assert miss["status"] == "error" and miss["error"]["code"] == "INVALID_PARAMS", miss
print("    [assert WIFI_CONNECT missing ssid: PASS]")

short = cmd_until({"id": "cmd-wifi-short", "command": "WIFI_CONNECT",
                   "params": {"ssid": "lab", "psk": "abc"}})
assert short["status"] == "error" and short["error"]["code"] == "INVALID_PARAMS", short
print("    [assert WIFI_CONNECT short psk: PASS]")

t0 = time.time()
acc = cmd_until({"id": "cmd-wifi-ok", "command": "WIFI_CONNECT", "params": {
    "ssid": "mock-uplink", "psk": "12345678", "encryption": "psk2", "share": True}})
assert acc["status"] == "ok" and acc["data"]["accepted"] is True, acc
assert acc["data"]["op"] == "wifi_connect" and acc["data"]["op_id"] >= 1, acc
assert acc["data"]["connecting"] is True and acc["data"]["mock"] is True, acc
assert acc["data"]["share"] is True and acc["data"]["ssid"] == "mock-uplink", acc
st = cmd_until({"id": "cmd-wifi-stat", "command": "GET_STATUS", "params": {}})
assert st["status"] == "ok" and "state" in st["data"], st
assert time.time() - t0 < 2.0, time.time() - t0
print("    [assert WIFI_CONNECT accepted and GET_STATUS did not wait: PASS]")

busy = cmd_until({"id": "cmd-wifi-busy", "command": "WIFI_CONNECT",
                  "params": {"ssid": "other", "psk": "12345678"}})
assert busy["status"] == "error" and busy["error"]["code"] == "ALREADY_RUNNING", busy
print("    [assert second WIFI_CONNECT is ALREADY_RUNNING: PASS]")

evs = events_until_terminal("WIFI_CONNECT_PROGRESS")
states = [e["state"] for e in evs]
assert states[0] == "applying" and "bringing_up" in states and "waiting_dhcp" in states, evs
assert any(e["state"] == "sharing" for e in evs), evs
last = evs[-1]
assert last["terminal"] is True and last["ok"] is True and last["state"] == "connected", last
assert last["progress_pct"] == 100 and last["op_id"] == acc["data"]["op_id"], last
assert last["mock"] is True, last
print("    [assert WIFI_CONNECT_PROGRESS reaches connected: PASS]")

bad = cmd_until({"id": "cmd-wifi-bad", "command": "WIFI_CONNECT",
                 "params": {"ssid": "mock-fail", "psk": "12345678", "share": True}})
assert bad["status"] == "ok" and bad["data"]["accepted"] is True, bad
fev = events_until_terminal("WIFI_CONNECT_PROGRESS")
assert fev[-1]["terminal"] is True and fev[-1]["ok"] is False, fev
assert fev[-1]["state"] == "failed" and fev[-1]["error_code"] == "INTERFACE_ERROR", fev
print("    [assert mock-fail WIFI_CONNECT terminal error: PASS]")

cancel = cmd_until({"id": "cmd-wifi-cancel", "command": "WIFI_CONNECT",
                    "params": {"ssid": "mock-uplink", "psk": "12345678", "share": False}})
assert cancel["data"]["accepted"] is True, cancel
disc = cmd_until({"id": "cmd-wifi-disc", "command": "WIFI_DISCONNECT", "params": {}})
assert disc["status"] == "ok" and disc["data"]["connected"] is False and disc["data"]["mock"] is True, disc
cev = events_until_terminal("WIFI_CONNECT_PROGRESS")
assert cev[-1]["state"] == "cancelled" and cev[-1]["terminal"] is True and cev[-1]["ok"] is False, cev
print("    [assert WIFI_DISCONNECT cancels an in-flight connect: PASS]")

bad_url = cmd_until({"id": "cmd-up-bad", "command": "UPGRADE",
                     "params": {"url": "ftp://x", "sha256": "ab" * 32, "size": 524288}})
assert bad_url["status"] == "error" and bad_url["error"]["code"] == "INVALID_PARAMS", bad_url
print("    [assert UPGRADE bad url: PASS]")

t1 = time.time()
uacc = cmd_until({"id": "cmd-up-ok", "command": "UPGRADE", "params": {
    "url": "http://127.0.0.1/mock.bin", "sha256": "ab" * 32, "size": 524288}})
assert uacc["status"] == "ok" and uacc["data"]["accepted"] is True, uacc
assert uacc["data"]["op"] == "upgrade" and uacc["data"]["rebooting"] is False, uacc
assert uacc["data"]["mock"] is True and uacc["data"]["op_id"] >= 1, uacc
ust = cmd_until({"id": "cmd-up-stat", "command": "GET_STATUS", "params": {}})
assert ust["status"] == "ok", ust
assert time.time() - t1 < 2.0, time.time() - t1
print("    [assert UPGRADE accepted and GET_STATUS did not wait: PASS]")

uev = events_until_terminal("UPGRADE_PROGRESS")
assert uev[0]["state"] == "downloading", uev
assert any(e["state"] == "verifying" for e in uev), uev
ulast = uev[-1]
assert ulast["terminal"] is True and ulast["ok"] is True and ulast["state"] == "rebooting", ulast
assert ulast["rebooting"] is True and ulast["progress_pct"] == 100, ulast
assert ulast["op_id"] == uacc["data"]["op_id"] and ulast["bytes_total"] == 524288, ulast
assert ulast["mock"] is True, ulast
print("    [assert UPGRADE_PROGRESS reaches rebooting: PASS]")

ufail = cmd_until({"id": "cmd-up-fail", "command": "UPGRADE", "params": {
    "url": "http://127.0.0.1/fail.bin", "sha256": "ab" * 32, "size": 524288}})
assert ufail["data"]["accepted"] is True, ufail
fup = events_until_terminal("UPGRADE_PROGRESS")
assert fup[-1]["terminal"] is True and fup[-1]["ok"] is False, fup
assert fup[-1]["error_code"] == "UPGRADE_DOWNLOAD_FAILED", fup
print("    [assert mock /fail.bin upgrade terminal error: PASS]")

hold = cmd_until({"id": "cmd-up-hold", "command": "WIFI_CONNECT", "params": {
    "ssid": "mock-uplink", "psk": "12345678", "share": False}})
assert hold["data"]["accepted"] is True, hold
both = cmd_until({"id": "cmd-up-both", "command": "UPGRADE", "params": {
    "url": "http://127.0.0.1/mock.bin", "sha256": "ab" * 32, "size": 524288}})
assert both["status"] == "error" and both["error"]["code"] == "ALREADY_RUNNING", both
events_until_terminal("WIFI_CONNECT_PROGRESS")
print("    [assert UPGRADE during WIFI_CONNECT is ALREADY_RUNNING: PASS]")

monp = cmd_until({"id": "cmd-cf-persist", "command": "START_MONITOR",
                  "params": {"channel": 6, "persist": True, "ttl_sec": 30}})
assert monp["status"] == "ok", monp
held = None
for _ in range(20):
    held = cmd_until({"id": "cmd-cf-held", "command": "GET_CRITICAL_FRAMES", "params": {"limit": 4}})
    if held.get("status") == "ok" and held["data"]["pending"] >= 4:
        break
    time.sleep(0.1)
assert held["data"]["pending"] == 4, held
assert [f["seq"] for f in held["data"]["frames"]] == [1, 2, 3, 4], held
ctrl.close()
time.sleep(0.3)
pending = b""
side = []
ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ctrl.settimeout(5.0)
ctrl.connect(("127.0.0.1", $CTRL_PORT))
chal2 = cmd_until({"id": "cmd-cf-chal", "command": "GET_CHALLENGE", "params": {}})
assert chal2["status"] == "ok", chal2
sig2 = hmac.new(b"$TEST_PSK", chal2["data"]["nonce"].encode(), hashlib.sha256).hexdigest()
auth2 = cmd_until({"id": "cmd-cf-auth", "command": "AUTH", "params": {"hmac": sig2}})
assert auth2["status"] == "ok", auth2
st2 = cmd_until({"id": "cmd-cf-st", "command": "GET_STATUS", "params": {}})
assert st2["data"]["monitor_active"] is True and st2["data"]["monitor_persist"] is True, st2
kept = cmd_until({"id": "cmd-cf-kept", "command": "GET_CRITICAL_FRAMES", "params": {"limit": 4}})
assert kept["data"]["pending"] == 4, kept
assert [f["seq"] for f in kept["data"]["frames"]] == [1, 2, 3, 4], kept
assert kept["data"]["frames"][0]["kind"] == "pmkid", kept
done = cmd_until({"id": "cmd-cf-done", "command": "ACK_CRITICAL_FRAMES", "params": {"through_seq": 4}})
assert done["data"]["pending"] == 0 and done["data"]["acked_through"] == 4, done
print("    [assert critical frames survive a persist disconnect: PASS]")

ctrl.close()
udp.close()
PYEOF

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " All end-to-end integration assertions PASSED."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
