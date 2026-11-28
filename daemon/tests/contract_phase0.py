#!/usr/bin/env python3
"""Phase 0 contract. Hop-owner and dead-man cases are expected to FAIL until Phase 1."""
import glob, json, os, socket, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(ROOT)
BIN = os.path.join(ROOT, "pwn4cd")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wire_v2

def say(status, name, detail=""):
    line = "%s %s" % (status, name)
    if detail:
        line += " " + detail
    print(line)
    return status == "PASS"

def hop_owner():
    main_c = os.path.join(ROOT, "main.c")
    text = open(main_c, encoding="utf-8").read()
    advances = text.count("hop_index + 1")
    sets = text.count("radio_set_channel")
    hop_files = glob.glob(os.path.join(ROOT, "ops", "hop.c"))
    # Intended: main.c does not advance and does not call radio_set_channel.
    # The only `hop_index + 1` lives in daemon/ops/hop.c (Phase 1).
    if advances == 0 and sets == 0 and len(hop_files) == 1:
        src = open(hop_files[0], encoding="utf-8").read()
        if src.count("hop_index + 1") == 1:
            return say("PASS", "hop-owner")
    return say("FAIL", "hop-owner",
               "main.c hop_index+1=%d radio_set_channel=%d ops/hop.c=%d"
               % (advances, sets, len(hop_files)))

class Daemon:
    def __init__(self, idle):
        args = [BIN, "--mock"]
        if idle is not None:
            args += ["--idle-timeout", str(idle)]
        self.proc = subprocess.Popen(
            args, cwd=ROOT,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.4)
        self.ctrl = None
        self.pending = b""

    def close(self):
        if self.ctrl:
            try:
                self.ctrl.close()
            except OSError:
                pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()

    def connect(self):
        self.ctrl = socket.create_connection(("127.0.0.1", 4444), 5)
        self.ctrl.settimeout(5)
        self.pending = b""

    def send(self, obj):
        self.ctrl.sendall(wire_v2.encode_request(obj))
        while True:
            blob, self.pending = wire_v2.read_frame(self.ctrl, self.pending)
            msg = wire_v2.decode_frame(blob)
            if msg.get("event"):
                continue
            return msg

def bind_stream():
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", 5555))
    udp.settimeout(0.2)
    return udp

def drain(udp, seconds):
    end = time.time() + seconds
    n = 0
    while time.time() < end:
        try:
            udp.recvfrom(65535)
            n += 1
        except socket.timeout:
            pass
    return n

def deadman_keepalive():
    d = Daemon(2)
    udp = bind_stream()
    try:
        d.connect()
        mon = d.send({"id": "m", "command": "START_MONITOR",
                      "params": {"channel": 6}})
        if mon.get("status") != "ok":
            return say("FAIL", "deadman-keepalive", "start %s" % mon)
        end = time.time() + 4.0
        i = 0
        while time.time() < end:
            time.sleep(0.3)
            st = d.send({"id": "k%d" % i, "command": "GET_STATUS", "params": {}})
            i += 1
            if st["data"]["state"] != "monitor":
                return say("FAIL", "deadman-keepalive", "state %s" % st["data"]["state"])
        return say("PASS", "deadman-keepalive")
    except (ConnectionError, socket.timeout, OSError) as exc:
        return say("FAIL", "deadman-keepalive", str(exc))
    finally:
        udp.close()
        d.close()

def deadman_stream():
    """UDP frames keep flowing and no control line is sent. Client must still drop."""
    d = Daemon(2)
    udp = bind_stream()
    try:
        d.connect()
        mon = d.send({"id": "m", "command": "START_MONITOR",
                      "params": {"channel": 6}})
        if mon.get("status") != "ok":
            return say("FAIL", "deadman-stream", "start %s" % mon)
        frames = drain(udp, 4.0)
        if frames < 2:
            return say("FAIL", "deadman-stream", "only %d udp frames" % frames)
        try:
            d.send({"id": "late", "command": "GET_STATUS", "params": {}})
        except (ConnectionError, socket.timeout, OSError):
            return say("PASS", "deadman-stream")
        return say("FAIL", "deadman-stream",
                   "control connection still up after 4s of UDP-only traffic")
    finally:
        udp.close()
        d.close()

def deadman_persist(ttl, name, want_monitor):
    d = Daemon(2)
    udp = bind_stream()
    try:
        d.connect()
        mon = d.send({"id": "m", "command": "START_MONITOR", "params": {
            "channel": 6, "persist": True, "ttl_sec": ttl}})
        if mon.get("status") != "ok":
            return say("FAIL", name, "start %s" % mon)
        frames = drain(udp, 4.0)
        if frames < 2:
            return say("FAIL", name, "only %d udp frames" % frames)
        try:
            d.send({"id": "late", "command": "GET_STATUS", "params": {}})
            return say("FAIL", name, "original client still accepted a command")
        except (ConnectionError, socket.timeout, OSError):
            pass
        d.connect()
        st = d.send({"id": "re", "command": "GET_STATUS", "params": {}})
        active = bool(st["data"]["monitor_active"]) and st["data"]["state"] == "monitor"
        if active != want_monitor:
            return say("FAIL", name, "monitor_active=%s want %s (%s)"
                       % (active, want_monitor, st["data"]))
        return say("PASS", name)
    except (ConnectionError, socket.timeout, OSError) as exc:
        return say("FAIL", name, str(exc))
    finally:
        udp.close()
        d.close()

def hot_path_purity():
    """Verify that hot-path C files do not contain sh -c, system(, popen(, or util_run_cmd."""
    hot_files = glob.glob(os.path.join(ROOT, "radio", "*.c"))
    hot_files += glob.glob(os.path.join(ROOT, "ops", "*.c"))
    hot_files.append(os.path.join(ROOT, "capture.c"))
    hot_files += glob.glob(os.path.join(ROOT, "control", "handlers_monitor.c"))
    hot_files += glob.glob(os.path.join(ROOT, "control", "handlers_inject.c"))
    hot_files += glob.glob(os.path.join(ROOT, "control", "handlers_radio.c"))
    hot_files += glob.glob(os.path.join(ROOT, "critical", "*.c"))

    forbidden = ["sh -c", "system(", "popen(", "util_run_cmd("]
    violations = []

    for fpath in hot_files:
        # Skip detect.c: it has documented cold-path shell uses
        if os.path.basename(fpath) == "detect.c":
            continue
        # Skip fallback_exec.c: it defines iw_run (cold path) and iw_run_argv (hot path)
        if os.path.basename(fpath) == "fallback_exec.c":
            continue

        tokens = list(forbidden)
        if os.path.normpath(fpath).replace("\\", "/").find("/critical/") != -1:
            tokens += ["malloc(", "calloc(", "realloc(", "strdup("]
        with open(fpath, encoding="utf-8") as f:
            text = f.read()
            for token in tokens:
                if token in text:
                    violations.append((fpath, token))

    if violations:
        for fpath, token in violations:
            say("FAIL", "hot-path-purity", "%s contains %s" % (fpath, token))
        return False
    return say("PASS", "hot-path-purity")

def control_wire_v2():
    root = ROOT
    needles = ["json_get_", "send_ok(", "send_error(", "encode_json"]
    bad = []
    for dirpath, _, names in os.walk(os.path.join(root, "control")):
        for name in names:
            if not name.endswith(".c") and not name.endswith(".h"):
                continue
            text = open(os.path.join(dirpath, name), encoding="utf-8").read()
            for n in needles:
                if n in text:
                    bad.append("%s contains %s" % (name, n))
    text = open(os.path.join(root, "pwn4cd.h"), encoding="utf-8").read()
    if "#define PROTO_VERSION       2" not in text:
        bad.append("PROTO_VERSION")
    if bad:
        return say("FAIL", "control-wire-v2", "; ".join(bad))
    return say("PASS", "control-wire-v2")

def main():
    ok = True
    ok = hop_owner() and ok
    ok = deadman_keepalive() and ok
    ok = deadman_stream() and ok
    ok = deadman_persist(30, "deadman-persist-ttl", True) and ok
    ok = deadman_persist(0, "deadman-persist-no-ttl", False) and ok
    ok = hot_path_purity() and ok
    ok = control_wire_v2() and ok
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())