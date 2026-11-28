#!/usr/bin/env python3
"""Mock radio bookkeeping. Channel and persisted-monitor state must survive a round trip."""
import json, os, socket, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "pwn4cd")

def fail(msg):
    print("FAIL " + msg)
    return 1

def main():
    proc = subprocess.Popen(
        [BIN, "--mock"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(0.4)
        ctrl = socket.create_connection(("127.0.0.1", 4444), 5)
        ctrl.settimeout(5)

        pending = b""

        def send(obj):
            nonlocal pending
            ctrl.sendall((json.dumps(obj) + "\n").encode())
            while True:
                while b"\n" not in pending:
                    chunk = ctrl.recv(65536)
                    if not chunk:
                        raise RuntimeError("closed")
                    pending += chunk
                line, _, pending = pending.partition(b"\n")
                if not line.strip():
                    continue
                msg = json.loads(line.decode())
                if msg.get("event"):
                    continue
                return msg

        mon = send({"id": "m", "command": "START_MONITOR",
                    "params": {"channel": 6, "persist": True, "ttl_sec": 0}})
        if mon.get("status") != "ok":
            return fail("start-monitor %s" % mon)
        ch = send({"id": "c", "command": "SET_CHANNEL", "params": {"channel": 11}})
        if ch.get("status") != "ok":
            return fail("set-channel %s" % ch)
        st = send({"id": "s", "command": "GET_STATUS", "params": {}})
        if st["data"]["channel"] != 11:
            return fail("channel-sticks got %s" % st["data"]["channel"])
        print("PASS channel-sticks")

        ctrl.close()
        time.sleep(0.3)
        ctrl = socket.create_connection(("127.0.0.1", 4444), 5)
        ctrl.settimeout(5)
        pending = b""
        st = send({"id": "r", "command": "GET_STATUS", "params": {}})
        if st["data"]["state"] != "monitor" or not st["data"]["monitor_active"]:
            return fail("disconnect-persist got %s" % st["data"])
        if st["data"]["monitor_persist"] is not True:
            return fail("disconnect-persist flag %s" % st["data"])
        print("PASS disconnect-persist")

        stop = send({"id": "x", "command": "STOP_MONITOR", "params": {}})
        if stop.get("status") != "ok":
            return fail("stop %s" % stop)
        st = send({"id": "i", "command": "GET_STATUS", "params": {}})
        if st["data"]["state"] != "idle" or st["data"]["monitor_active"]:
            return fail("stop-idle got %s" % st["data"])
        print("PASS stop-idle")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

if __name__ == "__main__":
    sys.exit(main())