import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wire_v2

frame = wire_v2.encode_request(
    {"id": "cmd-1", "command": "GET_STATUS", "params": {}})
msg = wire_v2.decode_frame(frame)
assert msg["id"] == "cmd-1" and msg["command"] == "GET_STATUS", msg
assert msg["params"] == {}, msg
print("PASS wire-roundtrip")
