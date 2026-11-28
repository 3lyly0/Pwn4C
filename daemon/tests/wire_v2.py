import json, os, struct, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
MAX_FRAME = 16384
EXE = os.path.join(HERE, "pbwire.exe" if os.name == "nt" else "pbwire.bin")

def ensure_pbwire():
    if os.path.isfile(EXE):
        return EXE
    subprocess.check_call(
        ["go", "build", "-o", EXE, "./daemon/tests/pbwire"], cwd=REPO)
    return EXE

def encode_request(obj):
    proc = subprocess.run(
        [ensure_pbwire(), "encode-request"],
        input=json.dumps(obj).encode(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return proc.stdout

def decode_frame(blob):
    proc = subprocess.run(
        [ensure_pbwire(), "decode"],
        input=blob, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return json.loads(proc.stdout.decode())

def read_frame(sock, pending):
    while len(pending) < 4:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        pending += chunk
    n = struct.unpack(">I", pending[:4])[0]
    if n == 0 or n > MAX_FRAME:
        raise ConnectionError("bad frame length %d" % n)
    while len(pending) < 4 + n:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        pending += chunk
    blob, pending = pending[:4 + n], pending[4 + n:]
    return blob, pending
