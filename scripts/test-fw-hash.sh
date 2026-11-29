#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

HASH1=$(sh scripts/compute-fw-hash.sh)
HASH2=$(sh scripts/compute-fw-hash.sh)
[ "$HASH1" = "$HASH2" ] || { echo "FAIL: not stable"; exit 1; }

TMP="firmware/.test-$$"
cleanup() {
    git rm -f --ignore-unmatch --cached "$TMP" >/dev/null 2>&1 || true
    rm -f "$TMP"
}
trap cleanup EXIT INT TERM

touch daemon/main.c
HASH3=$(sh scripts/compute-fw-hash.sh)
[ "$HASH1" = "$HASH3" ] || { echo "FAIL: daemon/ affected hash"; exit 1; }

echo test > "$TMP"
git add "$TMP"
HASH4=$(sh scripts/compute-fw-hash.sh)
[ "$HASH1" != "$HASH4" ] || { echo "FAIL: firmware/ change not detected"; exit 1; }

echo "PASS"
