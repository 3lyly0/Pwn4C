#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: make-release-manifest.sh <release-dist-dir> <tag> <daemon-version>" >&2
    exit 2
fi

DIST=$1
TAG=$2
DAEMON_VER=$3

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

[ -d "$DIST" ] || { echo "ERROR: release dist directory not found: $DIST" >&2; exit 1; }

[ -n "${OTA_SIGNING_KEY:-}" ] || {
    echo "ERROR: OTA_SIGNING_KEY is not set; refusing to sign the release manifest" >&2
    exit 1
}

case "$OTA_SIGNING_KEY" in
    *[!0-9a-f]*)
        echo "ERROR: OTA_SIGNING_KEY must be lowercase hex" >&2
        exit 1
        ;;
esac

[ "${#OTA_SIGNING_KEY}" -eq 128 ] || {
    echo "ERROR: OTA_SIGNING_KEY must be 128 hex chars (64-byte Ed25519 private key)" >&2
    exit 1
}

PROTO_VERSION=$(sed -n 's/^#define[[:space:]]\{1,\}PROTO_VERSION[[:space:]]\{1,\}\([0-9][0-9]*\).*/\1/p' \
    "$REPO_ROOT/daemon/pwn4cd.h" | head -n 1)
[ -n "$PROTO_VERSION" ] || { echo "ERROR: PROTO_VERSION not found in daemon/pwn4cd.h" >&2; exit 1; }

CLI_ASSETS="pwn4c-windows-amd64.exe pwn4c-linux-amd64 pwn4c-linux-arm64 pwn4c-darwin-amd64 pwn4c-darwin-arm64"
DAEMON_ASSET="pwn4cd-mips"
FIRMWARE_ASSET="pwn4c-firmware-mi4c-sysupgrade.bin"

for asset in $CLI_ASSETS "$DAEMON_ASSET" "$FIRMWARE_ASSET"; do
    [ -f "$DIST/$asset" ] || { echo "ERROR: missing release asset: $DIST/$asset" >&2; exit 1; }
done

TMP=$(mktemp -d "${TMPDIR:-/tmp}/pwn4c-manifest.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

SEED=$(printf '%s' "$OTA_SIGNING_KEY" | cut -c1-64)
printf '302e020100300506032b657004220420%s' "$SEED" | xxd -r -p > "$TMP/ota.der"
chmod 600 "$TMP/ota.der"

sha256_file() {
    sha256sum "$1" | awk '{print $1}'
}

sign_file() {
    openssl pkeyutl -sign -inkey "$TMP/ota.der" -keyform DER -rawin -in "$1" \
        -out "$TMP/sig.bin"
    xxd -p -c 256 "$TMP/sig.bin"
}

FW_HASH=$(sh "$SCRIPT_DIR/compute-fw-hash.sh")

WIN_SHA=$(sha256_file "$DIST/pwn4c-windows-amd64.exe")
LINUX_AMD64_SHA=$(sha256_file "$DIST/pwn4c-linux-amd64")
LINUX_ARM64_SHA=$(sha256_file "$DIST/pwn4c-linux-arm64")
DARWIN_AMD64_SHA=$(sha256_file "$DIST/pwn4c-darwin-amd64")
DARWIN_ARM64_SHA=$(sha256_file "$DIST/pwn4c-darwin-arm64")

DAEMON_SHA=$(sha256_file "$DIST/$DAEMON_ASSET")
DAEMON_SIG=$(sign_file "$DIST/$DAEMON_ASSET")
FIRMWARE_SHA=$(sha256_file "$DIST/$FIRMWARE_ASSET")
FIRMWARE_SIG=$(sign_file "$DIST/$FIRMWARE_ASSET")

MANIFEST="$DIST/release-manifest.json"

cat > "$MANIFEST" <<EOF
{
  "schema_version": 1,
  "version": "$TAG",
  "min_cli_version": "$TAG",
  "proto_version": $PROTO_VERSION,
  "fw_tree_hash": "$FW_HASH",
  "daemon_version": "$DAEMON_VER",
  "cli": {
    "windows-amd64": {"asset": "pwn4c-windows-amd64.exe", "sha256": "$WIN_SHA"},
    "linux-amd64":   {"asset": "pwn4c-linux-amd64",       "sha256": "$LINUX_AMD64_SHA"},
    "linux-arm64":   {"asset": "pwn4c-linux-arm64",       "sha256": "$LINUX_ARM64_SHA"},
    "darwin-amd64":  {"asset": "pwn4c-darwin-amd64",      "sha256": "$DARWIN_AMD64_SHA"},
    "darwin-arm64":  {"asset": "pwn4c-darwin-arm64",      "sha256": "$DARWIN_ARM64_SHA"}
  },
  "drone": {
    "daemon":   {"asset": "$DAEMON_ASSET",   "sha256": "$DAEMON_SHA",   "ed25519_sig": "$DAEMON_SIG"},
    "firmware": {"asset": "$FIRMWARE_ASSET", "sha256": "$FIRMWARE_SHA", "ed25519_sig": "$FIRMWARE_SIG"}
  }
}
EOF

sign_file "$MANIFEST" > "$DIST/release-manifest.json.sig"

echo "Wrote $MANIFEST and $DIST/release-manifest.json.sig"
