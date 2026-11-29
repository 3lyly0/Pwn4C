#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
INPUTS="$SCRIPT_DIR/fw-hash-inputs.txt"

cd "$REPO_ROOT"

{
    while IFS= read -r path || [ -n "$path" ]; do
        case "$path" in
            ''|'#'*) continue ;;
        esac
        git ls-files -s -- "$path"
    done < "$INPUTS"
} | LC_ALL=C sort | sha256sum | awk '{print $1}'
