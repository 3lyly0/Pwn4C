#!/bin/sh
# audit_shell_spawns.sh — Fail CI if hot-path C files contain shell spawns.
# Usage: ./audit_shell_spawns.sh

set -e

ROOT="$(dirname "$0")/.."
HOT_PATHS="radio ops capture critical control/handlers_monitor.c control/handlers_inject.c control/handlers_radio.c"
FORBIDDEN="sh -c|system\(|popen\(|util_run_cmd\("

VIOLATIONS=0

for dir_or_file in $HOT_PATHS; do
    path="$ROOT/$dir_or_file"
    if [ -d "$path" ]; then
        # Directory: check all .c files except detect.c and fallback_exec.c
        for f in "$path"/*.c; do
            [ -f "$f" ] || continue
            base=$(basename "$f")
            [ "$base" = "detect.c" ] && continue
            [ "$base" = "fallback_exec.c" ] && continue
            if grep -E "$FORBIDDEN" "$f" >/dev/null 2>&1; then
                echo "FAIL: $f contains shell spawn"
                VIOLATIONS=$((VIOLATIONS + 1))
            fi
            if [ "$dir_or_file" = "critical" ]; then
                if grep -E 'malloc\(|calloc\(|realloc\(|strdup\(' "$f" >/dev/null 2>&1; then
                    echo "FAIL: $f allocates on the critical-frame path"
                    VIOLATIONS=$((VIOLATIONS + 1))
                fi
            fi
        done
    elif [ -f "$path" ]; then
        # Single file
        if grep -E "$FORBIDDEN" "$path" >/dev/null 2>&1; then
            echo "FAIL: $path contains shell spawn"
            VIOLATIONS=$((VIOLATIONS + 1))
        fi
    fi
done

if [ $VIOLATIONS -gt 0 ]; then
    echo "ERROR: $VIOLATIONS hot-path file(s) contain shell spawns"
    exit 1
fi

echo "PASS: no shell spawns in hot paths"
exit 0
