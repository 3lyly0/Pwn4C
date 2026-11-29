#!/bin/sh

DAEMON=/usr/sbin/pwn4cd
MARKER=/etc/pwn4c.initialized
PROVISION=/usr/lib/pwn4c/provision.sh
MAX_WAIT=${PWN4C_LAUNCH_WAIT:-60}

wait_for() {
    n=0
    while [ "$n" -lt "$MAX_WAIT" ]; do
        "$@" && return 0
        sleep 1
        n=$((n + 1))
    done
    return 1
}

overlay_ready() {
    grep -qs ' /overlay ' /proc/mounts
}

marker_ready() {
    [ ! -f "$PROVISION" ] || [ -e "$MARKER" ]
}

if ! wait_for overlay_ready; then
    logger -t pwn4cd "launcher: /overlay not mounted after ${MAX_WAIT}s"
fi
if ! wait_for marker_ready; then
    logger -t pwn4cd "launcher: provisioning marker missing after ${MAX_WAIT}s"
fi

exec "$DAEMON" "$@"
