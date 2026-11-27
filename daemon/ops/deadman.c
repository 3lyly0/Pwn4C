#include "pwn4cd.h"
#include <stdio.h>

deadman_verdict_t deadman_eval(const daemon_t *d, int64_t now_sec)
{
    if (d->idle_timeout_sec <= 0) { return DEADMAN_QUIET; }
    if (d->ctrl_client_fd < 0) { return DEADMAN_QUIET; }
    if (now_sec - d->last_activity_sec < (int64_t)d->idle_timeout_sec) {
        return DEADMAN_QUIET;
    }
    if (d->monitor_persist && d->monitor_ttl_sec > 0 && d->monitor_deadline_ms > 0) {
        return DEADMAN_CLOSE_KEEP;
    }
    return DEADMAN_CLOSE_TEARDOWN;
}

void deadman_format(deadman_verdict_t v, int idle_sec, int ttl_sec,
                    char *buf, size_t n)
{
    if (v == DEADMAN_CLOSE_KEEP) {
        (void)snprintf(buf, n,
            "dead-man: no control message for %ds — closed client; monitor persists (ttl=%ds)",
            idle_sec, ttl_sec);
        return;
    }
    if (v == DEADMAN_CLOSE_TEARDOWN) {
        (void)snprintf(buf, n,
            "dead-man: no control message for %ds — closed client and stopped monitor",
            idle_sec);
        return;
    }
    if (n > 0) { buf[0] = '\0'; }
}

void deadman_apply(daemon_t *d)
{
    deadman_verdict_t v;
    char line[160];

    v = deadman_eval(d, util_monotonic_sec());
    if (v == DEADMAN_QUIET) { return; }

    deadman_format(v, d->idle_timeout_sec, d->monitor_ttl_sec, line, sizeof(line));
    util_log("deadman", "%s", line);

    if (v == DEADMAN_CLOSE_TEARDOWN) {
        d->monitor_persist = false;
    }
    ctrl_close_client(d);
}