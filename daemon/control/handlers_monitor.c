#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>

#include "control/internal.h"

/* ── Monitor teardown ─────────────────────────────────────────────────────── */

/* Bounded window given to queued injection frames before teardown (§deauth) */
#define TX_FLUSH_MAX_MS   2000
/* Driver settle time after the queue is empty, before the radio is touched   */
#define TX_SETTLE_MS      100

/*
 * tx_queue_flush_wait — Give pending injection frames a bounded window to
 * leave the air, then drop whatever is left. Tearing the interface down while
 * frames are still queued for paced transmission is the one sequence mt76x8
 * does not tolerate: the drone ends up restarting right after a deauth burst
 * that is followed by an immediate client disconnect.
 */
static void tx_queue_flush_wait(daemon_t *d, int max_wait_ms)
{
    int64_t deadline = util_monotonic_ms() + max_wait_ms;

    while (d->tx_q.count > 0) {
        if (!d->mock_mode && d->tx_fd < 0) { break; }  /* no socket: drop */
        if (util_monotonic_ms() >= deadline) { break; }
        (void)tx_queue_drain_step(d);
        util_sleep_ms(2);
    }
    memset(&d->tx_q, 0, sizeof(d->tx_q));
}

/*
 * ctrl_teardown_monitor — Shared teardown path for STOP_MONITOR,
 * RESTORE_NORMAL, REBOOT, control-client disconnect and SIGTERM. Drains
 * pending injection frames, gives the driver a short settle window, then
 * closes the capture/stream/injection sockets and restores the radio mode.
 */
void ctrl_teardown_monitor(daemon_t *d)
{
    /* The twin lives on its own vif but shares the phy, so it has to go before
     * the radio is restored. This also covers STOP_MONITOR, the TTL expiry and
     * daemon shutdown, where no monitor may be active at all. */
    if (d->rogue.active) { (void)rogue_stop(d); }

    if (d->state != STATE_MONITORING && d->state != STATE_INJECTING
        && d->radio_mode != RADIO_MONITOR) { return; }

    d->monitor_persist     = false;
    d->monitor_ttl_sec     = 0;
    d->monitor_deadline_ms = 0;
    d->hop_enabled = false;
    if (!d->mock_mode) {
        util_trace("teardown", "start tx_queue=%d", d->tx_q.count);
    }
    tx_queue_flush_wait(d, TX_FLUSH_MAX_MS);
    util_sleep_ms(TX_SETTLE_MS);
    capture_close(d);
    stream_close(d);
    tx_close(d);
    util_sleep_ms(150);
    if (radio_exit_monitor(d) < 0) {
        util_log("ctrl", "monitor teardown: radio_exit_monitor partial failure");
        util_trace("teardown", "radio-exit FAILED");
    } else {
        util_log("ctrl", "monitor stopped — radio %s",
                 d->radio_mode == RADIO_NORMAL ? "restored to NORMAL"
                                               : "left DOWN");
    }
}
void cmd_start_monitor(daemon_t *d, const char *id,
                       const pwn4c_v1_StartMonitorParams *p)
{
    int  channel = (p && p->has_channel) ? (int)p->channel : 1;
    bool persist = (p && p->has_persist) ? p->persist : false;
    int  ttl_sec = (p && p->has_ttl_sec) ? (int)p->ttl_sec : 0;
    char stream_target[48];

    if (d->state == STATE_MONITORING || d->state == STATE_INJECTING) {
        ctrl_reply_error(d, id, "ALREADY_MONITORING",
                   "Monitor mode is already active");
        return;
    }

    /* The twin owns the phy's AP side; a fresh capture session would move the
     * channel out from under hostapd. */
    if (d->rogue.active) {
        ctrl_reply_error(d, id, "ROGUE_AP_ACTIVE",
                   "A rogue AP is running; stop it before starting monitor mode");
        return;
    }

    /* Optional channel param */
    if (channel < CHAN_MIN || channel > CHAN_MAX) {
        ctrl_reply_error(d, id, "INVALID_CHANNEL",
                         "Channel outside allowed range (1-13)");
        return;
    }

    /* ht_mode: only HT20 supported; warn if other requested but continue */
    if (p && p->has_ht_mode && strcmp(p->ht_mode, "HT20") != 0) {
        util_log("ctrl", "ht_mode %s unsupported; forcing HT20", p->ht_mode);
    }

    /* Enter monitor mode */
    if (radio_enter_monitor(d, channel) < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR",
                   "Failed to configure monitor mode");
        return;
    }

    /* Open capture socket */
    if (capture_open(d) < 0) {
        (void)radio_exit_monitor(d);
        ctrl_reply_error(d, id, "INTERFACE_ERROR",
                   "Failed to open capture socket");
        return;
    }

    /* Open stream socket */
    if (stream_open(d) < 0) {
        d->hop_enabled = false;
        capture_close(d);
        (void)radio_exit_monitor(d);
        ctrl_reply_error(d, id, "INTERFACE_ERROR",
                   "Failed to open stream socket");
        return;
    }

    /* Record monitor start time for timestamp_us */
    util_clock_gettime_sec(&d->monitor_start_sec, &d->monitor_start_nsec);
    d->state          = STATE_MONITORING;
    d->channel        = channel;
    d->frames_captured = 0;
    d->frames_dropped  = 0;
    d->drops_reported  = 0;
    d->drops_report_ms = 0;
    d->stream_seq      = 0;

    /* A new session starts with an empty harvest and client table: results
     * from the previous capture stay readable until the next START_MONITOR. */
    hs_reset();
    crit_reset();
    cl_reset();

    /*
     * Session lifetime.  `persist` keeps the radio capturing after this
     * control client goes away (useful for a detached listen); `ttl_sec`
     * guarantees the radio is restored even if nobody ever reconnects.
     */
    (void)persist;
    (void)ttl_sec;
    d->monitor_persist = persist;
    if (ttl_sec < 0) { ttl_sec = 0; }
    if (ttl_sec > 86400) { ttl_sec = 86400; }
    d->monitor_ttl_sec = ttl_sec;
    d->monitor_deadline_ms = (ttl_sec > 0)
        ? util_monotonic_ms() + (int64_t)ttl_sec * 1000LL : 0;

    /* Apply BPF frame filter if requested in start params (§3.4) */
    {
        bool mgmt_only = (p && p->has_mgmt_only) ? p->mgmt_only : false;
        uint8_t bssid[6];
        bool has_bssid = false;

        if (p && p->has_bssid && p->bssid[0] != '\0') {
            if (util_parse_mac(p->bssid, bssid) == 0) {
                has_bssid = true;
            }
        }
        if (mgmt_only || has_bssid) {
            (void)capture_set_filter(d, mgmt_only, has_bssid ? bssid : NULL);
        }
    }

    /* Build stream target string for response */
    {
        struct in_addr ia;
        ia.s_addr = d->host_ip;
        (void)snprintf(stream_target, sizeof(stream_target), "%s:%d",
                       inet_ntoa(ia), STREAM_PORT);
    }

    {
        pwn4c_v1_StartMonitorData msg = pwn4c_v1_StartMonitorData_init_zero;
        msg.monitor_active = true;
        msg.channel = channel;
        ctrl_copy_str(msg.stream_target, sizeof(msg.stream_target),
                      stream_target);
        msg.persist = d->monitor_persist;
        msg.ttl_sec = d->monitor_ttl_sec;
        ctrl_reply_start_monitor(d, id, &msg);
    }
}

void cmd_stop_monitor(daemon_t *d, const char *id)
{
    pwn4c_v1_StopMonitorData msg = pwn4c_v1_StopMonitorData_init_zero;

    if (d->state != STATE_MONITORING && d->state != STATE_INJECTING
        && d->radio_mode != RADIO_MONITOR) {
        ctrl_reply_error(d, id, "NOT_MONITORING",
                         "Monitor mode is not active");
        return;
    }

    ctrl_teardown_monitor(d);

    d->state = STATE_CONNECTED;

    msg.monitor_active = false;
    msg.frames_captured = d->frames_captured;
    msg.frames_dropped = d->frames_dropped;
    ctrl_reply_stop_monitor(d, id, &msg);
}

void cmd_set_filter(daemon_t *d, const char *id,
                    const pwn4c_v1_SetFilterParams *p)
{
    uint8_t bssid[6];
    bool has_bssid = false;
    bool mgmt_only = (p && p->has_mgmt_only) ? p->mgmt_only : false;
    bool reset = (p && p->has_reset) ? p->reset : false;

    if (reset) {
        pwn4c_v1_SetFilterData msg = pwn4c_v1_SetFilterData_init_zero;
        (void)capture_set_filter(d, false, NULL);
        msg.filter_active = false;
        ctrl_reply_set_filter(d, id, &msg);
        return;
    }

    if (p && p->has_bssid && p->bssid[0] != '\0') {
        if (util_parse_mac(p->bssid, bssid) < 0) {
            ctrl_reply_error(d, id, "INVALID_BSSID",
                             "Malformed BSSID MAC address");
            return;
        }
        has_bssid = true;
    }

    if (capture_set_filter(d, mgmt_only, has_bssid ? bssid : NULL) < 0) {
        ctrl_reply_error(d, id, "FILTER_ERROR",
                         "Failed to attach BPF filter");
        return;
    }

    {
        pwn4c_v1_SetFilterData msg = pwn4c_v1_SetFilterData_init_zero;
        msg.filter_active = d->filter_active;
        msg.mgmt_only = d->filter_mgmt_only;
        msg.bssid_filtered = d->filter_bssid_set;
        ctrl_reply_set_filter(d, id, &msg);
    }
}
