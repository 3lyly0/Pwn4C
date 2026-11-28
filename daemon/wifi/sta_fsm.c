/*
 * sta_fsm.c — Non-blocking WIFI_CONNECT. The handler returns after the
 * accepted reply. sta_fsm_tick() runs once per main-loop turn.
 * Mock mode never forks. Hardware UCI is one polled child; wifi/ifup/ifdown
 * are further polled children. Failures of those later children are ignored,
 * matching the previous script which ended in `true`.
 */
#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

enum {
    ST_IDLE = 0,
    ST_TEARDOWN,
    ST_UCI,
    ST_IFDOWN,
    ST_WIFI_DOWN,
    ST_WIFI_GAP,
    ST_WIFI_UP,
    ST_WAIT_NETDEV,
    ST_IFUP,
    ST_WAIT_ADDR,
    ST_IFDOWN2,
    ST_RETRY_GAP,
    ST_IFUP2,
    ST_SHARE
};

static struct {
    bool         active;
    bool         fail;
    bool         share;
    bool         spawned;
    bool         dhcp_retried;
    uint32_t     op_id;
    int          state;
    int          pct;
    int          mock_step;
    int64_t      state_ms;
    int64_t      mock_last_ms;
    util_child_t child;
    sta_apply_t  job;
} s;

static char s_uci[2048];

uint32_t op_alloc_id(daemon_t *d)
{
    if (d->next_op_id == UINT32_MAX) {
        d->next_op_id = 0;
    }
    d->next_op_id++;
    return d->next_op_id;
}

static void sta_emit(daemon_t *d, const char *state, int pct, bool terminal, bool ok,
                     const char *error_code, const char *message)
{
    ctrl_event_wifi_progress(d, s.op_id, state, pct, s.job.ssid, s.share,
                             terminal, ok, error_code, message, d->mock_mode);
    s.pct = pct;
}

static void sta_clear(void)
{
    util_child_release(&s.child);
    s.active = false;
    s.spawned = false;
    s.state = ST_IDLE;
}

static void sta_fail(daemon_t *d, const char *code, const char *msg)
{
    sta_emit(d, "failed", s.pct > 0 ? s.pct : 25, true, false, code, msg);
    sta_clear();
}

static void sta_succeed(daemon_t *d)
{
    d->radio_mode = RADIO_NORMAL;
    sta_emit(d, "connected", 100, true, true, "", "");
    sta_clear();
}

static void goto_state(int st)
{
    s.state = st;
    s.state_ms = util_monotonic_ms();
    s.spawned = false;
}

bool sta_fsm_busy(void)
{
    return s.active;
}

int sta_fsm_start(daemon_t *d, const char *id, const char *ssid, const char *psk,
                  const char *bssid, const char *encryption, const char *mac,
                  bool share)
{
    sta_apply_t job;
    int prep;

    if (sta_fsm_busy() || upgrade_fsm_busy()) {
        ctrl_reply_error(d, id, "ALREADY_RUNNING",
                         "a wifi or upgrade operation is already in progress");
        return -1;
    }
    prep = wifi_sta_prepare(d, ssid, psk, bssid, encryption, mac, share, &job);
    if (prep != 0) {
        ctrl_reply_error(d, id,
                         prep == -2 ? "INTERFACE_ERROR" : "INVALID_PARAMS",
                         wifi_sta_last_error());
        return -1;
    }

    memset(&s, 0, sizeof(s));
    s.child.stdout_fd = -1;
    s.job = job;
    s.share = job.share;
    s.op_id = op_alloc_id(d);
    s.active = true;
    s.mock_last_ms = util_monotonic_ms();
    s.fail = d->mock_mode && strcmp(job.ssid, "mock-fail") == 0;
    s.state = d->mock_mode ? ST_IDLE : ST_TEARDOWN;
    s.state_ms = s.mock_last_ms;

    {
        pwn4c_v1_WifiConnectData msg = pwn4c_v1_WifiConnectData_init_zero;
        msg.accepted = true;
        ctrl_copy_str(msg.op, sizeof(msg.op), "wifi_connect");
        msg.op_id = (int32_t)s.op_id;
        msg.connecting = true;
        ctrl_copy_str(msg.ssid, sizeof(msg.ssid), s.job.ssid);
        msg.share = s.share;
        msg.mock = d->mock_mode;
        ctrl_reply_wifi_connect(d, id, &msg);
    }
    return 0;
}

void sta_fsm_abort(daemon_t *d, bool notify)
{
    if (!s.active) {
        return;
    }
    if (notify) {
        sta_emit(d, "cancelled", s.pct, true, false, "", "operation cancelled");
    }
    sta_clear();
}

static bool sta_netdev_exists(const char *ifname)
{
    char path[64];
    (void)snprintf(path, sizeof(path), "/sys/class/net/%s", ifname);
    return access(path, F_OK) == 0;
}

static bool sta_has_ipv4(const char *ifname)
{
    int fd;
    struct ifreq ifr;
    struct sockaddr_in *sin;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
        close(fd);
        return false;
    }
    close(fd);
    sin = (struct sockaddr_in *)&ifr.ifr_addr;
    return sin->sin_addr.s_addr != 0;
}

/* Returns 0 to stay in this state, 1 when the state advanced, -1 on fork failure. */
static int stage_argv(char *const argv[], int next, int timeout_ms, bool fail_on_error)
{
    if (!s.spawned) {
        if (util_spawn_argv(&s.child, argv, false) != 0) {
            if (fail_on_error) {
                return -1;
            }
            goto_state(next);
            return 1;
        }
        s.spawned = true;
        s.state_ms = util_monotonic_ms();
        return 0;
    }
    if (util_child_poll(&s.child, timeout_ms, s.state_ms) == 0) {
        return 0;
    }
    {
        int code = s.child.exit_code;
        bool tout = s.child.timed_out;
        util_child_release(&s.child);
        s.spawned = false;
        if (fail_on_error && (tout || code != 0)) {
            return -1;
        }
    }
    goto_state(next);
    return 1;
}

static void sta_fsm_tick_mock(daemon_t *d)
{
    mock_op_step_t step;

    memset(&step, 0, sizeof(step));
    if (!mock_wifi_connect_step(d, &s.mock_step, &s.mock_last_ms,
                                s.share, s.fail, &step)) {
        return;
    }
    sta_emit(d, step.state, step.progress_pct, step.terminal, step.ok,
             step.error_code, step.message);
    if (step.terminal) {
        if (step.ok) {
            d->radio_mode = RADIO_NORMAL;
        }
        sta_clear();
    }
}

static void sta_fsm_tick_hw(daemon_t *d)
{
    char *ifdown[] = {"ifdown", "wan", NULL};
    char *wifi_down[] = {"wifi", "down", NULL};
    char *wifi_up[] = {"wifi", "up", NULL};
    char *ifup[] = {"ifup", "wan", NULL};
    char *share[] = {"/usr/lib/pwn4c/share.sh", "on", s.job.netdev, NULL};

    switch (s.state) {
    case ST_TEARDOWN:
        if (d->state == STATE_MONITORING || d->state == STATE_INJECTING
            || d->radio_mode == RADIO_MONITOR) {
            ctrl_teardown_monitor(d);
        }
        goto_state(ST_UCI);
        sta_emit(d, "applying", 25, false, false, "", "");
        return;

    case ST_UCI:
        if (!s.spawned) {
            if (wifi_sta_format_apply_cmd(&s.job, s_uci, sizeof(s_uci)) != 0
                || util_spawn_shell(&s.child, s_uci) != 0) {
                sta_fail(d, "INTERFACE_ERROR", "failed to apply the station profile");
                return;
            }
            s.spawned = true;
            s.state_ms = util_monotonic_ms();
            return;
        }
        if (util_child_poll(&s.child, 20000, s.state_ms) == 0) {
            return;
        }
        {
            int code = s.child.exit_code;
            bool tout = s.child.timed_out;
            util_child_release(&s.child);
            s.spawned = false;
            if (tout || code != 0) {
                sta_fail(d, "INTERFACE_ERROR", "failed to apply the station profile");
                return;
            }
        }
        goto_state(ST_IFDOWN);
        sta_emit(d, "bringing_up", 50, false, false, "", "");
        return;

    case ST_IFDOWN:
        if (stage_argv(ifdown, ST_WIFI_DOWN, 15000, false) < 0) {
            sta_fail(d, "INTERFACE_ERROR", "failed to apply the station profile");
        }
        return;
    case ST_WIFI_DOWN:
        (void)stage_argv(wifi_down, ST_WIFI_GAP, 30000, false);
        return;
    case ST_WIFI_GAP:
        if (util_monotonic_ms() - s.state_ms >= 1000) {
            goto_state(ST_WIFI_UP);
        }
        return;
    case ST_WIFI_UP:
        (void)stage_argv(wifi_up, ST_WAIT_NETDEV, 30000, false);
        return;
    case ST_WAIT_NETDEV:
        if (sta_netdev_exists(s.job.netdev)
            || util_monotonic_ms() - s.state_ms >= 20000) {
            goto_state(ST_IFUP);
        }
        return;
    case ST_IFUP:
        if (stage_argv(ifup, ST_WAIT_ADDR, 20000, false) == 1) {
            sta_emit(d, "waiting_dhcp", 75, false, false, "", "");
        }
        return;
    case ST_WAIT_ADDR:
        if (sta_has_ipv4(s.job.netdev)) {
            if (s.share) {
                goto_state(ST_SHARE);
                sta_emit(d, "sharing", 90, false, false, "", "");
            } else {
                sta_succeed(d);
            }
            return;
        }
        if (util_monotonic_ms() - s.state_ms < 20000) {
            return;
        }
        if (!s.dhcp_retried) {
            s.dhcp_retried = true;
            goto_state(ST_IFDOWN2);
            return;
        }
        if (s.share) {
            goto_state(ST_SHARE);
            sta_emit(d, "sharing", 90, false, false, "", "");
        } else {
            sta_succeed(d);
        }
        return;
    case ST_IFDOWN2:
        (void)stage_argv(ifdown, ST_RETRY_GAP, 15000, false);
        return;
    case ST_RETRY_GAP:
        if (util_monotonic_ms() - s.state_ms >= 1000) {
            goto_state(ST_IFUP2);
        }
        return;
    case ST_IFUP2:
        (void)stage_argv(ifup, ST_WAIT_ADDR, 20000, false);
        return;
    case ST_SHARE:
        if (!s.spawned) {
            if (util_spawn_argv(&s.child, share, false) != 0) {
                util_log("sta", "WIFI_CONNECT: sharing failed to start");
                sta_succeed(d);
                return;
            }
            s.spawned = true;
            s.state_ms = util_monotonic_ms();
            return;
        }
        if (util_child_poll(&s.child, 10000, s.state_ms) == 0) {
            return;
        }
        if (s.child.exit_code != 0 || s.child.timed_out) {
            util_log("sta", "WIFI_CONNECT: sharing failed (nft missing or no netfilter)");
        }
        util_child_release(&s.child);
        s.spawned = false;
        sta_succeed(d);
        return;
    default:
        return;
    }
}

void sta_fsm_tick(daemon_t *d)
{
    if (!s.active) {
        return;
    }
    if (d->mock_mode) {
        sta_fsm_tick_mock(d);
        return;
    }
    sta_fsm_tick_hw(d);
}
