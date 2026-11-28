/*
 * mock.c — Mock mode: replays canned frames and simulates hardware.
 *
 * In --mock mode, the daemon runs on x86_64 Linux (no hardware).
 * All radio operations are bypassed (MOCK_RETURN in radio.c).
 * capture_read_frame() generates synthetic 802.11 beacon frames.
 * The main loop drives everything exactly as on hardware.
 *
 * This file contains the mock-specific frame injection rate limiter
 * and any mock-only diagnostics.
 */

#include "pwn4cd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Mock frame rate: 10 frames per second = 100ms between frames */
#define MOCK_FRAME_INTERVAL_MS  100

/* Last mock frame time (monotonic ms) */
static int64_t s_last_mock_us;

/*
 * mock_tick — Called each main loop iteration when mock_mode is true
 * and monitor is active.  Generates frames at MOCK_FRAME_INTERVAL_MS rate.
 */
void mock_tick(daemon_t *d)
{
    int64_t now_us;
    int64_t delta_us;

    if (!d->mock_mode) { return; }
    if (d->state != STATE_MONITORING && d->state != STATE_INJECTING) { return; }

    now_us   = util_monotonic_us();
    delta_us = now_us - s_last_mock_us;

    if (delta_us >= (int64_t)MOCK_FRAME_INTERVAL_MS * 1000LL) {
        s_last_mock_us = now_us;
        (void)capture_read_frame(d);   /* enqueues one synthetic frame */
    }
}

/*
 * mock_run — Initialize mock state.
 */
void mock_run(daemon_t *d)
{
    s_last_mock_us = util_monotonic_us();

    /* Synthesise a base MAC if we can't read one from sysfs */
    if (d->base_mac[0] == 0 && d->base_mac[1] == 0
        && d->base_mac[2] == 0 && d->base_mac[3] == 0
        && d->base_mac[4] == 0 && d->base_mac[5] == 0) {
        d->base_mac[0] = 0x02;   /* locally administered */
        d->base_mac[1] = 0x00;
        d->base_mac[2] = 0x00;
        d->base_mac[3] = 0xca;
        d->base_mac[4] = 0xfe;
        d->base_mac[5] = 0x01;
    }

    {
        const char *env = getenv("PWN4C_MOCK_CHANNEL_DELAY_MS");
        g_mock_channel_delay_ms = (env && env[0] != '\0') ? atoi(env) : 0;
        if (g_mock_channel_delay_ms < 0) { g_mock_channel_delay_ms = 0; }
    }

    {
        const char *step_env = getenv("PWN4C_MOCK_OP_STEP_MS");
        d->mock_op_step_ms = (step_env && step_env[0] != '\0') ? atoi(step_env) : 50;
        if (d->mock_op_step_ms < 0) { d->mock_op_step_ms = 0; }
    }

    {
        const char *drop_env = getenv("PWN4C_MOCK_UDP_DROP");
        d->mock_udp_drop = (drop_env != NULL && drop_env[0] == '1' && drop_env[1] == '\0');
    }

    util_log("mock", "mock mode active — no hardware ops");
}

/*
 * mock_gap_ready — Rate-limit mock FSM steps. A zero gap advances every tick.
 */
static int mock_gap_ready(daemon_t *d, int64_t *last_ms)
{
    int64_t now = util_monotonic_ms();
    int gap = d->mock_op_step_ms;

    if (gap < 0) {
        gap = 0;
    }
    if (gap > 0 && *last_ms != 0 && (now - *last_ms) < (int64_t)gap) {
        return 0;
    }
    *last_ms = now;
    return 1;
}

int mock_wifi_connect_step(daemon_t *d, int *mock_step, int64_t *last_ms,
                           bool share, bool fail, mock_op_step_t *out)
{
    int step;

    if (!d || !mock_step || !last_ms || !out) {
        return 0;
    }
    if (!mock_gap_ready(d, last_ms)) {
        return 0;
    }
    step = *mock_step + 1;
    memset(out, 0, sizeof(*out));
    out->error_code = "";
    out->message = "";
    out->state = "applying";

    if (fail && step >= 2) {
        out->state = "failed";
        out->progress_pct = 50;
        out->terminal = true;
        out->ok = false;
        out->error_code = "INTERFACE_ERROR";
        out->message = "station profile was not applied";
        *mock_step = step;
        return 1;
    }

    switch (step) {
    case 1:
        out->state = "applying";
        out->progress_pct = 25;
        break;
    case 2:
        out->state = "bringing_up";
        out->progress_pct = 50;
        break;
    case 3:
        out->state = "waiting_dhcp";
        out->progress_pct = 75;
        break;
    case 4:
        if (share) {
            out->state = "sharing";
            out->progress_pct = 90;
            break;
        }
        out->state = "connected";
        out->progress_pct = 100;
        out->terminal = true;
        out->ok = true;
        break;
    default:
        out->state = "connected";
        out->progress_pct = 100;
        out->terminal = true;
        out->ok = true;
        break;
    }
    *mock_step = step;
    return 1;
}

int mock_upgrade_step(daemon_t *d, int *mock_step, int64_t *last_ms,
                      int bytes_total, bool fail, mock_op_step_t *out)
{
    int step;
    int total = bytes_total > 0 ? bytes_total : 1;

    if (!d || !mock_step || !last_ms || !out) {
        return 0;
    }
    if (!mock_gap_ready(d, last_ms)) {
        return 0;
    }
    step = *mock_step + 1;
    memset(out, 0, sizeof(*out));
    out->error_code = "";
    out->message = "";
    out->bytes_total = total;
    out->state = "downloading";

    if (fail && step >= 2) {
        out->state = "failed";
        out->progress_pct = 25;
        out->bytes_done = total / 4;
        out->terminal = true;
        out->ok = false;
        out->error_code = "UPGRADE_DOWNLOAD_FAILED";
        out->message = "Could not download the image from the host";
        *mock_step = step;
        return 1;
    }

    switch (step) {
    case 1:
        out->progress_pct = 25;
        out->bytes_done = total / 4;
        break;
    case 2:
        out->progress_pct = 50;
        out->bytes_done = total / 2;
        break;
    case 3:
        out->progress_pct = 75;
        out->bytes_done = (total * 3) / 4;
        break;
    case 4:
        out->state = "verifying";
        out->progress_pct = 85;
        out->bytes_done = total;
        break;
    default:
        out->state = "rebooting";
        out->progress_pct = 100;
        out->bytes_done = total;
        out->terminal = true;
        out->ok = true;
        out->rebooting = true;
        break;
    }
    *mock_step = step;
    return 1;
}

/*
 * mock_scan_fill — Canned WIFI_SCAN result used by the e2e tests and by the
 * host CLI smoke tests. Includes one hidden network with a known advertised
 * SSID length so the host-side rendering path is exercised too.
 */
void mock_scan_fill(pwn4c_v1_WifiScanData *out)
{
    pwn4c_v1_WirelessNetwork *n;

    if (!out) { return; }
    *out = (pwn4c_v1_WifiScanData)pwn4c_v1_WifiScanData_init_zero;
    out->count = 4;
    out->dwell_ms = 4000;
    out->networks_count = 4;

    n = &out->networks[0];
    (void)snprintf(n->ssid, sizeof(n->ssid), "mock-drone");
    (void)snprintf(n->bssid, sizeof(n->bssid), "02:00:00:de:ad:01");
    n->channel = 6;
    n->signal_dbm = -42;
    n->hidden = false;

    n = &out->networks[1];
    (void)snprintf(n->ssid, sizeof(n->ssid), "mock-lab-5");
    (void)snprintf(n->bssid, sizeof(n->bssid), "02:00:00:de:ad:02");
    n->channel = 11;
    n->signal_dbm = -58;
    n->hidden = false;

    n = &out->networks[2];
    n->ssid[0] = '\0';
    (void)snprintf(n->bssid, sizeof(n->bssid), "02:00:00:de:ad:03");
    n->channel = 1;
    n->signal_dbm = -64;
    n->hidden = true;
    n->ssid_len = 8;

    n = &out->networks[3];
    (void)snprintf(n->ssid, sizeof(n->ssid), "mock-open");
    (void)snprintf(n->bssid, sizeof(n->bssid), "02:00:00:de:ad:04");
    n->channel = 3;
    n->signal_dbm = -71;
    n->hidden = false;
}

/*
 * mock_sta_status_fill — Canned WIFI_STATUS result: associated with an
 * upstream AP holding a DHCP lease.
 */
void mock_sta_status_fill(pwn4c_v1_WifiStatusData *out)
{
    if (!out) { return; }
    *out = (pwn4c_v1_WifiStatusData)pwn4c_v1_WifiStatusData_init_zero;
    out->connected = true;
    (void)snprintf(out->ssid, sizeof(out->ssid), "mock-uplink");
    (void)snprintf(out->bssid, sizeof(out->bssid), "02:00:00:de:ad:09");
    (void)snprintf(out->ip, sizeof(out->ip), "192.168.1.44");
    out->channel = 11;
    (void)snprintf(out->mode, sizeof(out->mode), "sta");
    out->sharing = true;
}
