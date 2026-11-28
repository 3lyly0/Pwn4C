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

/* ── Command handlers ─────────────────────────────────────────────────────── */

/*
 * iface_channel_now — Operating channel of one netdev (0 when unknown).
 */
static int iface_channel_now(const char *iface)
{
    char cmd[80];
    char out[512];
    const char *p;

    if (!iface || iface[0] == '\0') { return 0; }
    (void)snprintf(cmd, sizeof(cmd), "iw dev %s info 2>/dev/null", iface);
    if (util_run_cmd_capture(cmd, out, sizeof(out), IW_TIMEOUT_SECS) != 0) {
        return 0;
    }
    p = strstr(out, "channel ");
    return p ? atoi(p + strlen("channel ")) : 0;
}

void cmd_get_status(daemon_t *d, const char *id)
{
    char     data[1400];
    char     drone_id[32];
    char     mac_str[18] = "";
    char     ap_iface[16];
    char     sta_iface[16];
    uint8_t  mac[6];
    int      cpu_temp = 0;
    int      tx_power = 0;
    int      sta_channel = 0;
    int64_t  free_ram = 0;
    int      uptime;
    uint32_t kernel_drops = 0;
    bool     monitor = (d->state == STATE_MONITORING
                     || d->state == STATE_INJECTING
                     || d->radio_mode == RADIO_MONITOR);

    (void)snprintf(drone_id, sizeof(drone_id), "pwn4c-%02x%02x",
                   d->base_mac[4], d->base_mac[5]);

    util_cpu_temp(&cpu_temp);
    util_free_ram_bytes(&free_ram);
    uptime = (int)(util_monotonic_sec() - d->start_sec);
    (void)capture_get_kernel_drops(d, &kernel_drops);

    if (radio_read_mac(d, mac) == 0) {
        util_mac_to_str(mac, mac_str, sizeof(mac_str));
    }
    if (radio_get_txpower(d, &tx_power) != 0) {
        tx_power = d->tx_power_dbm;
    }
    (void)snprintf(ap_iface, sizeof(ap_iface), "%s", d->wlan_iface);
    (void)snprintf(sta_iface, sizeof(sta_iface), "%s", radio_sta_netdev(d));
    sta_channel = iface_channel_now(sta_iface);

    (void)snprintf(data, sizeof(data),
        "{"
        "\"state\":\"%s\","
        "\"channel\":%d,"
        "\"ap_channel\":%d,"
        "\"sta_channel\":%d,"
        "\"ap_iface\":\"%s\","
        "\"sta_iface\":\"%s\","
        "\"mac\":\"%s\","
        "\"tx_power_dbm\":%d,"
        "\"monitor_active\":%s,"
        "\"monitor_persist\":%s,"
        "\"monitor_ttl_sec\":%d,"
        "\"tx_queue_depth\":%d,"
        "\"tx_queue_max\":%u,"
        "\"uptime_seconds\":%d,"
        "\"cpu_temp_celsius\":%d,"
        "\"free_ram_bytes\":%lld,"
        "\"firmware_version\":\"%s\","
        "\"drone_id\":\"%s\","
        "\"rx_frames\":%llu,"
        "\"tx_frames\":%llu,"
        "\"inject_frames\":%llu,"
        "\"inject_requested\":%llu,"
        "\"inject_dropped\":%llu,"
        "\"ring_overruns\":%llu,"
        "\"inject_failures\":%llu,"
        "\"kernel_drops\":%lu,"
        "\"iface_recoveries\":%llu"
        "}",
        monitor ? "monitor" : "idle",
        d->channel,
        iface_channel_now(ap_iface),
        sta_channel,
        ap_iface,
        sta_iface,
        mac_str,
        tx_power,
        monitor ? "true" : "false",
        d->monitor_persist ? "true" : "false",
        d->monitor_ttl_sec,
        (int)d->tx_q.count,
        TX_QUEUE_MAX,
        uptime,
        cpu_temp,
        (long long)free_ram,
        DAEMON_VERSION,
        drone_id,
        (unsigned long long)d->frames_captured,
        (unsigned long long)d->stream_seq,
        (unsigned long long)d->inject_frames,
        (unsigned long long)d->inject_requested,
        (unsigned long long)d->inject_dropped,
        (unsigned long long)d->ring_overruns,
        (unsigned long long)d->inject_failures,
        (unsigned long)kernel_drops,
        (unsigned long long)d->iface_recoveries
    );
    send_ok(d, id, data);
}
void cmd_reboot(daemon_t *d, const char *id)
{
    const char *data = "{\"message\":\"Rebooting in 2 seconds\"}";
    send_ok(d, id, data);
    util_sleep_ms(2000);
    ctrl_teardown_monitor(d);
    util_log("ctrl", "REBOOT command — executing reboot");
    (void)util_run_cmd("reboot");
}

void cmd_get_diagnostics(daemon_t *d, const char *id)
{
    char   data[1024];
    char   kver[64];
    int    uptime;
    int64_t free_bytes   = 0;
    int    cpu_temp      = 0;
    char   wlan_iface[16];

    util_get_kernel_version(kver, sizeof(kver));
    uptime = util_uptime_seconds();
    util_free_ram_bytes(&free_bytes);
    util_cpu_temp(&cpu_temp);
    (void)snprintf(wlan_iface, sizeof(wlan_iface), "%s", d->wlan_iface);

    {
        char lavg[64] = "0.00 0.00 0.00";
        (void)util_read_file("/proc/loadavg", lavg, sizeof(lavg));

        (void)snprintf(data, sizeof(data),
            "{"
            "\"kernel_version\":\"%s\","
            "\"uptime_seconds\":%d,"
            "\"load_average_raw\":\"%s\","
            "\"memory\":{"
                "\"free_bytes\":%lld"
            "},"
            "\"wireless\":{"
                "\"interface\":\"%s\","
                "\"driver\":\"mt76\","
                "\"channel\":%d"
            "}"
            "}",
            kver,
            uptime,
            lavg,
            (long long)free_bytes,
            wlan_iface,
            d->channel
        );
    }
    send_ok(d, id, data);
}

/* ── Handshake harvesting (GET_HANDSHAKES) ────────────────────────────────── */

/*
 * Reports only crackable units (complete pairs or a PMKID) so the host can
 * write hashcat lines straight away. The table survives STOP_MONITOR, so a
 * client may stop the radio and still collect what was captured.
 */
void cmd_get_handshakes(daemon_t *d, const char *id, const char *params)
{
    bool        reset  = false;
    int         offset = 0;
    const char *json;

    (void)json_get_bool(params, "reset", &reset);
    (void)json_get_int(params, "offset", &offset);

    json = hs_report(offset, reset, NULL);
    if (!json) {
        send_error(d, id, "INTERNAL_ERROR",
                   "Failed to serialise the handshake table");
        return;
    }

    send_ok(d, id, json);
}

void cmd_get_critical_frames(daemon_t *d, const char *id, const char *params)
{
    int limit = (int)CRIT_PAGE_MAX;

    if (json_get_int(params, "limit", &limit) < 0 || limit < 1 || limit > (int)CRIT_PAGE_MAX) {
        limit = (int)CRIT_PAGE_MAX;
    }
    send_ok(d, id, crit_frames_json(limit));
}

void cmd_ack_critical_frames(daemon_t *d, const char *id, const char *params)
{
    int through = 0;

    if (json_get_int(params, "through_seq", &through) < 0 || through < 0) {
        send_error(d, id, "INVALID_PARAMS",
                   "through_seq is required and must be >= 0");
        return;
    }
    send_ok(d, id, crit_ack_json((uint32_t)through));
}

/*
 * Reports every station the capture has seen, newest first, so the host can
 * list an inventory or pick a target. The table survives STOP_MONITOR, like
 * the handshake table, so a client can stop the radio and still read it.
 */
void cmd_get_clients(daemon_t *d, const char *id, const char *params)
{
    bool        reset  = false;
    int         offset = 0;
    const char *json;

    (void)json_get_bool(params, "reset", &reset);
    (void)json_get_int(params, "offset", &offset);

    json = cl_report(offset, reset, NULL);
    if (!json) {
        send_error(d, id, "INTERNAL_ERROR",
                   "Failed to serialise the client table");
        return;
    }

    send_ok(d, id, json);
}
