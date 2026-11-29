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
    pwn4c_v1_StatusData msg = pwn4c_v1_StatusData_init_zero;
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

    ctrl_copy_str(msg.state, sizeof(msg.state), monitor ? "monitor" : "idle");
    msg.channel = d->channel;
    msg.ap_channel = iface_channel_now(ap_iface);
    msg.sta_channel = sta_channel;
    ctrl_copy_str(msg.ap_iface, sizeof(msg.ap_iface), ap_iface);
    ctrl_copy_str(msg.sta_iface, sizeof(msg.sta_iface), sta_iface);
    ctrl_copy_str(msg.mac, sizeof(msg.mac), mac_str);
    msg.tx_power_dbm = tx_power;
    msg.monitor_active = monitor;
    msg.monitor_persist = d->monitor_persist;
    msg.monitor_ttl_sec = d->monitor_ttl_sec;
    msg.tx_queue_depth = (int32_t)d->tx_q.count;
    msg.tx_queue_max = TX_QUEUE_MAX;
    msg.uptime_seconds = uptime;
    msg.cpu_temp_celsius = cpu_temp;
    msg.free_ram_bytes = free_ram;
    ctrl_copy_str(msg.firmware_version, sizeof(msg.firmware_version),
                  DAEMON_VERSION);
    ctrl_copy_str(msg.drone_id, sizeof(msg.drone_id), drone_id);
    ctrl_copy_str(msg.fw_tree_hash, sizeof(msg.fw_tree_hash), d->fw_tree_hash);
    msg.rx_frames = d->frames_captured;
    msg.tx_frames = d->stream_seq;
    msg.has_inject_frames = true;
    msg.inject_frames = d->inject_frames;
    msg.inject_requested = d->inject_requested;
    msg.inject_dropped = d->inject_dropped;
    msg.ring_overruns = d->ring_overruns;
    msg.inject_failures = d->inject_failures;
    msg.kernel_drops = kernel_drops;
    msg.iface_recoveries = d->iface_recoveries;

    ctrl_reply_status(d, id, &msg);
}

void cmd_reboot(daemon_t *d, const char *id)
{
    pwn4c_v1_RebootData msg = pwn4c_v1_RebootData_init_zero;

    ctrl_copy_str(msg.message, sizeof(msg.message),
                  "Rebooting in 2 seconds");
    ctrl_reply_reboot(d, id, &msg);
    util_sleep_ms(2000);
    ctrl_teardown_monitor(d);
    util_log("ctrl", "REBOOT command — executing reboot");
    (void)util_run_cmd("reboot");
}

void cmd_get_diagnostics(daemon_t *d, const char *id)
{
    pwn4c_v1_DiagnosticsData msg = pwn4c_v1_DiagnosticsData_init_zero;
    char   kver[64];
    int    uptime;
    int64_t free_bytes   = 0;
    int    cpu_temp      = 0;
    char   wlan_iface[16];
    char   lavg[64] = "0.00 0.00 0.00";

    (void)cpu_temp;
    util_get_kernel_version(kver, sizeof(kver));
    uptime = util_uptime_seconds();
    util_free_ram_bytes(&free_bytes);
    util_cpu_temp(&cpu_temp);
    (void)snprintf(wlan_iface, sizeof(wlan_iface), "%s", d->wlan_iface);
    (void)util_read_file("/proc/loadavg", lavg, sizeof(lavg));

    ctrl_copy_str(msg.kernel_version, sizeof(msg.kernel_version), kver);
    msg.uptime_seconds = uptime;
    ctrl_copy_str(msg.load_average_raw, sizeof(msg.load_average_raw), lavg);
    msg.has_memory = true;
    msg.memory.free_bytes = free_bytes;
    msg.has_wireless = true;
    ctrl_copy_str(msg.wireless.interface, sizeof(msg.wireless.interface),
                  wlan_iface);
    ctrl_copy_str(msg.wireless.driver, sizeof(msg.wireless.driver), "mt76");
    msg.wireless.channel = d->channel;

    ctrl_reply_diagnostics(d, id, &msg);
}

/* ── Handshake harvesting (GET_HANDSHAKES) ────────────────────────────────── */

/*
 * Reports only crackable units (complete pairs or a PMKID) so the host can
 * write hashcat lines straight away. The table survives STOP_MONITOR, so a
 * client may stop the radio and still collect what was captured.
 */
void cmd_get_handshakes(daemon_t *d, const char *id,
                        const pwn4c_v1_GetHandshakesParams *p)
{
    pwn4c_v1_HandshakesData msg = pwn4c_v1_HandshakesData_init_zero;
    bool reset  = p ? p->reset : false;
    int  offset = p ? (int)p->offset : 0;

    if (hs_fill(&msg, offset, reset) < 0) {
        ctrl_reply_error(d, id, "INTERNAL_ERROR",
                         "Failed to serialise the handshake table");
        return;
    }
    ctrl_reply_handshakes(d, id, &msg);
}

void cmd_get_critical_frames(daemon_t *d, const char *id,
                             const pwn4c_v1_GetCriticalFramesParams *p)
{
    pwn4c_v1_CriticalFramesData msg = pwn4c_v1_CriticalFramesData_init_zero;
    int limit = (int)CRIT_PAGE_MAX;

    if (p && p->has_limit && p->limit >= 1 && p->limit <= (int)CRIT_PAGE_MAX) {
        limit = (int)p->limit;
    }
    crit_fill_page(&msg, limit);
    ctrl_reply_critical_frames(d, id, &msg);
}

void cmd_ack_critical_frames(daemon_t *d, const char *id,
                             const pwn4c_v1_AckCriticalFramesParams *p)
{
    pwn4c_v1_AckCriticalFramesData msg = pwn4c_v1_AckCriticalFramesData_init_zero;

    if (!p || !p->has_through_seq) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "through_seq is required and must be >= 0");
        return;
    }
    crit_fill_ack(&msg, p->through_seq);
    ctrl_reply_ack_critical(d, id, &msg);
}

/*
 * Reports every station the capture has seen, newest first, so the host can
 * list an inventory or pick a target. The table survives STOP_MONITOR, like
 * the handshake table, so a client can stop the radio and still read it.
 */
void cmd_get_clients(daemon_t *d, const char *id,
                     const pwn4c_v1_GetClientsParams *p)
{
    pwn4c_v1_ClientsData msg = pwn4c_v1_ClientsData_init_zero;
    bool reset  = p ? p->reset : false;
    int  offset = p ? (int)p->offset : 0;

    if (cl_fill(&msg, offset, reset) < 0) {
        ctrl_reply_error(d, id, "INTERNAL_ERROR",
                         "Failed to serialise the client table");
        return;
    }
    ctrl_reply_clients(d, id, &msg);
}
