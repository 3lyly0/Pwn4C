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

void cmd_wifi_scan(daemon_t *d, const char *id,
                   const pwn4c_v1_WifiScanParams *p)
{
    pwn4c_v1_WifiScanData msg = pwn4c_v1_WifiScanData_init_zero;
    int dwell_ms = (p && p->has_dwell_ms) ? (int)p->dwell_ms : 4000;

    if (d->mock_mode) {
        mock_scan_fill(&msg);
        ctrl_reply_wifi_scan(d, id, &msg);
        return;
    }

    if (scan_fill(d, dwell_ms, &msg) < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR", "Wi-Fi survey failed");
        return;
    }
    ctrl_reply_wifi_scan(d, id, &msg);
}

void cmd_wifi_connect(daemon_t *d, const char *id,
                      const pwn4c_v1_WifiConnectParams *p)
{
    const char *ssid = (p && p->has_ssid) ? p->ssid : "";
    const char *psk = (p && p->has_psk) ? p->psk : "";
    const char *bssid = (p && p->has_bssid) ? p->bssid : "";
    const char *enc = (p && p->has_encryption) ? p->encryption : "";
    const char *macstr = (p && p->has_mac) ? p->mac : "";
    bool share = (p && p->has_share) ? p->share : true;

    (void)sta_fsm_start(d, id, ssid, psk, bssid, enc, macstr, share);
}

void cmd_wifi_status(daemon_t *d, const char *id)
{
    pwn4c_v1_WifiStatusData msg = pwn4c_v1_WifiStatusData_init_zero;

    if (d->mock_mode) {
        mock_sta_status_fill(&msg);
        ctrl_reply_wifi_status(d, id, &msg);
        return;
    }

    wifi_sta_fill(d, &msg);
    ctrl_reply_wifi_status(d, id, &msg);
}

void cmd_wifi_disconnect(daemon_t *d, const char *id)
{
    if (sta_fsm_busy()) {
        sta_fsm_abort(d, true);
    }
    if (d->mock_mode) {
        pwn4c_v1_WifiDisconnectData msg = pwn4c_v1_WifiDisconnectData_init_zero;
        msg.connected = false;
        msg.mock = true;
        ctrl_reply_wifi_disconnect(d, id, &msg);
        return;
    }

    if (wifi_sta_disconnect(d) < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR",
                         "Failed to remove the station profile (see logread)");
        return;
    }

    {
        pwn4c_v1_WifiDisconnectData msg = pwn4c_v1_WifiDisconnectData_init_zero;
        msg.connected = false;
        ctrl_copy_str(msg.mode, sizeof(msg.mode), "down");
        msg.mock = false;
        ctrl_reply_wifi_disconnect(d, id, &msg);
    }
}

/* ── OTA firmware upgrade (UPGRADE) ───────────────────────────────────────── */
