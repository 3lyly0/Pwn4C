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

void cmd_wifi_scan(daemon_t *d, const char *id, const char *params)
{
    int dwell_ms = 4000;

    (void)json_get_int(params, "dwell_ms", &dwell_ms);

    if (d->mock_mode) {
        char data[512];
        mock_scan_json(data, sizeof(data));
        send_ok(d, id, data);
        return;
    }

    /* Survey response can hold up to SCAN_MAX_NETS entries: static buffer */
    static char scan_json[8192];
    if (scan_run(d, dwell_ms, scan_json, sizeof(scan_json)) < 0) {
        send_error(d, id, "INTERFACE_ERROR", "Wi-Fi survey failed");
        return;
    }
    send_ok(d, id, scan_json);
}

void cmd_wifi_connect(daemon_t *d, const char *id, const char *params)
{
    char ssid[SCAN_SSID_MAX + 2];
    char psk[80];
    char bssid[32];
    char enc[32];
    char macstr[18];
    char esc_ssid[SCAN_SSID_MAX * 2 + 2];
    char data[192];
    bool share = true;

    if (d->mock_mode) {
        send_ok(d, id, "{\"connecting\":true,\"mock\":true}");
        return;
    }

    if (json_get_str(params, "ssid", ssid, sizeof(ssid)) < 0
        || ssid[0] == '\0') {
        send_error(d, id, "INVALID_PARAMS", "Missing ssid parameter");
        return;
    }
    (void)json_get_str(params, "psk", psk, sizeof(psk));
    (void)json_get_str(params, "bssid", bssid, sizeof(bssid));
    (void)json_get_str(params, "encryption", enc, sizeof(enc));
    (void)json_get_str(params, "mac", macstr, sizeof(macstr));
    /* Absent means "share" (the CLI default); the wire value is a boolean. */
    if (json_get_bool(params, "share", &share) < 0) {
        share = true;
    }

    if (wifi_sta_connect(d, ssid, psk, bssid, enc, macstr, share) < 0) {
        send_error(d, id, "INTERFACE_ERROR",
                   "Failed to configure the station profile (see logread)");
        return;
    }

    util_json_escape(ssid, esc_ssid, sizeof(esc_ssid));
    (void)snprintf(data, sizeof(data),
        "{\"connecting\":true,\"ssid\":\"%s\",\"share\":%s}",
        esc_ssid, share ? "true" : "false");
    send_ok(d, id, data);
}

void cmd_wifi_status(daemon_t *d, const char *id)
{
    if (d->mock_mode) {
        char data[256];
        mock_sta_status_json(data, sizeof(data));
        send_ok(d, id, data);
        return;
    }

    static char sta_json[512];
    (void)wifi_sta_status(d, sta_json, sizeof(sta_json));
    send_ok(d, id, sta_json);
}

void cmd_wifi_disconnect(daemon_t *d, const char *id)
{
    if (d->mock_mode) {
        send_ok(d, id, "{\"connected\":false,\"mock\":true}");
        return;
    }

    if (wifi_sta_disconnect(d) < 0) {
        send_error(d, id, "INTERFACE_ERROR",
                   "Failed to remove the station profile (see logread)");
        return;
    }
    send_ok(d, id, "{\"connected\":false,\"mode\":\"down\"}");
}

/* ── OTA firmware upgrade (UPGRADE) ───────────────────────────────────────── */

#define UPGRADE_TMP_PATH    "/tmp/pwn4c-upgrade.bin"
#define UPGRADE_MIN_BYTES   (512u * 1024u)
#define UPGRADE_MAX_BYTES   (8u * 1024u * 1024u)

