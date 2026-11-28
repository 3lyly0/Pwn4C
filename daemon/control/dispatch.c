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

/*
 * ctrl_handle_line — Dispatch a complete JSON line.
 */
int ctrl_handle_line(daemon_t *d, const char *line)
{
    char cmd[64];
    char id[64];
    char params_buf[JSON_BUF_LEN];
    const char *params;

    d->last_activity_sec = util_monotonic_sec();

    if (json_get_str(line, "command", cmd, sizeof(cmd)) < 0) {
        if (json_get_str(line, "id", id, sizeof(id)) < 0) {
            (void)snprintf(id, sizeof(id), "unknown");
        }
        send_error(d, id, "INVALID_COMMAND", "Missing command field");
        return 0;
    }

    if (json_get_str(line, "id", id, sizeof(id)) < 0) {
        (void)snprintf(id, sizeof(id), "unknown");
    }
    /* Sanitize id */
    {
        size_t ri, wi;
        for (ri = 0, wi = 0; id[ri] != '\0'; ri++) {
            if (id[ri] != '"' && id[ri] != '\\') {
                id[wi++] = id[ri];
            }
        }
        id[wi] = '\0';
    }

    /* Extract params object as raw text */
    params = strstr(line, "\"params\"");
    if (params) {
        params = strchr(params, '{');
    }
    if (params) {
        size_t plen = strlen(params);
        if (plen >= sizeof(params_buf)) { plen = sizeof(params_buf) - 1; }
        memcpy(params_buf, params, plen);
        params_buf[plen] = '\0';
    } else {
        params_buf[0] = '\0';
    }
    params = params_buf;

    util_log("ctrl", "cmd=%s id=%s", cmd, id);

    /* Unauthenticated handshake commands (§4.1) */
    if (strcmp(cmd, "GET_CHALLENGE") == 0) {
        cmd_get_challenge(d, id);
        return 0;
    } else if (strcmp(cmd, "AUTH") == 0) {
        cmd_auth(d, id, params);
        return 0;
    }

    /* Enforce PSK authentication before privileged commands (§4.1) */
    if (d->psk_required && !d->client_authed) {
        send_error(d, id, "AUTH_REQUIRED",
                   "Authentication required: call GET_CHALLENGE and AUTH first");
        return 0;
    }

    if (strcmp(cmd, "GET_STATUS") == 0) {
        cmd_get_status(d, id);
    } else if (strcmp(cmd, "START_MONITOR") == 0) {
        cmd_start_monitor(d, id, params);
    } else if (strcmp(cmd, "STOP_MONITOR") == 0) {
        cmd_stop_monitor(d, id);
    } else if (strcmp(cmd, "RESTORE_NORMAL") == 0) {
        cmd_restore_normal(d, id);
    } else if (strcmp(cmd, "SET_CHANNEL") == 0) {
        cmd_set_channel(d, id, params);
    } else if (strcmp(cmd, "SET_FILTER") == 0) {
        cmd_set_filter(d, id, params);
    } else if (strcmp(cmd, "HOP_START") == 0) {
        cmd_hop_start(d, id, params);
    } else if (strcmp(cmd, "HOP_STOP") == 0) {
        cmd_hop_stop(d, id);
    } else if (strcmp(cmd, "SEND_INJECTION") == 0) {
        cmd_send_injection(d, id, params);
    } else if (strcmp(cmd, "SET_TX_POWER") == 0) {
        cmd_set_tx_power(d, id, params);
    } else if (strcmp(cmd, "SET_MAC") == 0) {
        cmd_set_mac(d, id, params);
    } else if (strcmp(cmd, "REBOOT") == 0) {
        cmd_reboot(d, id);
    } else if (strcmp(cmd, "GET_DIAGNOSTICS") == 0) {
        cmd_get_diagnostics(d, id);
    } else if (strcmp(cmd, "GET_HANDSHAKES") == 0) {
        cmd_get_handshakes(d, id, params);
    } else if (strcmp(cmd, "GET_CRITICAL_FRAMES") == 0) {
        cmd_get_critical_frames(d, id, params);
    } else if (strcmp(cmd, "ACK_CRITICAL_FRAMES") == 0) {
        cmd_ack_critical_frames(d, id, params);
    } else if (strcmp(cmd, "GET_CLIENTS") == 0) {
        cmd_get_clients(d, id, params);
    } else if (strcmp(cmd, "START_ROGUE_AP") == 0) {
        cmd_start_rogue_ap(d, id, params);
    } else if (strcmp(cmd, "STOP_ROGUE_AP") == 0) {
        cmd_stop_rogue_ap(d, id);
    } else if (strcmp(cmd, "GET_ROGUE_AP") == 0) {
        cmd_get_rogue_ap(d, id);
    } else if (strcmp(cmd, "WIFI_SCAN") == 0) {
        cmd_wifi_scan(d, id, params);
    } else if (strcmp(cmd, "WIFI_CONNECT") == 0) {
        cmd_wifi_connect(d, id, params);
    } else if (strcmp(cmd, "WIFI_STATUS") == 0) {
        cmd_wifi_status(d, id);
    } else if (strcmp(cmd, "WIFI_DISCONNECT") == 0) {
        cmd_wifi_disconnect(d, id);
    } else if (strcmp(cmd, "UPGRADE") == 0) {
        cmd_upgrade(d, id, params);
    } else {
        send_error(d, id, "INVALID_COMMAND", "Unknown command name");
    }

    return 0;
}
