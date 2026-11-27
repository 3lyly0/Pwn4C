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

/* ── Evil twin (START_ROGUE_AP / STOP_ROGUE_AP / GET_ROGUE_AP) ─────────────── */

void cmd_start_rogue_ap(daemon_t *d, const char *id, const char *params)
{
    char ssid[64];
    char bssid[32];
    char passphrase[80];
    int  channel = 0;
    bool hidden  = false;
    int  rc;

    if (d->rogue.active) {
        send_error(d, id, "ALREADY_RUNNING", "A rogue AP is already running");
        return;
    }

    if (json_get_str(params, "ssid", ssid, sizeof(ssid)) < 0) {
        send_error(d, id, "INVALID_PARAMS", "Missing ssid parameter");
        return;
    }
    if (json_get_str(params, "bssid", bssid, sizeof(bssid)) < 0) {
        send_error(d, id, "INVALID_PARAMS", "Missing bssid parameter");
        return;
    }
    if (json_get_int(params, "channel", &channel) < 0) {
        send_error(d, id, "INVALID_PARAMS", "Missing channel parameter");
        return;
    }

    /* An absent or empty passphrase means an open twin. */
    passphrase[0] = '\0';
    (void)json_get_str(params, "passphrase", passphrase, sizeof(passphrase));
    (void)json_get_bool(params, "hidden", &hidden);

    rc = rogue_start(d, ssid, bssid, channel, passphrase, hidden);
    if (rc != 0) {
        send_error(d, id, (rc == -1) ? "INVALID_PARAMS" : "INTERFACE_ERROR",
                   rogue_error());
        return;
    }

    send_ok(d, id, rogue_report(d));
}

void cmd_stop_rogue_ap(daemon_t *d, const char *id)
{
    /* Idempotent: a client may clean up after a crash or a lost connection. */
    (void)rogue_stop(d);
    send_ok(d, id, rogue_report(d));
}

void cmd_get_rogue_ap(daemon_t *d, const char *id)
{
    send_ok(d, id, rogue_report(d));
}

/* ── Wi-Fi management (WIFI_SCAN / WIFI_CONNECT / WIFI_STATUS / DISCONNECT)  */

