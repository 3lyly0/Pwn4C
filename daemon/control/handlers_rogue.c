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

void cmd_start_rogue_ap(daemon_t *d, const char *id,
                        const pwn4c_v1_StartRogueApParams *p)
{
    const char *ssid;
    const char *bssid;
    const char *passphrase;
    int  channel;
    bool hidden;
    int  rc;

    if (d->rogue.active) {
        ctrl_reply_error(d, id, "ALREADY_RUNNING",
                         "A rogue AP is already running");
        return;
    }

    if (!p || !p->has_ssid || p->ssid[0] == '\0') {
        ctrl_reply_error(d, id, "INVALID_PARAMS", "Missing ssid parameter");
        return;
    }
    if (!p->has_bssid || p->bssid[0] == '\0') {
        ctrl_reply_error(d, id, "INVALID_PARAMS", "Missing bssid parameter");
        return;
    }
    if (!p->has_channel) {
        ctrl_reply_error(d, id, "INVALID_PARAMS", "Missing channel parameter");
        return;
    }

    ssid = p->ssid;
    bssid = p->bssid;
    channel = (int)p->channel;
    /* An absent or empty passphrase means an open twin. */
    passphrase = p->has_passphrase ? p->passphrase : "";
    hidden = p->has_hidden ? p->hidden : false;

    rc = rogue_start(d, ssid, bssid, channel, passphrase, hidden);
    if (rc != 0) {
        ctrl_reply_error(d, id, (rc == -1) ? "INVALID_PARAMS" : "INTERFACE_ERROR",
                         rogue_error());
        return;
    }

    {
        pwn4c_v1_RogueApData msg = pwn4c_v1_RogueApData_init_zero;
        rogue_fill(d, &msg);
        ctrl_reply_rogue_ap(d, id, &msg);
    }
}

void cmd_stop_rogue_ap(daemon_t *d, const char *id)
{
    pwn4c_v1_RogueApData msg = pwn4c_v1_RogueApData_init_zero;

    /* Idempotent: a client may clean up after a crash or a lost connection. */
    (void)rogue_stop(d);
    rogue_fill(d, &msg);
    ctrl_reply_rogue_ap(d, id, &msg);
}

void cmd_get_rogue_ap(daemon_t *d, const char *id)
{
    pwn4c_v1_RogueApData msg = pwn4c_v1_RogueApData_init_zero;

    rogue_fill(d, &msg);
    ctrl_reply_rogue_ap(d, id, &msg);
}

/* ── Wi-Fi management (WIFI_SCAN / WIFI_CONNECT / WIFI_STATUS / DISCONNECT)  */
