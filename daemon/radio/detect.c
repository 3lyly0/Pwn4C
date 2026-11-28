#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/nl80211.h>

#if defined(HAVE_LIBNL_TINY)
#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>
#endif
#include "radio/internal.h"

/*
 * iface_type — nl80211 mode string ("AP", "managed", "monitor", ...) for a
 * netdev, or -1 when the interface is gone / iw is unavailable.
 *
 * NOTE: This function uses util_run_cmd_capture with a shell redirect
 * (2>/dev/null).  It is called only during radio_detect_ifaces, which runs
 * once at startup and once per monitor enter/exit (cold path).  Phase 4
 * allows shell spawns on cold paths; Phase 5+ may replace this with sysfs
 * reads or a util_run_exec_capture variant.
 */
static int iface_type(const char *ifname, char *type, size_t typesz)
{
    char cmd[80];
    char out[512];
    const char *p;
    size_t i = 0;

    if (!ifname || !type || typesz == 0) { return -1; }
    type[0] = '\0';
    (void)snprintf(cmd, sizeof(cmd), "iw dev %s info 2>/dev/null", ifname);
    if (util_run_cmd_capture(cmd, out, sizeof(out), IW_TIMEOUT_SECS) != 0) {
        return -1;
    }
    p = strstr(out, "type ");
    if (!p) { return -1; }
    p += strlen("type ");
    while (p[i] != '\0' && p[i] != '\n' && p[i] != ' ' && i + 1 < typesz) {
        type[i] = p[i];
        i++;
    }
    type[i] = '\0';
    return type[0] != '\0' ? 0 : -1;
}

/*
 * radio_detect_ifaces — Resolve the AP/monitor and station netdev names.
 *
 * OpenWrt 23.05 creates `phy0-ap0` and `phy0-sta0`; older images used `wlan0`.
 * Guessing either name breaks MAC changes, TX power and `wpa_cli` with ENODEV,
 * so the names are read from `iw dev` instead.  `--iface` always wins for the
 * AP-side netdev; the station netdev is always auto-detected.
 */
int radio_detect_ifaces(daemon_t *d)
{
    char out[1024];
    char names[8][IFNAMSIZ];
    int  n = 0;
    int  i;
    char ap[IFNAMSIZ]  = "";
    char sta[IFNAMSIZ] = "";
    const char *p;

    if (d->mock_mode) { return 0; }

    if (util_run_cmd_capture("iw dev 2>/dev/null", out, sizeof(out),
                             IW_TIMEOUT_SECS) != 0) {
        return -1;
    }

    p = out;
    while (p != NULL && *p != '\0' && n < 8) {
        const char *q = strstr(p, "Interface ");
        size_t j = 0;

        if (!q) { break; }
        q += strlen("Interface ");
        while (q[j] != '\0' && q[j] != '\n' && q[j] != ' ' && j + 1 < IFNAMSIZ) {
            names[n][j] = q[j];
            j++;
        }
        names[n][j] = '\0';
        if (j > 0) { n++; }
        p = q + j;
    }

    for (i = 0; i < n; i++) {
        char type[24];

        if (iface_type(names[i], type, sizeof(type)) != 0) { continue; }

        if (ap[0] == '\0'
            && (strcmp(type, "AP") == 0 || strcmp(type, "monitor") == 0
                || strcmp(type, "P2P-GO") == 0)) {
            /* %.15s: gcc 12 cannot prove names[i] is NUL-terminated inside
             * IFNAMSIZ and flags a truncation that cannot happen. */
            (void)snprintf(ap, sizeof(ap), "%.15s", names[i]);
        }
        if (sta[0] == '\0'
            && (strcmp(type, "managed") == 0 || strcmp(type, "station") == 0)) {
            (void)snprintf(sta, sizeof(sta), "%.15s", names[i]);
        }
    }

    if (!d->cli_iface && ap[0] != '\0') {
        (void)snprintf(d->wlan_iface, sizeof(d->wlan_iface), "%s", ap);
    } else if (!d->cli_iface && n > 0 && if_nametoindex(d->wlan_iface) == 0) {
        /* No AP interface (monitor/sta-only image): take the first netdev. */
        (void)snprintf(d->wlan_iface, sizeof(d->wlan_iface), "%s", names[0]);
    }

    if (sta[0] != '\0') {
        (void)snprintf(d->sta_iface, sizeof(d->sta_iface), "%s", sta);
    } else if (d->sta_iface[0] == '\0') {
        (void)snprintf(d->sta_iface, sizeof(d->sta_iface), "%s",
                       STA_IFACE_DEFAULT);
    }

    /* A leftover monitor vif may hide the AP type; keep the configured name. */
    if (if_nametoindex(d->wlan_iface) == 0 && n > 0) {
        (void)snprintf(d->wlan_iface, sizeof(d->wlan_iface), "%s", names[0]);
    }

    util_log("radio", "interfaces: ap=%s sta=%s", d->wlan_iface, d->sta_iface);
    return 0;
}

/*
 * radio_sta_netdev — Current station netdev name.
 *
 * netifd destroys/recreates `phy0-sta0` on every `wifi reload`, so the name
 * cached at start-up may be stale.  Re-scan when the cached netdev is gone.
 */
const char *radio_sta_netdev(daemon_t *d)
{
    char out[1024];
    const char *p;

    if (d->sta_iface[0] != '\0' && if_nametoindex(d->sta_iface) != 0) {
        return d->sta_iface;
    }
    if (d->mock_mode) { return d->sta_iface; }

    if (util_run_cmd_capture("iw dev 2>/dev/null", out, sizeof(out),
                             IW_TIMEOUT_SECS) == 0) {
        p = out;
        while (p != NULL && *p != '\0') {
            const char *q = strstr(p, "Interface ");
            char name[IFNAMSIZ];
            char type[24];
            size_t j = 0;

            if (!q) { break; }
            q += strlen("Interface ");
            while (q[j] != '\0' && q[j] != '\n' && q[j] != ' '
                   && j + 1 < IFNAMSIZ) {
                name[j] = q[j];
                j++;
            }
            name[j] = '\0';
            if (j > 0 && iface_type(name, type, sizeof(type)) == 0
                && (strcmp(type, "managed") == 0
                    || strcmp(type, "station") == 0)) {
                (void)snprintf(d->sta_iface, sizeof(d->sta_iface), "%s", name);
                return d->sta_iface;
            }
            p = q + j;
        }
    }
    return d->sta_iface;
}

/*
 * radio_get_channel — Channel actually configured on the AP/monitor netdev.
 * Returns -1 when iw cannot report it (the caller then trusts its own value).
 */
int radio_get_channel(daemon_t *d, int *channel)
{
    char cmd[80];
    char out[512];
    const char *p;

    if (!channel) { return -1; }
    *channel = 0;
    /* Use util_run_cmd_capture for now; the shell redirect 2>/dev/null
     * suppresses errors when the interface is down.  A full argv replacement
     * requires a capture variant that accepts argv[] instead of a shell
     * command string.  For Phase 4, we accept this one shell invocation on
     * the GET_STATUS cold path (channel is cached, so this is rarely called). */
    (void)snprintf(cmd, sizeof(cmd), "iw dev %s info 2>/dev/null",
                   d->wlan_iface);
    if (util_run_cmd_capture(cmd, out, sizeof(out), IW_TIMEOUT_SECS) != 0) {
        return -1;
    }
    p = strstr(out, "channel ");
    if (!p) { return -1; }
    *channel = atoi(p + strlen("channel "));
    return *channel > 0 ? 0 : -1;
}

/*
 * radio_get_txpower — Current TX power in dBm from `iw dev ... info`.
 * Returns -1 when unknown (interface down, old iw, mock mode).
 */
int radio_get_txpower(daemon_t *d, int *dbm)
{
    char cmd[80];
    char out[512];
    const char *p;

    if (!dbm) { return -1; }
    *dbm = 0;
    /* Same as radio_get_channel: util_run_cmd_capture with shell redirect
     * 2>/dev/null for now.  A full argv replacement requires a capture variant
     * that accepts argv[] instead of a shell command string.  For Phase 4, we
     * accept this one shell invocation on the GET_STATUS cold path (TX power
     * is cached, so this is rarely called). */
    (void)snprintf(cmd, sizeof(cmd), "iw dev %s info 2>/dev/null",
                   d->wlan_iface);
    if (util_run_cmd_capture(cmd, out, sizeof(out), IW_TIMEOUT_SECS) != 0) {
        return -1;
    }
    p = strstr(out, "txpower ");
    if (!p) { return -1; }
    *dbm = atoi(p + strlen("txpower "));
    return *dbm > 0 ? 0 : -1;
}
