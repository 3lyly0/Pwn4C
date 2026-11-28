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

/* ── Fallback iw runner ───────────────────────────────────────────────────── */

int iw_run(const char *fmt, ...)
{
    char cmd[256];
    va_list ap;
    va_list ap2;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    (void)vsnprintf(cmd, sizeof(cmd), fmt, ap2);
    va_end(ap2);
    va_end(ap);

    return util_run_cmd(cmd);
}

/*
 * iw_run_argv — Run iw with direct execve, no shell.
 * Returns the exit status (0 = success, >0 = failure, -1 = fork/timeout).
 */
int iw_run_argv(char *const argv[])
{
    char   log_buf[256];
    size_t pos = 0;
    int    i;

    if (!argv || !argv[0]) {
        return -1;
    }

    /* Log the command for diagnostics (reconstruct the command line) */
    for (i = 0; argv[i] != NULL && pos + 1 < sizeof(log_buf); i++) {
        const char *p;

        if (i > 0 && pos + 1 < sizeof(log_buf)) {
            log_buf[pos++] = ' ';
        }
        for (p = argv[i]; *p != '\0' && pos + 1 < sizeof(log_buf); p++) {
            log_buf[pos++] = *p;
        }
    }
    log_buf[pos] = '\0';
    util_log("iw", "argv: %s", log_buf);

    return util_run_exec(argv, IW_TIMEOUT_SECS);
}

/*
 * radio_restore_normal — Re-enable UCI wireless profile and bring the
 * interface up in managed/AP mode.
 */
int radio_restore_normal(daemon_t *d)
{
    int  r;
    bool has_sta;

    MOCK_RETURN(d);

    /* A station vif follows its AP's channel; pinning radio0 to a channel
     * recorded during a capture session would only fight the association. */
    has_sta = (iw_run("uci -q get wireless.pwn4c_sta.device "
                      ">/dev/null 2>&1") == 0);

    /* Re-enable UCI profile */
    r = iw_run("uci set wireless.radio0.disabled='0' && uci commit wireless");
    if (r != 0) {
        util_log("radio", "uci re-enable failed (r=%d), continuing", r);
    }

    /* Set channel to saved value first (AP-only setups) */
    if (!has_sta) {
        r = iw_run("uci set wireless.radio0.channel='%d' && uci commit wireless",
                   d->saved_channel > 0 ? d->saved_channel : 6);
        (void)r;
    }

    /* Bring interface back up in managed/AP mode */
    r = iw_run("wifi up 2>/dev/null");
    if (r != 0) {
        util_log("radio", "wifi up failed (r=%d)", r);
        return -1;
    }

    /*
     * radio_enter_monitor() released the station's wan interface before
     * tearing the radio down. If a station profile still exists, bring the
     * logical wan back up once netifd has recreated phy0-sta0.
     */
    if (has_sta) {
        util_sleep_ms(500);
        (void)iw_run("ifup wan 2>/dev/null; true");
    }

    d->radio_mode = RADIO_NORMAL;
    util_log("radio", "interface %s restored to NORMAL (managed/AP)", d->wlan_iface);
    util_trace("radio", "restored-normal wlan0=%s",
               if_nametoindex(d->wlan_iface) != 0 ? "present" : "missing");
    return 0;
}

/*
 * radio_profile_enabled — true when UCI still wants the wireless interface
 * administratively up.
 *
 * The daemon's own radio_mode is not authoritative: when a station profile is
 * stored, netifd brings wlan0/phy0-sta0 up during boot, before pwn4cd starts,
 * so the daemon still believes RADIO_DOWN even though the radio is live.  If
 * monitor entry saved that stale value, every capture session would "restore"
 * the radio to administratively down and silently take the drone off the air
 * until the next reboot.
 */
bool radio_profile_enabled(void)
{
    char buf[16] = {0};

    if (util_run_cmd_capture("uci -q get wireless.radio0.disabled",
                             buf, sizeof(buf), 2) != 0) {
        return false;   /* no wireless config: nothing to restore */
    }
    return strcmp(buf, "1") != 0;
}
/*
 * radio_apply_persisted — Re-apply the MAC and TX power saved in UCI.
 *
 * OpenWrt's netifd owns the wifi-iface at boot: without this the daemon came
 * up with the stock MAC/power even though `config --mac` had reported success.
 */
int radio_apply_persisted(daemon_t *d)
{
    char   buf[64];
    uint8_t mac[6];

    if (d->mock_mode) { return 0; }

    if (util_run_cmd_capture("uci -q get wireless.radio0.txpower",
                             buf, sizeof(buf), 2) == 0) {
        int dbm = atoi(buf);
        int actual = 0;

        if (dbm >= 1 && dbm <= DAEMON_MAX_TXPWR
            && radio_set_txpower(d, dbm, &actual) == 0) {
            util_log("radio", "restored TX power %d dBm (hardware %d dBm)",
                     dbm, actual);
        }
    }

    buf[0] = '\0';
    if (util_run_cmd_capture("uci -q get wireless.default_radio0.macaddr",
                             buf, sizeof(buf), 2) != 0 || buf[0] == '\0') {
        (void)util_run_cmd_capture("uci -q get wireless.pwn4c_sta.macaddr",
                                   buf, sizeof(buf), 2);
    }
    if (buf[0] != '\0' && util_parse_mac(buf, mac) == 0) {
        if (radio_set_mac(d, mac) == 0) {
            util_log("radio", "restored MAC %s", buf);
        }
    }
    return 0;
}
