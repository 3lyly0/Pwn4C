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

/* ── Standard POSIX ioctl Interface Management (No /sbin/ip Spawning) ────── */

/*
 * iface_set_up — Set interface UP or DOWN using SIOCGIFFLAGS / SIOCSIFFLAGS.
 */
int iface_set_up(const char *ifname, bool up)
{
    struct ifreq ifr;
    int fd;
    int r;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        util_log("radio", "socket(AF_INET): %s", strerror(errno));
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);

    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
        util_log("radio", "SIOCGIFFLAGS %s: %s", ifname, strerror(errno));
        close(fd);
        return -1;
    }

    if (up) {
        ifr.ifr_flags |= (short)(IFF_UP | IFF_RUNNING);
    } else {
        ifr.ifr_flags &= (short)~IFF_UP;
    }

    r = ioctl(fd, SIOCSIFFLAGS, &ifr);
    if (r < 0) {
        util_log("radio", "SIOCSIFFLAGS %s: %s", ifname, strerror(errno));
    }
    close(fd);
    return (r < 0) ? -1 : 0;
}

/*
 * iface_set_mac — Set interface MAC address using SIOCSIFHWADDR.
 * Requires interface to be down.
 */
int iface_set_mac(const char *ifname, const uint8_t mac[6])
{
    struct ifreq ifr;
    int fd;
    int r;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        util_log("radio", "socket(AF_INET): %s", strerror(errno));
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
    memcpy(ifr.ifr_hwaddr.sa_data, mac, 6);

    r = ioctl(fd, SIOCSIFHWADDR, &ifr);
    if (r < 0) {
        util_log("radio", "SIOCSIFHWADDR %s: %s", ifname, strerror(errno));
    }
    close(fd);
    return (r < 0) ? -1 : 0;
}

/*
 * iface_is_up — Current IFF_UP flag, or -1 when the netdev does not exist.
 */
int iface_is_up(const char *ifname)
{
    struct ifreq ifr;
    int fd;
    int r;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { return -1; }

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    r = ioctl(fd, SIOCGIFFLAGS, &ifr);
    close(fd);
    if (r < 0) { return -1; }
    return (ifr.ifr_flags & IFF_UP) ? 1 : 0;
}

/*
 * radio_read_mac — Current hardware address of the AP/monitor netdev.
 */
int radio_read_mac(daemon_t *d, uint8_t mac[6])
{
    struct ifreq ifr;
    int fd;
    int r;

    if (!mac) { return -1; }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { return -1; }

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", d->wlan_iface);
    r = ioctl(fd, SIOCGIFHWADDR, &ifr);
    close(fd);
    if (r < 0) { return -1; }
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}
/* ── Public API ───────────────────────────────────────────────────────────── */

/*
 * radio_set_down — Bring the physical interface down via POSIX ioctl.
 * Does not destroy the UCI profile.
 */
int radio_set_down(daemon_t *d)
{
    int r;
    MOCK_RETURN(d);

    /* Tell hostapd/wpa_supplicant to stop managing the interface */
    r = iw_run("wifi down 2>/dev/null; true");
    (void)r;  /* best-effort */

    /* Bring physical link down via POSIX ioctl */
    (void)iface_set_up(d->wlan_iface, false);

    /* Re-disable in UCI so future `wifi reload` won't bring it up */
    r = iw_run("uci set wireless.radio0.disabled='1' && uci commit wireless");
    (void)r;

    d->radio_mode = RADIO_DOWN;
    util_log("radio", "interface %s is DOWN", d->wlan_iface);
    return 0;
}
/*
 * radio_enter_monitor — Put the interface into 802.11 monitor mode.
 */
int radio_enter_monitor(daemon_t *d, int channel)
{
    int r;
    if (d->mock_mode) {
        if (channel < CHAN_MIN || channel > CHAN_MAX) { return -1; }
        d->saved_channel    = d->channel > 0 ? d->channel : 6;
        d->saved_radio_mode = d->radio_mode;
        d->radio_mode       = RADIO_MONITOR;
        d->channel          = channel;
        return 0;
    }

    if (channel < CHAN_MIN || channel > CHAN_MAX) {
        util_log("radio", "invalid channel %d", channel);
        return -1;
    }

    /* netifd may have renamed the vifs since the last session */
    (void)radio_detect_ifaces(d);

    /* Save state before entering monitor */
    d->saved_channel    = d->channel > 0 ? d->channel : 6;
    d->saved_radio_mode = d->radio_mode;
    if (d->saved_radio_mode == RADIO_DOWN && radio_profile_enabled()) {
        d->saved_radio_mode = RADIO_NORMAL;
    }
    util_trace("radio", "enter-monitor ch=%d saved=%d daemon=%d",
               channel, (int)d->saved_radio_mode, (int)d->radio_mode);

    /*
     * Step 1: stop the managed stack.  Order matters for the MT7628:
     *   - release the station's DHCP lease first, so netifd does not keep
     *     retrying on a vif that is about to disappear;
     *   - ask wpa_supplicant to exit (SIGTERM, not SIGKILL: a killed
     *     supplicant can leave the driver's vif state half-torn-down);
     *   - let `wifi down` remove the netifd-owned vif cleanly.
     * The previous 150 ms settle was too short for netifd to finish on a
     * busy box, so the del/add fallback below raced with netifd recreating
     * wlan0 as a managed interface.
     */
    r = iw_run("killall udhcpc 2>/dev/null; "
               "ifdown wan 2>/dev/null; "
               "killall wpa_supplicant 2>/dev/null; "
               "wifi down 2>/dev/null; true");
    (void)r;
    util_sleep_ms(600);
    util_trace("radio", "managed-stack-down wlan0=%s",
               if_nametoindex(d->wlan_iface) != 0 ? "present" : "gone");

    /* Step 2: bring link down via POSIX ioctl */
    (void)iface_set_up(d->wlan_iface, false);

    /* Step 3: set monitor type (Direct netlink with iw fallback) */
#ifndef USE_IW_FALLBACK
    r = nl80211_set_type(d, NL80211_IFTYPE_MONITOR);
#else
    r = -1;
#endif
    if (r != 0) {
        char *args_set[] = {"iw", "dev", d->wlan_iface, "set", "type", "monitor", NULL};
        r = iw_run_argv(args_set);
        if (r != 0) {
            util_log("radio", "iw set type monitor failed: %d — trying del/add", r);
            /* del/add is a cold-path fallback; keep the shell-based multi-command
             * iw_run here for now (Phase 4 focuses on hot paths only). */
            r = iw_run("iw dev %s del 2>/dev/null; "
                       "iw phy phy0 interface add %s type monitor 2>/dev/null",
                       d->wlan_iface, d->wlan_iface);
            if (r != 0) {
                util_log("radio", "monitor mode setup failed: %d", r);
                return -1;
            }
        }
    }

    /* Step 4: bring interface up via POSIX ioctl */
    if (iface_set_up(d->wlan_iface, true) < 0) {
        util_log("radio", "iface_set_up failed for %s", d->wlan_iface);
        return -1;
    }

    /* Step 5: set channel (Direct netlink with iw fallback) */
#ifndef USE_IW_FALLBACK
    r = nl80211_set_channel(d, channel);
#else
    r = -1;
#endif
    if (r != 0) {
        char ch_str[16];
        char *args_ht20[] = {"iw", "dev", d->wlan_iface, "set", "channel", ch_str, "HT20", NULL};
        char *args_plain[] = {"iw", "dev", d->wlan_iface, "set", "channel", ch_str, NULL};

        (void)snprintf(ch_str, sizeof(ch_str), "%d", channel);
        r = iw_run_argv(args_ht20);
        if (r != 0) {
            r = iw_run_argv(args_plain);
            if (r != 0) {
                util_log("radio", "channel set failed: %d", r);
                return -1;
            }
        }
    }

    d->radio_mode = RADIO_MONITOR;
    d->channel    = channel;
    util_log("radio", "monitor mode active on %s ch%d", d->wlan_iface, channel);
    util_trace("radio", "monitor-active iface=%s ch=%d", d->wlan_iface, channel);
    return 0;
}

/*
 * radio_exit_monitor — Reverse radio_enter_monitor.
 */
int radio_exit_monitor(daemon_t *d)
{
    if (d->mock_mode) {
        d->radio_mode = (d->saved_radio_mode == RADIO_NORMAL)
                            ? RADIO_NORMAL : RADIO_DOWN;
        return 0;
    }

    util_trace("radio", "exit-monitor saved=%d", (int)d->saved_radio_mode);

    /* Bring link down via POSIX ioctl before switching type */
    (void)iface_set_up(d->wlan_iface, false);

    if (d->saved_radio_mode == RADIO_NORMAL) {
        /*
         * Delete the capture vif instead of renaming it back to managed.
         * netifd owns `phy0-ap0`/`phy0-sta0`; leaving the name occupied made
         * `wifi up` create `phy0-ap1` while the stale vif stayed behind, so
         * the radio looked "restored" but the AP was gone until reboot.
         */
        (void)iw_run("iw dev %s del 2>/dev/null; true", d->wlan_iface);
        return radio_restore_normal(d);
    }

    /* Restore managed type for the boot-safe DOWN state */
#ifndef USE_IW_FALLBACK
    (void)nl80211_set_type(d, NL80211_IFTYPE_STATION);
#endif
    /* Fallback: set type managed via argv (no shell) */
    char *args_managed[] = {"iw", "dev", d->wlan_iface, "set", "type", "managed", NULL};
    (void)iw_run_argv(args_managed);

    /* Default: leave DOWN */
    d->radio_mode = RADIO_DOWN;
    util_log("radio", "monitor exited; radio is DOWN");
    util_trace("radio", "left-down");
    return 0;
}
/*
 * mac_persist — Store the MAC in every AP wifi-iface section plus the station
 * section, then commit.  Without this the address reverted on the next
 * `wifi reload` / reboot, which is exactly what the field report saw.
 */
static void mac_persist(const char *macstr)
{
    char cmd[640];

    (void)snprintf(cmd, sizeof(cmd),
        "for s in $(uci show wireless 2>/dev/null | "
        "sed -n \"s/^wireless\\.\\([^.=]*\\)\\.mode='ap'$/\\1/p\"); do "
        "uci -q set wireless.$s.macaddr='%s'; done; "
        "uci -q set wireless.pwn4c_sta.macaddr='%s'; "
        "uci commit wireless",
        macstr, macstr);
    if (util_run_cmd_timeout(cmd, 5) != 0) {
        util_log("radio", "MAC %s applied but UCI persist failed", macstr);
    }
}

/*
 * radio_set_mac — Change the AP/monitor netdev MAC and persist it.
 *
 * The interface is bounced only when it was already up, so applying a saved
 * MAC at boot does not take the radio out of its boot-safe DOWN state.
 * The address is read back with SIOCGIFHWADDR: if the driver kept a different
 * value (mac80211 address mask, vif already running), the call fails instead
 * of reporting a success that never happened.
 */
int radio_set_mac(daemon_t *d, const uint8_t mac[6])
{
    int r;
    int was_up;
    uint8_t got[6];
    char macstr[18];
    char gotstr[18];

    MOCK_RETURN(d);

    (void)radio_detect_ifaces(d);
    util_mac_to_str(mac, macstr, sizeof(macstr));

    was_up = iface_is_up(d->wlan_iface);
    if (was_up == 1) {
        (void)iface_set_up(d->wlan_iface, false);
    }

    /* Apply MAC via SIOCSIFHWADDR ioctl */
    r = iface_set_mac(d->wlan_iface, mac);
    if (r != 0) {
        /* Fallback if driver requires ip command (argv, no shell) */
        char *args_ip[] = {"ip", "link", "set", d->wlan_iface, "address", macstr, NULL};
        r = iw_run_argv(args_ip);
    }

    if (was_up == 1) {
        (void)iface_set_up(d->wlan_iface, true);
    }

    if (r != 0) {
        util_log("radio", "MAC set %s failed: %d", macstr, r);
        return -1;
    }

    if (radio_read_mac(d, got) == 0) {
        if (memcmp(got, mac, 6) != 0) {
            /* One retry through iproute2: some drivers only accept it there. */
            char *args_ip_retry[] = {"ip", "link", "set", d->wlan_iface, "address", macstr, NULL};
            (void)iw_run_argv(args_ip_retry);
            if (radio_read_mac(d, got) != 0 || memcmp(got, mac, 6) != 0) {
                util_mac_to_str(got, gotstr, sizeof(gotstr));
                util_log("radio", "MAC set %s rejected by driver (still %s)",
                         macstr, gotstr);
                return -1;
            }
        }
        memcpy(d->current_mac, got, 6);
    }

    memcpy(d->mac_override, mac, 6);
    d->mac_override_set = true;
    mac_persist(macstr);
    util_log("radio", "MAC -> %s on %s (persisted)", macstr, d->wlan_iface);
    return 0;
}
