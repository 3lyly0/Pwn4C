/*
 * radio.c — Radio interface management for pwn4cd.
 *
 * Implements native Netlink (nl80211 / libnl-tiny) and standard POSIX ioctl
 * interface management for zero-process overhead during active operations.
 *
 * Link up/down and MAC configuration use POSIX ioctls:
 *   SIOCGIFFLAGS / SIOCSIFFLAGS / SIOCSIFHWADDR
 *
 * Wi-Fi frequency and power management use nl80211 Generic Netlink:
 *   NL80211_CMD_SET_WIPHY, NL80211_CMD_SET_CHANNEL, NL80211_CMD_SET_INTERFACE
 *
 * Compile-time fallback (-DUSE_IW_FALLBACK) and runtime fallback preserve
 * compatibility with older shells and legacy iw/ip tools.
 *
 * Mode machine (see docs/architecture.md §Radio Mode Machine):
 *   RADIO_DOWN    ──start_monitor──>  RADIO_MONITOR
 *   RADIO_DOWN    ──restore_normal──> RADIO_NORMAL
 *   RADIO_MONITOR ──exit_monitor──> restores saved mode (DOWN or NORMAL)
 *   RADIO_NORMAL  ──start_monitor──> saves NORMAL, enters MONITOR
 *
 * The UCI wireless profile is NEVER deleted — only disabled/re-enabled.
 */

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

/* ── Fallback iw runner ───────────────────────────────────────────────────── */

static int iw_run(const char *fmt, ...)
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

/* In mock mode all radio ops are no-ops that always succeed */
#define MOCK_RETURN(d) do { if ((d)->mock_mode) { return 0; } } while(0)

int g_mock_channel_delay_ms;

/* ── Standard POSIX ioctl Interface Management (No /sbin/ip Spawning) ────── */

/*
 * iface_set_up — Set interface UP or DOWN using SIOCGIFFLAGS / SIOCSIFFLAGS.
 */
static int iface_set_up(const char *ifname, bool up)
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
static int iface_set_mac(const char *ifname, const uint8_t mac[6])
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
static int iface_is_up(const char *ifname)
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
 * iface_type — nl80211 mode string ("AP", "managed", "monitor", ...) for a
 * netdev, or -1 when the interface is gone / iw is unavailable.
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

/* ── Generic Netlink (nl80211) Helpers ───────────────────────────────────── */

#ifndef NLA_OK
#define NLA_OK(nla, len) \
    ((len) >= (int)sizeof(struct nlattr) && \
     (nla)->nla_len >= sizeof(struct nlattr) && \
     (int)(nla)->nla_len <= (len))
#endif

#ifndef NLA_NEXT
#define NLA_NEXT(nla, len) \
    ((len) -= (int)NLA_ALIGN((nla)->nla_len), \
     (struct nlattr *)((char *)(nla) + NLA_ALIGN((nla)->nla_len)))
#endif

/*
 * Get (and lazily create) the persistent Generic Netlink socket.
 * Keeping the fd cached in daemon_t avoids per-hop socket churn (§3.5.3).
 */
static int nl_socket_get(daemon_t *d)
{
    int fd;
    struct sockaddr_nl local;
    struct timeval tv;

    if (d->nl_fd >= 0) {
        return d->nl_fd;
    }

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        return -1;
    }

    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        close(fd);
        return -1;
    }

    /* Never block the event loop indefinitely if the kernel stops replying. */
    tv.tv_sec  = IW_TIMEOUT_SECS;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    d->nl_fd = fd;
    return fd;
}

/*
 * Release the persistent Generic Netlink socket.
 */
void radio_netlink_close(daemon_t *d)
{
    if (d->nl_fd >= 0) {
        close(d->nl_fd);
        d->nl_fd = -1;
    }
    d->nl_family_id = -1;
}

/*
 * Query nl80211 generic netlink family ID from kernel (cached in daemon_t).
 */
static int nl_get_family_id(daemon_t *d)
{
    int fd;
    struct {
        struct nlmsghdr n;
        struct genlmsghdr g;
        char buf[128];
    } req;
    struct sockaddr_nl nladdr;
    char resp[1024];
    struct nlmsghdr *nlh;
    struct genlmsghdr *gh;
    struct nlattr *na;
    ssize_t len;
    int attrlen;

    if (d->nl_family_id > 0) {
        return d->nl_family_id;
    }

    fd = nl_socket_get(d);
    if (fd < 0) {
        return -1;
    }

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.n.nlmsg_type = GENL_ID_CTRL;
    req.n.nlmsg_seq = 1;
    req.g.cmd = CTRL_CMD_GETFAMILY;
    req.g.version = 1;

    /* Add attribute: CTRL_ATTR_FAMILY_NAME = "nl80211" */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = CTRL_ATTR_FAMILY_NAME;
    na->nla_len = (uint16_t)(NLA_HDRLEN + strlen("nl80211") + 1);
    memcpy((char *)na + NLA_HDRLEN, "nl80211", strlen("nl80211") + 1);
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    memset(&nladdr, 0, sizeof(nladdr));
    nladdr.nl_family = AF_NETLINK;

    if (sendto(fd, &req, req.n.nlmsg_len, 0,
               (struct sockaddr *)&nladdr, sizeof(nladdr)) < 0) {
        return -1;
    }

    len = recv(fd, resp, sizeof(resp), 0);
    if (len < 0) {
        return -1;
    }

    nlh = (struct nlmsghdr *)resp;
    while (NLMSG_OK(nlh, len)) {
        if (nlh->nlmsg_type == NLMSG_ERROR) {
            return -1;
        }
        gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
        na = (struct nlattr *)((char *)gh + GENL_HDRLEN);
        attrlen = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);

        while (NLA_OK(na, attrlen)) {
            if (na->nla_type == CTRL_ATTR_FAMILY_ID) {
                d->nl_family_id = (int)*(uint16_t *)((char *)na + NLA_HDRLEN);
                return d->nl_family_id;
            }
            na = NLA_NEXT(na, attrlen);
        }
        nlh = NLMSG_NEXT(nlh, len);
    }
    return -1;
}

/*
 * Discard any stale messages left in the persistent socket queue so a late
 * ACK from a timed-out request cannot be mistaken for the current reply.
 */
static void nl_drain(int fd)
{
    char tmp[1024];

    while (recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT) > 0) {
        /* discard */
    }
}

/*
 * Send generic netlink message and wait for ACK or error.
 */
static int nl_send_and_ack(int fd, struct nlmsghdr *nlh)
{
    struct sockaddr_nl nladdr;
    char buf[512];
    ssize_t len;
    struct nlmsghdr *resp;

    nl_drain(fd);

    memset(&nladdr, 0, sizeof(nladdr));
    nladdr.nl_family = AF_NETLINK;

    if (sendto(fd, nlh, nlh->nlmsg_len, 0,
               (struct sockaddr *)&nladdr, sizeof(nladdr)) < 0) {
        return -1;
    }

    len = recv(fd, buf, sizeof(buf), 0);
    if (len < 0) {
        return -1;
    }

    resp = (struct nlmsghdr *)buf;
    while (NLMSG_OK(resp, len)) {
        if (resp->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(resp);
            return err->error; /* 0 on ACK */
        }
        resp = NLMSG_NEXT(resp, len);
    }
    return 0;
}

/*
 * Native nl80211 set channel/frequency.
 */
static int nl80211_set_channel(daemon_t *d, int channel)
{
    int fd;
    int family_id;
    int ret;
    unsigned int ifindex;
    uint32_t freq_mhz;
    struct {
        struct nlmsghdr n;
        struct genlmsghdr g;
        char buf[256];
    } req;
    struct nlattr *na;

    ifindex = if_nametoindex(d->wlan_iface);
    if (ifindex == 0) {
        return -1;
    }

    freq_mhz = (channel == 14) ? 2484u : (uint32_t)(2407 + channel * 5);

    fd = nl_socket_get(d);
    if (fd < 0) {
        return -1;
    }

    family_id = nl_get_family_id(d);
    if (family_id < 0) {
        return -1;
    }

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.n.nlmsg_type = (uint16_t)family_id;
    req.n.nlmsg_seq = 2;
    req.g.cmd = NL80211_CMD_SET_WIPHY;
    req.g.version = 1;

    /* Attr: NL80211_ATTR_IFINDEX */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_IFINDEX;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = ifindex;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    /* Attr: NL80211_ATTR_WIPHY_FREQ */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_WIPHY_FREQ;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = freq_mhz;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    /* Attr: NL80211_ATTR_WIPHY_CHANNEL_TYPE (HT20)
     * kmod-mt76 / cfg80211 require an explicit channel width/type or the
     * SET_WIPHY request is rejected with -EINVAL. */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_WIPHY_CHANNEL_TYPE;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = (uint32_t)NL80211_CHAN_HT20;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    ret = nl_send_and_ack(fd, &req.n);
    return ret;
}

/*
 * Native nl80211 set TX power (in mBm).
 */
static int nl80211_set_txpower(daemon_t *d, int mbm)
{
    int fd;
    int family_id;
    int ret;
    unsigned int ifindex;
    struct {
        struct nlmsghdr n;
        struct genlmsghdr g;
        char buf[256];
    } req;
    struct nlattr *na;

    ifindex = if_nametoindex(d->wlan_iface);
    if (ifindex == 0) {
        return -1;
    }

    fd = nl_socket_get(d);
    if (fd < 0) {
        return -1;
    }

    family_id = nl_get_family_id(d);
    if (family_id < 0) {
        return -1;
    }

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.n.nlmsg_type = (uint16_t)family_id;
    req.n.nlmsg_seq = 3;
    req.g.cmd = NL80211_CMD_SET_WIPHY;
    req.g.version = 1;

    /* Attr: NL80211_ATTR_IFINDEX */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_IFINDEX;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = ifindex;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    /* Attr: NL80211_ATTR_WIPHY_TX_POWER_SETTING = FIXED */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_WIPHY_TX_POWER_SETTING;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = (uint32_t)NL80211_TX_POWER_FIXED;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    /* Attr: NL80211_ATTR_WIPHY_TX_POWER_LEVEL = mBm */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_WIPHY_TX_POWER_LEVEL;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = (uint32_t)mbm;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    ret = nl_send_and_ack(fd, &req.n);
    return ret;
}

/*
 * Native nl80211 set interface type (monitor vs managed).
 */
static int nl80211_set_type(daemon_t *d, uint32_t iftype)
{
    int fd;
    int family_id;
    int ret;
    unsigned int ifindex;
    struct {
        struct nlmsghdr n;
        struct genlmsghdr g;
        char buf[256];
    } req;
    struct nlattr *na;

    ifindex = if_nametoindex(d->wlan_iface);
    if (ifindex == 0) {
        return -1;
    }

    fd = nl_socket_get(d);
    if (fd < 0) {
        return -1;
    }

    family_id = nl_get_family_id(d);
    if (family_id < 0) {
        return -1;
    }

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.n.nlmsg_type = (uint16_t)family_id;
    req.n.nlmsg_seq = 4;
    req.g.cmd = NL80211_CMD_SET_INTERFACE;
    req.g.version = 1;

    /* Attr: NL80211_ATTR_IFINDEX */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_IFINDEX;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = ifindex;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    /* Attr: NL80211_ATTR_IFTYPE */
    na = (struct nlattr *)((char *)&req + NLMSG_ALIGN(req.n.nlmsg_len));
    na->nla_type = NL80211_ATTR_IFTYPE;
    na->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(uint32_t));
    *(uint32_t *)((char *)na + NLA_HDRLEN) = iftype;
    req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + (uint32_t)NLA_ALIGN(na->nla_len);

    ret = nl_send_and_ack(fd, &req.n);
    return ret;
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
static bool radio_profile_enabled(void)
{
    char buf[16] = {0};

    if (util_run_cmd_capture("uci -q get wireless.radio0.disabled",
                             buf, sizeof(buf), 2) != 0) {
        return false;   /* no wireless config: nothing to restore */
    }
    return strcmp(buf, "1") != 0;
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
        r = iw_run("iw dev %s set type monitor", d->wlan_iface);
        if (r != 0) {
            util_log("radio", "iw set type monitor failed: %d — trying del/add", r);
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
        r = iw_run("iw dev %s set channel %d HT20", d->wlan_iface, channel);
        if (r != 0) {
            r = iw_run("iw dev %s set channel %d", d->wlan_iface, channel);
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
    (void)iw_run("iw dev %s set type managed 2>/dev/null; true", d->wlan_iface);

    /* Default: leave DOWN */
    d->radio_mode = RADIO_DOWN;
    util_log("radio", "monitor exited; radio is DOWN");
    util_trace("radio", "left-down");
    return 0;
}

/*
 * radio_set_channel — Change channel while monitor mode is active.
 * Uses direct nl80211 generic netlink, with fallback to iw.
 */
int radio_set_channel(daemon_t *d, int channel)
{
    int r;
    int actual = 0;
    if (d->mock_mode) {
        if (channel < CHAN_MIN || channel > CHAN_MAX) { return -1; }
        if (g_mock_channel_delay_ms > 0) {
            util_sleep_ms(g_mock_channel_delay_ms);
        }
        d->channel = channel;
        return 0;
    }

    if (channel < CHAN_MIN || channel > CHAN_MAX) { return -1; }

#ifndef USE_IW_FALLBACK
    r = nl80211_set_channel(d, channel);
#else
    r = -1;
#endif

    if (r != 0) {
        /* Fallback to iw */
        r = iw_run("iw dev %s set channel %d HT20", d->wlan_iface, channel);
        if (r != 0) {
            r = iw_run("iw dev %s set channel %d", d->wlan_iface, channel);
            if (r != 0) {
                util_log("radio", "channel switch to %d failed: %d", channel, r);
                return -1;
            }
        }
    }

    /*
     * Verify.  cfg80211 can accept SET_WIPHY and still keep the old channel
     * (regulatory restriction, concurrent AP vif, driver clamp).  Trusting
     * the ACK made `status` report a channel the radio was never on.
     */
    if (radio_get_channel(d, &actual) == 0 && actual != channel) {
        util_log("radio", "channel switch to %d not applied (radio is on %d)",
                 channel, actual);
        d->channel = actual;
        return -1;
    }

    d->channel = channel;
    util_log("radio", "channel -> %d", channel);
    return 0;
}

/*
 * txpower_persist — Store the requested power in UCI so a reboot or `wifi
 * reload` does not silently restore the stock value.
 */
static void txpower_persist(int dbm)
{
    char cmd[96];
    (void)snprintf(cmd, sizeof(cmd),
                   "uci -q set wireless.radio0.txpower='%d' && uci commit wireless",
                   dbm);
    (void)util_run_cmd_timeout(cmd, 5);
}

/*
 * radio_set_txpower — Set TX power in dBm using nl80211 or iw.
 *
 * `*actual_dbm` receives the value read back from the driver.  MT7628 clamps
 * the PA to roughly 14 dBm depending on the channel/rate; reporting the
 * requested value as success was the source of the "20 dBm" field bug.
 * Returns 0 when the request was accepted, -1 when the driver rejected it.
 */
int radio_set_txpower(daemon_t *d, int dbm, int *actual_dbm)
{
    int r;
    int mbm;
    int actual = 0;

    if (dbm < 1 || dbm > DAEMON_MAX_TXPWR) { return -1; }
    mbm = dbm * 100;
    if (actual_dbm) { *actual_dbm = dbm; }
    MOCK_RETURN(d);

#ifndef USE_IW_FALLBACK
    r = nl80211_set_txpower(d, mbm);
    if (r != 0) {
        /* iw fallback below */
    }
#else
    r = -1;
#endif

    if (r != 0) {
        /* `phy` is valid even when the network interface is down */
        r = iw_run("iw phy phy0 set txpower fixed %d", mbm);
        if (r != 0) {
            r = iw_run("iw dev %s set txpower fixed %d", d->wlan_iface, mbm);
        }
    }

    if (r != 0) {
        util_log("radio", "txpower %d dBm failed: %d", dbm, r);
        return -1;
    }

    /* Read back what the hardware actually accepted. */
    if (radio_get_txpower(d, &actual) != 0 || actual <= 0) {
        actual = dbm;   /* driver does not report: keep the requested value */
    }
    d->tx_power_dbm = actual;
    if (actual != dbm) {
        util_log("radio", "txpower requested %d dBm, hardware applied %d dBm "
                          "(PA/driver clamp)", dbm, actual);
    } else {
        util_log("radio", "txpower -> %d dBm", actual);
    }
    txpower_persist(dbm);
    if (actual_dbm) { *actual_dbm = actual; }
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
        /* Fallback if driver requires ip command */
        r = iw_run("ip link set %s address %s", d->wlan_iface, macstr);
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
            (void)iw_run("ip link set %s address %s", d->wlan_iface, macstr);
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
