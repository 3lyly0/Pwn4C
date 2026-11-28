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
int nl80211_set_channel(daemon_t *d, int channel)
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
int nl80211_set_txpower(daemon_t *d, int mbm)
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
int nl80211_set_type(daemon_t *d, uint32_t iftype)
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
int g_mock_channel_delay_ms;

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
        /* Fallback to iw (argv, no shell) */
        char ch_str[16];
        char *args_ht20[] = {"iw", "dev", d->wlan_iface, "set", "channel", ch_str, "HT20", NULL};
        char *args_plain[] = {"iw", "dev", d->wlan_iface, "set", "channel", ch_str, NULL};

        (void)snprintf(ch_str, sizeof(ch_str), "%d", channel);
        r = iw_run_argv(args_ht20);
        if (r != 0) {
            r = iw_run_argv(args_plain);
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
        char mbm_str[16];
        char *args_phy[] = {"iw", "phy", "phy0", "set", "txpower", "fixed", mbm_str, NULL};
        char *args_dev[] = {"iw", "dev", d->wlan_iface, "set", "txpower", "fixed", mbm_str, NULL};

        (void)snprintf(mbm_str, sizeof(mbm_str), "%d", mbm);
        r = iw_run_argv(args_phy);
        if (r != 0) {
            r = iw_run_argv(args_dev);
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
