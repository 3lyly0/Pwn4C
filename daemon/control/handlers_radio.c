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

void cmd_restore_normal(daemon_t *d, const char *id)
{
    pwn4c_v1_RestoreNormalData msg = pwn4c_v1_RestoreNormalData_init_zero;

    ctrl_teardown_monitor(d);

    if (radio_restore_normal(d) < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR",
                         "Failed to restore normal radio mode");
        return;
    }

    d->state = STATE_CONNECTED;

    ctrl_copy_str(msg.mode, sizeof(msg.mode), "normal");
    msg.monitor_active = false;
    ctrl_reply_restore_normal(d, id, &msg);
}

void cmd_set_channel(daemon_t *d, const char *id,
                     const pwn4c_v1_SetChannelParams *p)
{
    int     channel;
    int64_t t_before, t_after;
    int     elapsed_ms;

    if (d->state != STATE_MONITORING && d->state != STATE_INJECTING) {
        ctrl_reply_error(d, id, "NOT_MONITORING",
                         "Monitor mode is not active");
        return;
    }

    if (!p || !p->has_channel) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "Missing channel parameter");
        return;
    }
    channel = (int)p->channel;
    if (channel < CHAN_MIN || channel > CHAN_MAX) {
        ctrl_reply_error(d, id, "INVALID_CHANNEL",
                         "Channel outside allowed range (1-13)");
        return;
    }

    /* hostapd pinned the twin to its channel; moving the shared phy would
     * silently take the AP off the air. */
    if (d->rogue.active && d->rogue.channel != channel) {
        ctrl_reply_error(d, id, "ROGUE_AP_ACTIVE",
                         "A rogue AP is pinned to this channel; stop it first");
        return;
    }

    t_before = util_monotonic_us();

    if (radio_set_channel(d, channel) < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR", "Channel switch failed");
        return;
    }

    t_after    = util_monotonic_us();
    elapsed_ms = (int)((t_after - t_before) / 1000LL);
    if (elapsed_ms < 0) { elapsed_ms = 0; }

    {
        pwn4c_v1_SetChannelData msg = pwn4c_v1_SetChannelData_init_zero;
        msg.channel = channel;
        msg.switch_time_ms = elapsed_ms;
        ctrl_reply_set_channel(d, id, &msg);
    }
}

void cmd_hop_start(daemon_t *d, const char *id,
                   const pwn4c_v1_HopStartParams *p)
{
    int channels[CHAN_MAX];
    size_t chan_cnt = p ? (size_t)p->channels_count : 0;
    int dwell_ms = (p && p->has_dwell_ms) ? (int)p->dwell_ms : 250;
    size_t i;

    if (d->state != STATE_MONITORING && d->state != STATE_INJECTING) {
        ctrl_reply_error(d, id, "NOT_MONITORING",
                         "Monitor mode must be active before starting channel hopper");
        return;
    }

    /* Hopping would drag the shared phy away from the twin's channel. */
    if (d->rogue.active) {
        ctrl_reply_error(d, id, "ROGUE_AP_ACTIVE",
                         "A rogue AP is running; stop it before hopping");
        return;
    }

    if (dwell_ms < 50) { dwell_ms = 50; }
    if (dwell_ms > 60000) { dwell_ms = 60000; }

    if (chan_cnt == 0) {
        /* Default: all 13 channels */
        chan_cnt = 13;
        for (i = 0; i < 13; i++) {
            channels[i] = (int)(i + 1);
        }
    } else {
        if (chan_cnt > (size_t)CHAN_MAX) { chan_cnt = CHAN_MAX; }
        for (i = 0; i < chan_cnt; i++) {
            channels[i] = (int)p->channels[i];
            if (channels[i] < CHAN_MIN || channels[i] > CHAN_MAX) {
                ctrl_reply_error(d, id, "INVALID_CHANNEL",
                                 "Channel outside allowed range (1-13)");
                return;
            }
        }
    }

    d->hop_channel_count = (int)chan_cnt;
    for (i = 0; i < chan_cnt; i++) {
        d->hop_channels[i] = channels[i];
    }
    d->hop_interval_ms = dwell_ms;
    d->hop_index = 0;
    d->hop_enabled = true;

    /* Immediately tune to first hopping channel */
    (void)radio_set_channel(d, d->hop_channels[0]);
    d->next_hop_ms = util_monotonic_ms() + (int64_t)d->hop_interval_ms;

    {
        pwn4c_v1_HopStartData msg = pwn4c_v1_HopStartData_init_zero;
        msg.hop_active = true;
        msg.dwell_ms = d->hop_interval_ms;
        msg.channel_count = d->hop_channel_count;
        msg.current_channel = d->channel;
        ctrl_reply_hop_start(d, id, &msg);
    }
}

void cmd_hop_stop(daemon_t *d, const char *id)
{
    pwn4c_v1_HopStopData msg = pwn4c_v1_HopStopData_init_zero;

    d->hop_enabled = false;
    msg.hop_active = false;
    msg.channel = d->channel;
    ctrl_reply_hop_stop(d, id, &msg);
}

void cmd_set_tx_power(daemon_t *d, const char *id,
                      const pwn4c_v1_SetTxPowerParams *p)
{
    int  dbm;
    int  actual = 0;

    if (!p || !p->has_power_dbm) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "Missing power_dbm parameter");
        return;
    }
    dbm = (int)p->power_dbm;
    if (dbm < 1 || dbm > DAEMON_MAX_TXPWR) {
        ctrl_reply_error(d, id, "INVALID_POWER",
                         "TX power outside 1-20 dBm range");
        return;
    }

    if (radio_set_txpower(d, dbm, &actual) < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR", "txpower set failed");
        return;
    }

    {
        pwn4c_v1_TxPowerData msg = pwn4c_v1_TxPowerData_init_zero;
        msg.power_dbm = actual;
        msg.requested_dbm = dbm;
        msg.clamped = (actual != dbm);
        msg.persisted = true;
        ctrl_reply_tx_power(d, id, &msg);
    }
}

void cmd_set_mac(daemon_t *d, const char *id, const pwn4c_v1_SetMacParams *p)
{
    uint8_t mac[6];
    uint8_t applied[6];
    char    requested_mac[18];
    char    result_mac[18];
    int     r;

    if (d->state == STATE_MONITORING || d->state == STATE_INJECTING
        || d->radio_mode == RADIO_MONITOR) {
        ctrl_reply_error(d, id, "MONITORING_ACTIVE",
                         "MAC cannot be changed while monitor mode is active");
        return;
    }

    if (p && p->has_mac && p->mac[0] != '\0') {
        /* Specific MAC requested */
        if (util_parse_mac(p->mac, mac) < 0) {
            ctrl_reply_error(d, id, "INVALID_MAC",
                             "Malformed MAC address string");
            return;
        }
    } else {
        /* Random MAC (locally-administered bit set) */
        int urfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (urfd < 0) {
            ctrl_reply_error(d, id, "INTERNAL_ERROR",
                             "Cannot open /dev/urandom");
            return;
        }
        {
            ssize_t nr;
            do {
                nr = read(urfd, mac, 6);
            } while (nr < 0 && errno == EINTR);
            close(urfd);
            if (nr < 6) {
                ctrl_reply_error(d, id, "INTERNAL_ERROR",
                                 "Failed to read random bytes");
                return;
            }
        }
        /* Set locally-administered bit, clear multicast bit */
        mac[0] = (uint8_t)((mac[0] & 0xFEu) | 0x02u);
    }

    util_mac_to_str(mac, requested_mac, sizeof(requested_mac));

    r = radio_set_mac(d, mac);
    if (r < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR",
                         "Failed to set MAC address");
        return;
    }

    /* Report what the driver actually holds, not what we asked for. */
    if (radio_read_mac(d, applied) != 0) {
        memcpy(applied, mac, 6);
    }
    util_mac_to_str(applied, result_mac, sizeof(result_mac));
    {
        pwn4c_v1_MacData msg = pwn4c_v1_MacData_init_zero;
        ctrl_copy_str(msg.mac, sizeof(msg.mac), result_mac);
        ctrl_copy_str(msg.requested_mac, sizeof(msg.requested_mac),
                      requested_mac);
        msg.applied = (memcmp(applied, mac, 6) == 0);
        msg.persisted = true;
        ctrl_reply_mac(d, id, &msg);
    }
}
