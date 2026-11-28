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

/* ── Non-blocking Injection TX socket (AF_PACKET) (§3.3) ────────────────── */

static int tx_open(daemon_t *d)
{
    struct sockaddr_ll sll;
    struct ifreq       ifr;
    int                fd;
    int                flags;

    if (d->tx_fd >= 0) { return 0; }
    if (d->mock_mode) { return 0; }

    fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) {
        util_log("inject", "socket(AF_PACKET): %s", strerror(errno));
        return -1;
    }

    /* Set non-blocking mode on injection socket */
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", d->wlan_iface);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        util_log("inject", "SIOCGIFINDEX: %s", strerror(errno));
        close(fd);
        return -1;
    }

    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = ifr.ifr_ifindex;

    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        util_log("inject", "bind: %s", strerror(errno));
        close(fd);
        return -1;
    }

    d->tx_fd = fd;
    return 0;
}

void tx_close(daemon_t *d)
{
    if (d->tx_fd >= 0) {
        close(d->tx_fd);
        d->tx_fd = -1;
    }
    memset(&d->tx_q, 0, sizeof(d->tx_q));
}

/*
 * tx_queue_drain_step — Drain one frame from the TX queue non-blockingly.
 * Returns 1 on frame transmitted, 0 if queue empty or socket full, -1 on drop.
 */
int tx_queue_drain_step(daemon_t *d)
{
    tx_slot_t *slot;
    ssize_t    n;

    if (d->tx_q.count == 0) { return 0; }

    slot = &d->tx_q.slots[d->tx_q.tail];

    if (d->mock_mode) {
        d->inject_frames++;
        d->tx_q.tail = (d->tx_q.tail + 1u) % TX_QUEUE_MAX;
        d->tx_q.count--;
        return 1;
    }

    if (d->tx_fd < 0) { return -1; }

    do {
        n = send(d->tx_fd, slot->frame, slot->len, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);

    if (n >= 0) {
        d->inject_frames++;
        d->tx_q.tail = (d->tx_q.tail + 1u) % TX_QUEUE_MAX;
        d->tx_q.count--;
        return 1;
    }

    if (errno == ENOBUFS || errno == EAGAIN || errno == EWOULDBLOCK) {
        slot->retries++;
        if (slot->retries > TX_RETRY_COUNT) {
            d->inject_failures++;
            d->tx_q.tail = (d->tx_q.tail + 1u) % TX_QUEUE_MAX;
            d->tx_q.count--;
            return -1;
        }
        return 0;
    }

    /* Self-heal TX socket if interface bounced (§4.2) */
    if (errno == ENETDOWN || errno == ENODEV || errno == ENXIO) {
        close(d->tx_fd);
        d->tx_fd = -1;
        (void)tx_open(d);
    }

    /* Unrecoverable error for this slot */
    d->inject_failures++;
    d->tx_q.tail = (d->tx_q.tail + 1u) % TX_QUEUE_MAX;
    d->tx_q.count--;
    return -1;
}

/* ── Hex decode helper ────────────────────────────────────────────────────── */

static int hex_decode(const char *hex, uint8_t *out, size_t outsize,
                      size_t *outlen)
{
    size_t hlen;
    size_t i;

    if (!hex || !out || !outlen) { return -1; }
    hlen = strlen(hex);
    if (hlen % 2 != 0) { return -1; }          /* odd nibble count */
    if (hlen / 2 > outsize) { return -1; }     /* would overflow   */

    for (i = 0; i < hlen; i += 2) {
        unsigned int hi, lo;
        char h = hex[i], l = hex[i + 1];

        if (h >= '0' && h <= '9') { hi = (unsigned int)(h - '0'); }
        else if (h >= 'a' && h <= 'f') { hi = (unsigned int)(h - 'a' + 10); }
        else if (h >= 'A' && h <= 'F') { hi = (unsigned int)(h - 'A' + 10); }
        else { return -1; }

        if (l >= '0' && l <= '9') { lo = (unsigned int)(l - '0'); }
        else if (l >= 'a' && l <= 'f') { lo = (unsigned int)(l - 'a' + 10); }
        else if (l >= 'A' && l <= 'F') { lo = (unsigned int)(l - 'A' + 10); }
        else { return -1; }

        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    *outlen = hlen / 2;
    return 0;
}
/*
 * inject_rewrite_rate — Overwrite the 802.11 radiotap Rate field in place.
 *
 * The CLI builds a complete radiotap header, so the rate is normally already
 * correct; this keeps the documented `rate_mbps` parameter honest for callers
 * that send a bare frame with a default header.
 */
static void inject_rewrite_rate(uint8_t *frame, size_t len, int rate_mbps)
{
    static const uint8_t size[16]  = {8,1,1,4,2,1,1,2,2,2,1,1,1,1,2,2};
    static const uint8_t align[16] = {8,1,1,2,2,1,1,2,2,2,1,1,1,1,2,2};
    uint32_t present = 0;
    size_t   words = 0;
    size_t   off;
    size_t   i;

    if (!frame || len < 8 || rate_mbps <= 0) { return; }

    /* Walk the present bitmaps (bit 31 continues the list). */
    for (i = 4; i + 4 <= len && words < 8; i += 4) {
        present = (uint32_t)frame[i]
                | ((uint32_t)frame[i + 1] << 8)
                | ((uint32_t)frame[i + 2] << 16)
                | ((uint32_t)frame[i + 3] << 24);
        words++;
        if (!(present & 0x80000000u)) { break; }
    }
    if (words == 0) { return; }
    off = 4 + words * 4;

    for (i = 0; i < 16; i++) {
        if (!(present & (1u << i))) { continue; }

        off = (off + align[i] - 1u) & ~(size_t)(align[i] - 1u);
        if (i == 2) {
            if (off < len) { frame[off] = (uint8_t)(rate_mbps * 2); }
            return;
        }
        off += size[i];
        if (off > len) { return; }
    }
}

void cmd_send_injection(daemon_t *d, const char *id,
                        const pwn4c_v1_SendInjectionParams *p)
{
    static uint8_t   frame_bin[TX_SLOT_BYTES];
    int              count       = (p && p->has_count) ? (int)p->count : 1;
    int              interval_ms = (p && p->has_interval_ms) ? (int)p->interval_ms : 0;
    int              rate_mbps   = (p && p->has_rate_mbps) ? (int)p->rate_mbps : 0;
    size_t           frame_len   = 0;
    int              sent        = 0;
    int              queued      = 0;
    int              dropped     = 0;
    int              requested;
    int              i;

    if (d->state != STATE_MONITORING && d->state != STATE_INJECTING) {
        ctrl_reply_error(d, id, "NOT_MONITORING",
                         "Monitor mode must be active for injection");
        return;
    }

    if (!p || !p->has_frame_hex || p->frame_hex[0] == '\0') {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "Missing frame_hex parameter");
        return;
    }

    if (hex_decode(p->frame_hex, frame_bin, sizeof(frame_bin), &frame_len) < 0
        || frame_len < 8) {
        ctrl_reply_error(d, id, "INVALID_FRAME",
                         "frame_hex is malformed or too short");
        return;
    }

    if (count < 1)  { count = 1; }
    if (count > 10000) { count = 10000; }   /* sanity bound, not a queue cap */
    if (interval_ms < 0)     { interval_ms = 0; }
    if (interval_ms > 60000) { interval_ms = 60000; }
    requested = count;

    /* Optional PHY rate override: rewrite the radiotap Rate field in place. */
    if (rate_mbps > 0) {
        inject_rewrite_rate(frame_bin, frame_len, rate_mbps);
    }

    /* Open TX socket lazily */
    if (!d->mock_mode && tx_open(d) < 0) {
        ctrl_reply_error(d, id, "INTERFACE_ERROR",
                         "Failed to open injection socket");
        return;
    }

    d->state = STATE_INJECTING;

    /* §3.5.7: pace a new burst; an in-flight burst keeps its original pacing */
    if (d->tx_q.count == 0) {
        d->tx_q.interval_ms = (uint32_t)interval_ms;
        d->tx_q.next_tx_ms  = util_monotonic_ms();
    }

    d->inject_requested += (uint64_t)requested;

    /*
     * Enqueue the whole burst.  The old code capped the queue at 64 and
     * silently discarded everything above it while still reporting the
     * requested count, so a 200-frame deauth actually put ~60 frames on air.
     * With 256 slots a full-size burst fits; if an earlier burst is still
     * draining, wait briefly (unpaced) or report the exact shortfall.
     */
    for (i = 0; i < count; i++) {
        tx_slot_t *slot;
        int guard = 0;

        while (d->tx_q.count >= TX_QUEUE_MAX) {
            if (d->tx_q.interval_ms == 0) {
                (void)tx_queue_drain_step(d);
            }
            if (d->tx_q.count < TX_QUEUE_MAX) { break; }
            if (++guard > 400) { break; }      /* ~2 s at 5 ms */
            util_sleep_ms(5);
        }

        if (d->tx_q.count >= TX_QUEUE_MAX) {
            dropped++;
            d->inject_dropped++;
            continue;
        }

        slot = &d->tx_q.slots[d->tx_q.head];
        memcpy(slot->frame, frame_bin, frame_len);
        slot->len = (uint16_t)frame_len;
        slot->retries = 0;
        d->tx_q.head = (d->tx_q.head + 1u) % TX_QUEUE_MAX;
        d->tx_q.count++;
        queued++;
    }

    /* Immediate opportunistic non-blocking drain (unpaced bursts only) */
    if (d->tx_q.interval_ms == 0) {
        while (d->tx_q.count > 0) {
            int dr = tx_queue_drain_step(d);
            if (dr > 0) {
                sent++;
            } else {
                break; /* socket buffer full or empty; remainder drained in select loop */
            }
        }
    }

    d->state = STATE_MONITORING;

    if (!d->mock_mode) {
        util_trace("inject",
                   "requested=%d interval_ms=%d queued=%d sent=%d dropped=%d",
                   requested, interval_ms, queued, sent, dropped);
    }

    if (queued == 0 && dropped > 0) {
        ctrl_reply_error(d, id, "TX_QUEUE_FULL",
                         "TX queue saturated");
        return;
    }

    {
        pwn4c_v1_InjectionData msg = pwn4c_v1_InjectionData_init_zero;
        msg.frames_requested = requested;
        msg.frames_queued = queued;
        msg.frames_sent = sent;
        msg.frames_failed = dropped;
        msg.frames_pending = queued - sent;
        msg.tx_queue_depth = (int32_t)d->tx_q.count;
        msg.tx_queue_max = TX_QUEUE_MAX;
        ctrl_reply_injection(d, id, &msg);
    }
}

