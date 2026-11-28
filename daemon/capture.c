/*
 * capture.c — Raw 802.11 frame capture via AF_PACKET socket.
 *
 * Opens an ETH_P_ALL packet socket bound to the monitor interface.
 * Reads frames into the ring buffer; drops oldest on overflow.
 * No dynamic allocation in the hot path.
 *
 * Ring buffer layout:
 *   Each slot: [slot_hdr_t (4 bytes)] [frame bytes (frame_bytes)]
 *   Individual frames are capped at FRAME_SLOT_MAX bytes (2332).
 *
 * In mock mode: a timer-driven synthetic frame generator fills the ring.
 */

#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/filter.h>
#include <time.h>

/* Synthetic mock frame: minimal RadioTap + 802.11 beacon stub.              */
/* 0x0000 = radiotap revision/pad; 0x0008 = len 8 (minimal); no fields.     */
static const uint8_t MOCK_FRAME[] = {
    /* RadioTap header: revision=0, pad=0, len=8, present=0x0000 */
    0x00, 0x00, 0x08, 0x00,   0x00, 0x00, 0x00, 0x00,
    /* 802.11 frame: FC=0x8000 (beacon), Duration=0x0000 */
    0x80, 0x00, 0x00, 0x00,
    /* DA: ff:ff:ff:ff:ff:ff (broadcast) */
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    /* SA: 02:00:00:de:ad:01 (locally-administered stub) */
    0x02, 0x00, 0x00, 0xde, 0xad, 0x01,
    /* BSSID: same as SA */
    0x02, 0x00, 0x00, 0xde, 0xad, 0x01,
    /* Seq-ctrl */
    0x00, 0x00,
    /* Beacon fixed params: timestamp=0 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* Beacon interval: 100 TU */
    0x64, 0x00,
    /* Capability: ESS */
    0x01, 0x04,
    /* SSID IE: "mock-drone" */
    0x00, 0x0a,
    0x6d, 0x6f, 0x63, 0x6b, 0x2d, 0x64, 0x72, 0x6f, 0x6e, 0x65,
};
static const size_t MOCK_FRAME_LEN = sizeof(MOCK_FRAME);

/* ── Ring buffer helpers ──────────────────────────────────────────────────── */

/* Number of bytes currently used in the ring */
static uint32_t ring_used(const daemon_t *d)
{
    return (d->ring_head - d->ring_tail) & RING_MASK;
}

/* Number of bytes free */
static uint32_t ring_free(const daemon_t *d)
{
    return RING_BYTES - ring_used(d) - 1u;
}

/*
 * ring_drop_one_slot — Advance ring_tail past one slot.
 * Called when the ring is full and we must make room.
 */
static void ring_drop_one_slot(daemon_t *d)
{
    slot_hdr_t hdr;
    uint32_t   tail = d->ring_tail;
    uint32_t   i;

    /* Read slot header from ring (may wrap) */
    for (i = 0; i < sizeof(hdr); i++) {
        ((uint8_t *)&hdr)[i] = d->ring_buf[(tail + i) & RING_MASK];
    }
    /* Advance past slot: header + frame bytes + alignment padding */
    {
        uint32_t slot_sz = (uint32_t)sizeof(slot_hdr_t) + hdr.frame_bytes;
        /* align to 4 bytes */
        slot_sz = (slot_sz + 3u) & ~3u;
        d->ring_tail = (tail + slot_sz) & RING_MASK;
    }
    d->frames_dropped++;
    d->ring_overruns++;
}

/*
 * ring_push_frame — Write a frame into the ring buffer.
 * Returns 0 on success, -1 if dropped after drop-oldest policy.
 */
static int ring_push_frame(daemon_t *d, const uint8_t *frame, uint16_t flen)
{
    slot_hdr_t hdr;
    uint32_t   slot_sz;
    uint32_t   i;
    uint32_t   head;

    if (flen == 0 || flen > FRAME_SLOT_MAX - sizeof(slot_hdr_t)) {
        d->frames_dropped++;
        return -1;
    }

    hdr.frame_bytes = flen;
    hdr._pad        = 0;

    slot_sz = (uint32_t)sizeof(slot_hdr_t) + flen;
    slot_sz = (slot_sz + 3u) & ~3u;  /* 4-byte align */

    /* Drop oldest slots until we have room (max loop: ring is finite) */
    while (ring_free(d) < slot_sz) {
        ring_drop_one_slot(d);
    }

    head = d->ring_head;

    /* Write slot header (byte-by-byte for wrap safety) */
    for (i = 0; i < sizeof(hdr); i++) {
        d->ring_buf[(head + i) & RING_MASK] = ((uint8_t *)&hdr)[i];
    }
    head = (head + sizeof(hdr)) & RING_MASK;

    /* Write frame bytes */
    for (i = 0; i < flen; i++) {
        d->ring_buf[(head + i) & RING_MASK] = frame[i];
    }
    head = (head + flen) & RING_MASK;

    /* Padding */
    {
        uint32_t pad = (slot_sz - sizeof(slot_hdr_t) - flen);
        for (i = 0; i < pad; i++) {
            d->ring_buf[(head + i) & RING_MASK] = 0;
        }
        head = (head + pad) & RING_MASK;
    }

    d->ring_head = head;
    d->frames_captured++;
    return 0;
}

/* ── Public API ───────────────────────────────────────────────────────────── */

int capture_open(daemon_t *d)
{
    struct sockaddr_ll sll;
    struct ifreq       ifr;
    int                fd;
    int                val;

    if (d->mock_mode) { return 0; }

    fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) {
        util_log("capture", "socket(AF_PACKET) failed: %s", strerror(errno));
        return -1;
    }

    /* Set non-blocking */
    val = fcntl(fd, F_GETFL, 0);
    if (val < 0 || fcntl(fd, F_SETFL, val | O_NONBLOCK) < 0) {
        util_log("capture", "fcntl non-block failed: %s", strerror(errno));
        close(fd);
        return -1;
    }

    /* Resolve interface index */
    memset(&ifr, 0, sizeof(ifr));
    (void)snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", d->wlan_iface);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
        util_log("capture", "SIOCGIFINDEX %s: %s",
                 d->wlan_iface, strerror(errno));
        close(fd);
        return -1;
    }

    /* Bind to interface */
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = ifr.ifr_ifindex;

    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        util_log("capture", "bind AF_PACKET: %s", strerror(errno));
        close(fd);
        return -1;
    }

    /* §2.1: Expand kernel receive buffer to 256 KiB to absorb bursts */
    {
        int rcvbuf = 262144;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0) {
            util_log("capture", "SO_RCVBUF: %s (non-fatal)", strerror(errno));
        }
    }

    d->pkt_fd = fd;
    util_log("capture", "AF_PACKET socket bound to %s (fd=%d)",
             d->wlan_iface, fd);

    /* Attach BPF frame filter if configured (§3.4) */
    if (d->filter_active) {
        (void)capture_set_filter(d, d->filter_mgmt_only,
                                 d->filter_bssid_set ? d->filter_bssid : NULL);
    }
    return 0;
}

void capture_close(daemon_t *d)
{
    if (d->pkt_fd >= 0) {
        close(d->pkt_fd);
        d->pkt_fd = -1;
    }
}

/*
 * capture_build_bpf — Construct classic BPF bytecode for RadioTap + 802.11 (§3.4, §3.5.2).
 *
 * RadioTap it_len is a 16-bit *little-endian* field at bytes 2-3, while classic
 * BPF packet loads are big-endian.  Compose the value manually so that X points
 * at the exact 802.11 header start even for extended RadioTap headers (>255 B).
 */
/*
 * Program layout (all conditional branches use JEQ + a patched JA so the
 * forward targets can be resolved after the whole program is emitted):
 *
 *   X = radiotap it_len
 *   [mgmt_only]  type != mgmt              -> reject
 *   [bssid]      mgmt subtype 4 + Addr1 ff -> accept   (undirected probe req)
 *   [bssid]      Addr1/2/3 == BSSID        -> accept
 *   otherwise                               -> reject
 *
 * Probe requests are the reason a BSSID-filtered capture looked dead: they
 * are management frames with a broadcast Addr1/Addr3, so the old three-address
 * check dropped every one of them before userspace ever saw it.
 */
int capture_build_bpf(bool mgmt_only, const uint8_t *bssid,
                      struct sock_filter *insns, unsigned short max_insns,
                      unsigned short *len_out)
{
    unsigned short pc = 0;
    uint32_t       bssid_hi = 0;
    uint32_t       bssid_lo = 0;
    unsigned short ja_accept[8];
    unsigned short ja_reject[8];
    unsigned short ja_bssid[8];
    int            n_accept = 0;
    int            n_reject = 0;
    int            n_bssid  = 0;
    unsigned short bssid_pc = 0;
    unsigned short mgmt_jeq = 0;
    bool           has_mgmt_jeq = false;
    unsigned short accept_pc;
    unsigned short reject_pc;
    unsigned short i;

    if (!insns || !len_out || max_insns < 48u) { return -1; }
    *len_out = 0;

    if (!mgmt_only && !bssid) { return 0; }

/*
 * Emit one instruction, fatally failing the build if the caller's buffer is
 * too small (a truncated BPF program is worse than no filter).
 */
#define BPF_EMIT(stmt) do { \
    struct sock_filter _bpfi = stmt; \
    if (pc >= max_insns) { return -1; } \
    insns[pc++] = _bpfi; \
} while (0)

#define BPF_FWD_JA(list, n) do { \
    if ((n) >= 8) { return -1; } \
    (list)[(n)++] = pc; \
    BPF_EMIT(BPF_STMT(BPF_JMP | BPF_JA, 0)); \
} while (0)

    /*
     * Classic BPF loads are big-endian; RadioTap it_len is little-endian, so
     * assemble it as (byte[3] << 8) | byte[2] and put it in X.  X then points
     * at the 802.11 Frame Control field, independent of host endianness.
     */
    BPF_EMIT(BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 3));
    BPF_EMIT(BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 8));
    BPF_EMIT(BPF_STMT(BPF_MISC | BPF_TAX, 0));
    BPF_EMIT(BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 2));
    BPF_EMIT(BPF_STMT(BPF_ALU | BPF_OR | BPF_X, 0));
    BPF_EMIT(BPF_STMT(BPF_MISC | BPF_TAX, 0)); /* X = it_len */

    if (mgmt_only) {
        /* Reject anything whose Frame Control Type bits are not Management */
        BPF_EMIT(BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0));
        BPF_EMIT(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0c));
        mgmt_jeq = pc;
        has_mgmt_jeq = (bssid == NULL);
        /* With a BSSID filter, match falls through to the address checks. */
        BPF_EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x00,
                          bssid ? 1 : 0, 0));
        BPF_FWD_JA(ja_reject, n_reject);
    }

    if (bssid) {
        /* Undirected probe requests: mgmt subtype 4, Addr1 broadcast. */
        BPF_EMIT(BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0));
        BPF_EMIT(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0c));
        BPF_EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x00, 1, 0));
        BPF_FWD_JA(ja_bssid, n_bssid);          /* non-mgmt: normal address check */

        BPF_EMIT(BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0));
        BPF_EMIT(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf0));
        BPF_EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40, 1, 0));
        BPF_FWD_JA(ja_bssid, n_bssid);          /* not a probe request */

        BPF_EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_IND, 4));
        BPF_EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xffffffffu, 1, 0));
        BPF_FWD_JA(ja_bssid, n_bssid);          /* directed probe request */

        BPF_EMIT(BPF_STMT(BPF_LD | BPF_H | BPF_IND, 8));
        BPF_EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xffffu, 1, 0));
        BPF_FWD_JA(ja_bssid, n_bssid);

        BPF_FWD_JA(ja_accept, n_accept);        /* broadcast probe request */

        bssid_pc = pc;

        /* Match BSSID against Addr1 (X+4), Addr2 (X+10) and Addr3 (X+16).
         * Addr3 is the BSSID for Management frames; Data/EAPOL frames carry
         * the BSSID in Addr1 (ToDS) or Addr2 (FromDS), so all three are
         * checked to preserve handshake/data traffic. */
        static const unsigned short addr_offsets[3] = { 4u, 10u, 16u };

        bssid_hi = ((uint32_t)bssid[0] << 24)
                 | ((uint32_t)bssid[1] << 16)
                 | ((uint32_t)bssid[2] << 8)
                 |  (uint32_t)bssid[3];
        bssid_lo = ((uint32_t)bssid[4] << 8)
                 |  (uint32_t)bssid[5];

        for (i = 0; i < 3u; i++) {
            unsigned short off = addr_offsets[i];

            BPF_EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_IND, off));
            /* No match -> skip the low-half check (JA k=3 lands after it) */
            BPF_EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, bssid_hi, 1, 0));
            BPF_EMIT(BPF_STMT(BPF_JMP | BPF_JA, 3));

            BPF_EMIT(BPF_STMT(BPF_LD | BPF_H | BPF_IND,
                              (unsigned short)(off + 4u)));
            /* No match -> skip the accept jump that follows */
            BPF_EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, bssid_lo, 0, 1));
            BPF_FWD_JA(ja_accept, n_accept);
        }

        BPF_FWD_JA(ja_reject, n_reject);
    }

    if (pc == 6u) {
        return -1;
    }

    reject_pc = pc;
    BPF_EMIT(BPF_STMT(BPF_RET | BPF_K, 0));
    accept_pc = pc;
    BPF_EMIT(BPF_STMT(BPF_RET | BPF_K, 65535));

    /* Resolve every forward jump now that labels are known. */
    if (has_mgmt_jeq) {
        insns[mgmt_jeq].jt = (uint8_t)(accept_pc - mgmt_jeq - 1u);
        insns[mgmt_jeq].jf = (uint8_t)(reject_pc - mgmt_jeq - 1u);
    }
    for (i = 0; i < (unsigned short)n_accept; i++) {
        insns[ja_accept[i]].k = (uint32_t)(accept_pc - ja_accept[i] - 1u);
    }
    for (i = 0; i < (unsigned short)n_reject; i++) {
        insns[ja_reject[i]].k = (uint32_t)(reject_pc - ja_reject[i] - 1u);
    }
    for (i = 0; i < (unsigned short)n_bssid; i++) {
        insns[ja_bssid[i]].k = (uint32_t)(bssid_pc - ja_bssid[i] - 1u);
    }

    *len_out = pc;
    return 0;

#undef BPF_EMIT
#undef BPF_FWD_JA
}

/*
 * capture_set_filter — Attach classic BPF bytecode filter to AF_PACKET socket (§3.4).
 * Filters by frame type (mgmt_only) and/or target BSSID.
 */
int capture_set_filter(daemon_t *d, bool mgmt_only, const uint8_t *bssid)
{
    struct sock_filter insns[64];
    unsigned short     pc = 0;
    struct sock_fprog  prog;

    d->filter_mgmt_only = mgmt_only;
    if (bssid) {
        memcpy(d->filter_bssid, bssid, 6);
        d->filter_bssid_set = true;
    } else {
        d->filter_bssid_set = false;
        memset(d->filter_bssid, 0, 6);
    }
    d->filter_active = mgmt_only || d->filter_bssid_set;

    if (!d->filter_active) {
        /* Filter disabled / reset: accept all frames */
        if (!d->mock_mode && d->pkt_fd >= 0) {
            int dummy = 0;
            (void)setsockopt(d->pkt_fd, SOL_SOCKET, SO_DETACH_FILTER, &dummy, sizeof(dummy));
        }
        util_log("capture", "BPF filter detached (all frames accepted)");
        return 0;
    }

    if (capture_build_bpf(mgmt_only, d->filter_bssid_set ? d->filter_bssid : NULL,
                          insns, 64u, &pc) < 0 || pc == 0) {
        util_log("capture", "BPF filter build failed");
        return -1;
    }

    prog.len    = pc;
    prog.filter = insns;

    if (!d->mock_mode && d->pkt_fd >= 0) {
        if (setsockopt(d->pkt_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) < 0) {
            util_log("capture", "SO_ATTACH_FILTER: %s", strerror(errno));
            return -1;
        }
    }

    util_log("capture", "BPF filter attached (%u insns, mgmt_only=%d, bssid_set=%d)",
             pc, (int)mgmt_only, (int)d->filter_bssid_set);
    return 0;
}

/*
 * capture_recover_interface — Self-healing recovery when wlan0 drops (§4.2).
 * Closes stale packet socket, re-enters monitor mode on current channel,
 * and rebinds AF_PACKET + active BPF filter.
 */
int capture_recover_interface(daemon_t *d)
{
    int ch = (d->channel >= CHAN_MIN && d->channel <= CHAN_MAX) ? d->channel : 1;

    util_log("capture", "self-healing: recovering interface %s on ch %d",
             d->wlan_iface, ch);
    capture_close(d);

    if (radio_enter_monitor(d, ch) < 0) {
        util_log("capture", "self-healing: radio_enter_monitor failed");
        return -1;
    }
    if (capture_open(d) < 0) {
        util_log("capture", "self-healing: capture_open failed");
        return -1;
    }
    d->iface_recoveries++;
    util_log("capture", "self-healing: recovery #%llu succeeded",
             (unsigned long long)d->iface_recoveries);
    return 0;
}

/*
 * capture_read_frame — Attempt to read one frame from the packet socket
 * and push it into the ring buffer.
 *
 * Returns:
 *   1  — frame read and pushed (or mock frame generated)
 *   0  — no frame available (EAGAIN/EWOULDBLOCK)
 *  -1  — error
 *  -2  — interface down / missing (ENETDOWN / ENODEV / ENXIO) — triggers self-heal
 */
int capture_read_frame(daemon_t *d)
{
    static uint8_t frame_buf[FRAME_SLOT_MAX];
    ssize_t        n;

    if (d->mock_mode) {
        /* In mock mode, check BSSID filter against synthetic mock frame */
        if (d->filter_bssid_set) {
            static const uint8_t mock_bssid[6] = {0x02, 0x00, 0x00, 0xde, 0xad, 0x01};
            if (memcmp(d->filter_bssid, mock_bssid, 6) != 0) {
                return 0;
            }
        }
        /* Generate one synthetic frame (caller throttles rate) */
        if (MOCK_FRAME_LEN > FRAME_SLOT_MAX - sizeof(slot_hdr_t)) {
            return -1;
        }
        ring_push_frame(d, MOCK_FRAME, (uint16_t)MOCK_FRAME_LEN);
        /* Feed one canned 4-way handshake through the real parser so the
         * harvest path is exercised end-to-end without a radio. The four
         * EAPOL frames enter the critical ring from hs_observe. */
        hs_mock_inject(d);
        /* Same for the station inventory: a probing client and an
         * associated one. */
        cl_mock_inject(d);
        return 1;
    }

    for (;;) {
        n = recv(d->pkt_fd, frame_buf, sizeof(frame_buf), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR)              { continue; }
            if (errno == EAGAIN || errno == EWOULDBLOCK) { return 0; }
            if (errno == ENETDOWN || errno == ENODEV || errno == ENXIO) {
                util_log("capture", "recv interface lost (%s) — requesting recovery",
                         strerror(errno));
                return -2;
            }
            util_log("capture", "recv: %s", strerror(errno));
            return -1;
        }
        break;
    }

    if (n < 8) {
        /* Too short to be a valid RadioTap + 802.11 frame; discard */
        return 0;
    }

    /* Handshake harvesting and the critical EAPOL ring both see this frame
     * before it enters the best-effort UDP ring. crit_offer runs inside
     * hs_observe. Do not call it again here. */
    hs_observe(d, frame_buf, (size_t)n);

    /* Station inventory: who is here, which AP they are on, what they probe
     * for. Same reasoning — it must not depend on the ring. */
    cl_observe(d, frame_buf, (size_t)n);

    ring_push_frame(d, frame_buf, (uint16_t)n);
    return 1;
}

/*
 * capture_ring_pop — Pop one frame from the ring into buf (for stream.c).
 * Returns frame length, 0 if ring empty, -1 on error.
 */
int capture_ring_pop(daemon_t *d, uint8_t *buf, size_t bufsize,
                     uint16_t *frame_len_out)
{
    slot_hdr_t hdr;
    uint32_t   tail;
    uint32_t   i;
    uint32_t   slot_sz;

    if (!buf || !frame_len_out) { return -1; }
    *frame_len_out = 0;

    if (ring_used(d) == 0) { return 0; }  /* empty */

    tail = d->ring_tail;

    /* Read header */
    for (i = 0; i < sizeof(hdr); i++) {
        ((uint8_t *)&hdr)[i] = d->ring_buf[(tail + i) & RING_MASK];
    }
    tail = (tail + sizeof(hdr)) & RING_MASK;

    if (hdr.frame_bytes == 0 || hdr.frame_bytes > bufsize) {
        /* Corrupt slot — reset ring */
        util_log("capture", "corrupt ring slot %u bytes; resetting ring",
                 hdr.frame_bytes);
        d->ring_tail = d->ring_head;
        return -1;
    }

    /* Read frame bytes */
    for (i = 0; i < hdr.frame_bytes; i++) {
        buf[i] = d->ring_buf[(tail + i) & RING_MASK];
    }
    tail = (tail + hdr.frame_bytes) & RING_MASK;

    /* Skip alignment padding */
    slot_sz = ((uint32_t)sizeof(slot_hdr_t) + hdr.frame_bytes + 3u) & ~3u;
    {
        uint32_t pad = slot_sz - sizeof(slot_hdr_t) - hdr.frame_bytes;
        tail = (tail + pad) & RING_MASK;
    }

    d->ring_tail   = tail;
    *frame_len_out = hdr.frame_bytes;
    return (int)hdr.frame_bytes;
}

/* §2.4: Query kernel PACKET_STATISTICS for hardware-level drop counter.
 * Returns kernel drop count, or -1 if unavailable. */
int capture_get_kernel_drops(daemon_t *d, uint32_t *tp_drops_out)
{
    struct tpacket_stats stats;
    socklen_t            slen = sizeof(stats);

    if (!tp_drops_out) { return -1; }
    *tp_drops_out = 0;

    if (d->mock_mode || d->pkt_fd < 0) { return 0; }

    if (getsockopt(d->pkt_fd, SOL_PACKET, PACKET_STATISTICS,
                   &stats, &slen) < 0) {
        return -1;
    }
    *tp_drops_out = stats.tp_drops;
    return 0;
}
