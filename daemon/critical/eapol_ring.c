/*
 * critical/eapol_ring.c — Bounded EAPOL/PMKID slots.
 *
 * Fed from hs_observe after eapol_parse_frame accepts a frame. The copy
 * outlives the capture buffer and a TCP disconnect. Flush and JSON live
 * in flush.c. This file does not format text and does not allocate.
 */

#include "pwn4cd.h"

#include <string.h>

typedef struct {
    bool     used;
    bool     pushed;
    bool     pmkid;
    int      channel;
    uint32_t seq;
    uint16_t len;
    uint8_t  frame[CRIT_FRAME_MAX];
} crit_slot_t;

static crit_slot_t s_slots[CRIT_SLOTS];
static uint32_t    s_next;     /* 0 means "next seq is 1" until the first store */
static uint32_t    s_dropped;

static void crit_note_drop(void)
{
    if (s_dropped != UINT32_MAX) { s_dropped++; }
}

void crit_reset(void)
{
    memset(s_slots, 0, sizeof(s_slots));
    s_next    = 1;
    s_dropped = 0;
}

uint32_t crit_pending_count(void)
{
    uint32_t n = 0;
    size_t   i;

    for (i = 0; i < CRIT_SLOTS; i++) {
        if (s_slots[i].used) { n++; }
    }
    return n;
}

uint32_t crit_dropped_count(void)
{
    return s_dropped;
}

void crit_rearm_push(void)
{
    size_t i;

    for (i = 0; i < CRIT_SLOTS; i++) {
        s_slots[i].pushed = false;
    }
}

void crit_clear_pushed(uint32_t seq)
{
    size_t i;

    if (seq == 0) { return; }
    for (i = 0; i < CRIT_SLOTS; i++) {
        if (s_slots[i].used && s_slots[i].seq == seq) {
            s_slots[i].pushed = false;
            return;
        }
    }
}

static int crit_seq_live(uint32_t seq)
{
    size_t i;

    for (i = 0; i < CRIT_SLOTS; i++) {
        if (s_slots[i].used && s_slots[i].seq == seq) { return 1; }
    }
    return 0;
}

static crit_slot_t *crit_free_slot(void)
{
    size_t i;

    for (i = 0; i < CRIT_SLOTS; i++) {
        if (!s_slots[i].used) { return &s_slots[i]; }
    }
    return NULL;
}

int crit_offer(const uint8_t *frame, size_t len, bool pmkid, int channel)
{
    crit_slot_t *slot;
    uint32_t     seq;

    if (!frame || len == 0 || len > CRIT_FRAME_MAX) {
        crit_note_drop();
        return 0;
    }
    slot = crit_free_slot();
    if (!slot) {
        crit_note_drop();
        return 0;
    }
    seq = (s_next == 0) ? 1u : s_next;
    if (seq == 0 || crit_seq_live(seq)) {
        crit_note_drop();
        return 0;
    }
    memset(slot, 0, sizeof(*slot));
    slot->used    = true;
    slot->pushed  = false;
    slot->pmkid   = pmkid;
    slot->channel = channel;
    slot->seq     = seq;
    slot->len     = (uint16_t)len;
    memcpy(slot->frame, frame, len);
    s_next = (seq == UINT32_MAX) ? 1u : seq + 1u;
    return 1;
}

uint32_t crit_ack(uint32_t through_seq)
{
    size_t i;

    for (i = 0; i < CRIT_SLOTS; i++) {
        if (s_slots[i].used && s_slots[i].seq != 0 && s_slots[i].seq <= through_seq) {
            memset(&s_slots[i], 0, sizeof(s_slots[i]));
        }
    }
    return crit_pending_count();
}

/* Smallest used seq strictly greater than prev. prev 0 selects the smallest. */
static int crit_next_seq(uint32_t prev, uint32_t *out)
{
    size_t   i;
    int      found = 0;
    uint32_t best = 0;

    for (i = 0; i < CRIT_SLOTS; i++) {
        if (!s_slots[i].used) { continue; }
        if (prev != 0 && s_slots[i].seq <= prev) { continue; }
        if (!found || s_slots[i].seq < best) {
            best  = s_slots[i].seq;
            found = 1;
        }
    }
    if (!found) { return 0; }
    *out = best;
    return 1;
}

static crit_slot_t *crit_find(uint32_t seq)
{
    size_t i;

    for (i = 0; i < CRIT_SLOTS; i++) {
        if (s_slots[i].used && s_slots[i].seq == seq) { return &s_slots[i]; }
    }
    return NULL;
}

static int crit_copy_slot(crit_slot_t *slot, uint32_t *seq, bool *pmkid, int *channel,
                          uint8_t *dst, uint16_t dst_cap, uint16_t *len)
{
    if (!slot || !seq || !pmkid || !channel || !dst || !len) { return -1; }
    if (dst_cap < slot->len) { return -1; }
    *seq     = slot->seq;
    *pmkid   = slot->pmkid;
    *channel = slot->channel;
    *len     = slot->len;
    if (slot->len > 0) { memcpy(dst, slot->frame, slot->len); }
    return 1;
}

int crit_copy_nth(int nth, uint32_t *seq, bool *pmkid, int *channel,
                  uint8_t *dst, uint16_t dst_cap, uint16_t *len)
{
    uint32_t    prev = 0;
    uint32_t    want = 0;
    int         rank;
    crit_slot_t *slot;

    if (nth < 0) { return 0; }
    for (rank = 0; rank <= nth; rank++) {
        if (!crit_next_seq(prev, &want)) { return 0; }
        prev = want;
    }
    slot = crit_find(want);
    return crit_copy_slot(slot, seq, pmkid, channel, dst, dst_cap, len);
}

int crit_copy_oldest_unpushed(uint32_t *seq, bool *pmkid, int *channel,
                              uint8_t *dst, uint16_t dst_cap, uint16_t *len)
{
    uint32_t     prev = 0;
    uint32_t     want = 0;
    crit_slot_t *slot;
    int          rc;

    for (;;) {
        if (!crit_next_seq(prev, &want)) { return 0; }
        slot = crit_find(want);
        if (!slot) { return 0; }
        if (!slot->pushed) { break; }
        prev = want;
    }
    rc = crit_copy_slot(slot, seq, pmkid, channel, dst, dst_cap, len);
    if (rc == 1) { slot->pushed = true; }
    return rc;
}
