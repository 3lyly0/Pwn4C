/*
 * critical/flush.c — typed event, pull, and ack for the critical-frame ring.
 *
 * One event per main-loop turn while a client is connected. Pull and ack
 * do not allocate.
 */

#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>

static void crit_hex(const uint8_t *data, size_t len, char *out)
{
    static const char HEX[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; i++) {
        out[i * 2u]     = HEX[(data[i] >> 4) & 0x0fu];
        out[i * 2u + 1] = HEX[data[i] & 0x0fu];
    }
    out[len * 2u] = '\0';
}

static void crit_copy_str(char *dst, size_t cap, const char *src)
{
    size_t i;
    if (!src) { src = ""; }
    for (i = 0; i + 1u < cap && src[i] != '\0'; i++) { dst[i] = src[i]; }
    dst[i] = '\0';
}

void crit_fill_page(pwn4c_v1_CriticalFramesData *out, int limit)
{
    int i;

    if (!out) { return; }
    *out = (pwn4c_v1_CriticalFramesData)pwn4c_v1_CriticalFramesData_init_zero;

    if (limit < 1 || limit > (int)CRIT_PAGE_MAX) { limit = (int)CRIT_PAGE_MAX; }

    out->pending = crit_pending_count();
    out->dropped = crit_dropped_count();
    out->returned = 0;
    out->frames_count = 0;

    for (i = 0; i < limit; i++) {
        uint8_t  body[CRIT_FRAME_MAX];
        uint32_t seq = 0;
        uint16_t len = 0;
        bool     pmkid = false;
        int      channel = 0;
        int      rc;
        pwn4c_v1_CriticalFrame *f;

        rc = crit_copy_nth(i, &seq, &pmkid, &channel, body, sizeof(body), &len);
        if (rc <= 0) { break; }

        f = &out->frames[out->frames_count];
        f->seq = seq;
        crit_copy_str(f->kind, sizeof(f->kind), pmkid ? "pmkid" : "eapol");
        f->channel = channel;
        f->frame_len = (uint32_t)len;
        crit_hex(body, len, f->frame_hex);

        out->frames_count++;
        out->returned++;
    }
}

void crit_fill_ack(pwn4c_v1_AckCriticalFramesData *out, uint32_t through_seq)
{
    uint32_t pending;

    if (!out) { return; }
    pending = crit_ack(through_seq);
    *out = (pwn4c_v1_AckCriticalFramesData)pwn4c_v1_AckCriticalFramesData_init_zero;
    out->acked_through = through_seq;
    out->pending = pending;
    out->dropped = crit_dropped_count();
}

void crit_flush(daemon_t *d)
{
    uint8_t  body[CRIT_FRAME_MAX];
    uint32_t seq = 0;
    uint16_t len = 0;
    bool     pmkid = false;
    int      channel = 0;
    pwn4c_v1_CriticalFrameEvent ev;

    if (!d || d->ctrl_client_fd < 0) { return; }
    if (crit_copy_oldest_unpushed(&seq, &pmkid, &channel,
                                  body, sizeof(body), &len) != 1) {
        return;
    }

    ev = (pwn4c_v1_CriticalFrameEvent)pwn4c_v1_CriticalFrameEvent_init_zero;
    ev.seq = seq;
    crit_copy_str(ev.kind, sizeof(ev.kind), pmkid ? "pmkid" : "eapol");
    ev.channel = channel;
    ev.frame_len = (uint32_t)len;
    crit_hex(body, len, ev.frame_hex);
    ev.dropped = crit_dropped_count();

    ctrl_event_critical(d, &ev);
}
