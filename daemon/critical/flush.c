/*
 * critical/flush.c — NDJSON for the critical-frame ring.
 *
 * One event per main-loop turn while a client is connected. Pull and ack
 * do not allocate. The page cap keeps the line inside JSON_BUF_LEN.
 */

#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>

static char s_page[6144];
static char s_ack[128];
static char s_event[JSON_BUF_LEN];
static char s_hex[CRIT_FRAME_MAX * 2u + 1u];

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

const char *crit_frames_json(int limit)
{
    char     frames[4096];
    char     obj[900];
    size_t   used = 0;
    int      n = 0;
    int      i;
    int      wr;

    if (limit < 1 || limit > (int)CRIT_PAGE_MAX) { limit = (int)CRIT_PAGE_MAX; }
    frames[0] = '\0';

    for (i = 0; i < limit; i++) {
        uint8_t  body[CRIT_FRAME_MAX];
        uint32_t seq = 0;
        uint16_t len = 0;
        bool     pmkid = false;
        int      channel = 0;
        int      rc;
        size_t   obj_len;

        rc = crit_copy_nth(i, &seq, &pmkid, &channel, body, sizeof(body), &len);
        if (rc == 0) { break; }
        if (rc < 0) { break; }
        crit_hex(body, len, s_hex);
        wr = snprintf(obj, sizeof(obj),
                      "%s{\"seq\":%u,\"kind\":\"%s\",\"channel\":%d,"
                      "\"frame_len\":%u,\"frame_hex\":\"%s\"}",
                      (n == 0) ? "" : ",",
                      seq,
                      pmkid ? "pmkid" : "eapol",
                      channel,
                      (unsigned)len,
                      s_hex);
        if (wr < 0 || (size_t)wr >= sizeof(obj)) { break; }
        obj_len = (size_t)wr;
        if (used + obj_len + 1u >= sizeof(frames)) { break; }
        memcpy(frames + used, obj, obj_len + 1u);
        used += obj_len;
        n++;
    }

    wr = snprintf(s_page, sizeof(s_page),
                  "{\"pending\":%u,\"dropped\":%u,\"returned\":%d,\"frames\":[%s]}",
                  crit_pending_count(),
                  crit_dropped_count(),
                  n,
                  frames);
    if (wr < 0 || (size_t)wr >= sizeof(s_page)) {
        /* 50 characters plus the terminating NUL. */
        static const char empty_page[] =
            "{\"pending\":0,\"dropped\":0,\"returned\":0,\"frames\":[]}";
        memcpy(s_page, empty_page, sizeof(empty_page));
    }
    return s_page;
}

const char *crit_ack_json(uint32_t through_seq)
{
    uint32_t pending = crit_ack(through_seq);
    int      wr;

    wr = snprintf(s_ack, sizeof(s_ack),
                  "{\"acked_through\":%u,\"pending\":%u,\"dropped\":%u}",
                  through_seq, pending, crit_dropped_count());
    if (wr < 0 || (size_t)wr >= sizeof(s_ack)) {
        /* 43 characters plus the terminating NUL. */
        static const char empty_ack[] =
            "{\"acked_through\":0,\"pending\":0,\"dropped\":0}";
        memcpy(s_ack, empty_ack, sizeof(empty_ack));
    }
    return s_ack;
}

void crit_flush(daemon_t *d)
{
    uint8_t  body[CRIT_FRAME_MAX];
    uint32_t seq = 0;
    uint16_t len = 0;
    bool     pmkid = false;
    int      channel = 0;
    int      wr;

    if (!d || d->ctrl_client_fd < 0) { return; }
    if (crit_copy_oldest_unpushed(&seq, &pmkid, &channel,
                                  body, sizeof(body), &len) != 1) {
        return;
    }
    crit_hex(body, len, s_hex);
    wr = snprintf(s_event, sizeof(s_event),
                  "{\"id\":null,\"event\":\"CRITICAL_FRAME\",\"data\":{"
                  "\"seq\":%u,\"kind\":\"%s\",\"channel\":%d,\"frame_len\":%u,"
                  "\"frame_hex\":\"%s\",\"dropped\":%u}}\n",
                  seq,
                  pmkid ? "pmkid" : "eapol",
                  channel,
                  (unsigned)len,
                  s_hex,
                  crit_dropped_count());
    if (wr < 0 || (size_t)wr >= sizeof(s_event)) {
        crit_clear_pushed(seq);
        return;
    }
    ctrl_send(d, s_event);
}
