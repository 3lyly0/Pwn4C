#include "pwn4cd.h"

int hop_timeout_ms(const daemon_t *d, int64_t now_ms)
{
    int64_t remain;

    if (!d->hop_enabled || d->hop_channel_count <= 0) { return -1; }
    remain = d->next_hop_ms - now_ms;
    if (remain <= 0) { return 0; }
    if (remain > 60000) { return 60000; }
    return (int)remain;
}

int hop_on_tick(daemon_t *d)
{
    int64_t now_ms;
    int     nxt;

    if (!d->hop_enabled || d->hop_channel_count <= 0) { return 0; }
    now_ms = util_monotonic_ms();
    if (now_ms < d->next_hop_ms) { return 0; }

    d->hop_index = (d->hop_index + 1) % d->hop_channel_count;
    nxt = d->hop_channels[d->hop_index];
    (void)radio_set_channel(d, nxt);
    /* Dwell starts when the radio call returns, so a slow iw cannot
     * also make this tick overdue for a second advance. */
    d->next_hop_ms = util_monotonic_ms() + (int64_t)d->hop_interval_ms;
    util_log("hop", "channel -> %d (dwell %dms)", d->channel, d->hop_interval_ms);
    return 1;
}