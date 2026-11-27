#include "../pwn4cd.h"
#include <stdio.h>
#include <string.h>

static int g_failed;

#define CHECK(name, expr) do { \
    if (expr) { printf("  PASS: %s\n", name); } \
    else { printf("  FAIL: %s\n", name); g_failed++; } \
} while (0)

static daemon_t fresh_hop(void)
{
    daemon_t d;
    memset(&d, 0, sizeof(d));
    d.mock_mode = true;
    d.hop_enabled = true;
    d.hop_interval_ms = 50;
    d.hop_channel_count = 3;
    d.hop_channels[0] = 1;
    d.hop_channels[1] = 6;
    d.hop_channels[2] = 11;
    d.hop_index = 0;
    d.channel = 1;
    d.next_hop_ms = util_monotonic_ms() + 50;
    return d;
}

static void test_timeout_does_not_advance(void)
{
    daemon_t d = fresh_hop();
    int64_t now = util_monotonic_ms();
    d.next_hop_ms = now + 2500;
    int remain = hop_timeout_ms(&d, now);
    CHECK("timeout reports remaining", remain >= 2490 && remain <= 2510);
    CHECK("timeout does not advance index", d.hop_index == 0);
    CHECK("timeout does not change channel", d.channel == 1);

    d.next_hop_ms = now - 5;
    CHECK("due timeout is zero", hop_timeout_ms(&d, now) == 0);
    CHECK("due timeout still does not advance", d.hop_index == 0);

    d.hop_enabled = false;
    CHECK("disabled timeout is -1", hop_timeout_ms(&d, now) == -1);
}

static void test_one_advance_when_overdue(void)
{
    daemon_t d = fresh_hop();
    g_mock_channel_delay_ms = 0;
    d.next_hop_ms = util_monotonic_ms() - 1;
    CHECK("first tick advances", hop_on_tick(&d) == 1);
    CHECK("index is 1", d.hop_index == 1);
    CHECK("channel is 6", d.channel == 6);
    int64_t scheduled = d.next_hop_ms;
    CHECK("second tick does not advance", hop_on_tick(&d) == 0);
    CHECK("index stays 1", d.hop_index == 1);
    CHECK("channel stays 6", d.channel == 6);
    CHECK("deadline unchanged", d.next_hop_ms == scheduled);
}

static void test_slow_set_channel_dwells_after_return(void)
{
    daemon_t d = fresh_hop();
    g_mock_channel_delay_ms = 80;
    d.hop_interval_ms = 30;
    d.next_hop_ms = util_monotonic_ms() - 1;
    CHECK("slow tick advances once", hop_on_tick(&d) == 1);
    int64_t after = util_monotonic_ms();
    CHECK("deadline is after the slow call",
          d.next_hop_ms >= after + 30 - 15);
    CHECK("immediate retry does not double-hop", hop_on_tick(&d) == 0);
    CHECK("still channel 6", d.channel == 6);
    g_mock_channel_delay_ms = 0;
}

int main(void)
{
    printf("hop/deadman\n");
    test_timeout_does_not_advance();
    test_one_advance_when_overdue();
    test_slow_set_channel_dwells_after_return();
    /* Task 6 adds dead-man cases here. */
    return g_failed > 0 ? 1 : 0;
}