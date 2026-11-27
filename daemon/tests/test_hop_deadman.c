#include "../pwn4cd.h"
#include <stdio.h>
#include <string.h>

extern int  g_stub_closes;
extern int  g_stub_teardowns;
extern bool g_stub_persist_at_close;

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

static daemon_t fresh_deadman(void)
{
    daemon_t d;
    memset(&d, 0, sizeof(d));
    d.idle_timeout_sec = 2;
    d.ctrl_client_fd = 5;          /* sentinel; stub never calls close(2) */
    d.last_activity_sec = 1000;
    d.state = STATE_MONITORING;
    d.radio_mode = RADIO_MONITOR;
    d.monitor_persist = false;
    d.monitor_ttl_sec = 0;
    d.monitor_deadline_ms = 0;
    return d;
}

static void test_deadman_eval(void)
{
    daemon_t d = fresh_deadman();
    CHECK("fresh is quiet", deadman_eval(&d, 1001) == DEADMAN_QUIET);
    CHECK("disabled is quiet", (d.idle_timeout_sec = 0, deadman_eval(&d, 9999) == DEADMAN_QUIET));
    d.idle_timeout_sec = 2;
    d.ctrl_client_fd = -1;
    CHECK("no client is quiet", deadman_eval(&d, 9999) == DEADMAN_QUIET);
    d.ctrl_client_fd = 5;
    CHECK("exact boundary tears down", deadman_eval(&d, 1002) == DEADMAN_CLOSE_TEARDOWN);

    d.monitor_persist = true;          /* persist without TTL is not an exemption */
    CHECK("persist without ttl tears down",
          deadman_eval(&d, 1002) == DEADMAN_CLOSE_TEARDOWN);

    d.monitor_ttl_sec = 30;
    d.monitor_deadline_ms = 1;
    CHECK("persist plus ttl keeps monitor",
          deadman_eval(&d, 1002) == DEADMAN_CLOSE_KEEP);

    char buf[160];
    deadman_format(DEADMAN_CLOSE_TEARDOWN, 2, 0, buf, sizeof(buf));
    CHECK("teardown log",
          strcmp(buf, "dead-man: no control message for 2s — closed client and stopped monitor") == 0);
    deadman_format(DEADMAN_CLOSE_KEEP, 2, 30, buf, sizeof(buf));
    CHECK("keep log",
          strcmp(buf, "dead-man: no control message for 2s — closed client; monitor persists (ttl=30s)") == 0);
}

static void test_deadman_apply(void)
{
    daemon_t d = fresh_deadman();
    d.last_activity_sec = util_monotonic_sec() - 5;
    g_stub_closes = 0;
    g_stub_teardowns = 0;
    deadman_apply(&d);
    CHECK("teardown closed once", g_stub_closes == 1);
    CHECK("teardown saw persist cleared", g_stub_persist_at_close == false);
    CHECK("teardown ran", g_stub_teardowns == 1);
    CHECK("client fd cleared", d.ctrl_client_fd < 0);

    d = fresh_deadman();
    d.last_activity_sec = util_monotonic_sec() - 5;
    d.monitor_persist = true;
    d.monitor_ttl_sec = 30;
    d.monitor_deadline_ms = util_monotonic_ms() + 30000;
    g_stub_closes = 0;
    g_stub_teardowns = 0;
    deadman_apply(&d);
    CHECK("keep closed once", g_stub_closes == 1);
    CHECK("keep left persist set", g_stub_persist_at_close == true);
    CHECK("keep did not tear down", g_stub_teardowns == 0);
    CHECK("keep left monitor state", d.state == STATE_MONITORING);
}

int main(void)
{
    printf("hop/deadman\n");
    test_timeout_does_not_advance();
    test_one_advance_when_overdue();
    test_slow_set_channel_dwells_after_return();
    test_deadman_eval();
    test_deadman_apply();
    return g_failed > 0 ? 1 : 0;
}