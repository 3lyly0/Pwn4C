/*
 * tests/test_critical.c — Bounded EAPOL/PMKID ring.
 * No JSON and no sockets. The TCP flush is covered by mock_transcript.sh.
 */

#include <stdio.h>
#include <string.h>

#include "../pwn4cd.h"

static int g_passed;
static int g_failed;

#define PASS(name) do { printf("  PASS: %s\n", name); g_passed++; } while (0)
#define FAIL(name, ...) do { \
    printf("  FAIL: %s — ", name); printf(__VA_ARGS__); printf("\n"); \
    g_failed++; } while (0)
#define CHECK(name, expr) do { \
    if (expr) { PASS(name); } else { FAIL(name, "assertion failed"); } \
} while (0)

static void test_refuse(void)
{
    uint8_t big[CRIT_FRAME_MAX + 1];
    uint8_t one[4] = {1, 2, 3, 4};

    crit_reset();
    memset(big, 0xab, sizeof(big));
    CHECK("null refused", crit_offer(NULL, 4, false, 6) == 0);
    CHECK("empty refused", crit_offer(one, 0, false, 6) == 0);
    CHECK("oversize refused", crit_offer(big, sizeof(big), true, 6) == 0);
    CHECK("refused frames are not pending", crit_pending_count() == 0);
    CHECK("three refuses counted", crit_dropped_count() == 3);
}

static void test_order_and_ack(void)
{
    uint8_t a[4] = {0x11, 0x00, 0x00, 0x00};
    uint8_t b[4] = {0x22, 0x00, 0x00, 0x00};
    uint8_t dst[CRIT_FRAME_MAX];
    uint32_t seq = 0;
    uint16_t len = 0;
    bool pmkid = false;
    int channel = 0;

    crit_reset();
    CHECK("store pmkid", crit_offer(a, 4, true, 6) == 1);
    CHECK("store eapol", crit_offer(b, 4, false, 11) == 1);
    CHECK("pending 2", crit_pending_count() == 2);
    CHECK("nth 0", crit_copy_nth(0, &seq, &pmkid, &channel, dst, sizeof(dst), &len) == 1);
    CHECK("nth 0 is seq 1 pmkid", seq == 1 && pmkid && channel == 6 && len == 4 && dst[0] == 0x11);
    CHECK("nth 1", crit_copy_nth(1, &seq, &pmkid, &channel, dst, sizeof(dst), &len) == 1);
    CHECK("nth 1 is seq 2 eapol", seq == 2 && !pmkid && channel == 11 && dst[0] == 0x22);
    CHECK("nth 2 missing", crit_copy_nth(2, &seq, &pmkid, &channel, dst, sizeof(dst), &len) == 0);
    CHECK("ack 0 is a no-op", crit_ack(0) == 2);
    CHECK("ack through 1 leaves one", crit_ack(1) == 1);
    CHECK("remaining is seq 2", crit_copy_nth(0, &seq, &pmkid, &channel, dst, sizeof(dst), &len) == 1 && seq == 2);
    CHECK("ack through 99 clears", crit_ack(99) == 0);
    CHECK("repeat ack stays empty", crit_ack(99) == 0);
    CHECK("drops were not cleared by ack", crit_dropped_count() == 0);
}

static void test_full_does_not_evict(void)
{
    uint8_t body[4] = {9, 9, 9, 9};
    uint8_t dst[4];
    uint32_t seq = 0;
    uint16_t len = 0;
    bool pmkid = false;
    int channel = 0;
    int i;

    crit_reset();
    for (i = 0; i < (int)CRIT_SLOTS; i++) {
        body[0] = (uint8_t)i;
        if (crit_offer(body, 4, false, 1) != 1) {
            FAIL("fill slot", "offer %d refused early", i);
            return;
        }
    }
    body[0] = 0xff;
    CHECK("33rd is refused", crit_offer(body, 4, false, 1) == 0);
    CHECK("pending stays 32", crit_pending_count() == CRIT_SLOTS);
    CHECK("one overflow drop", crit_dropped_count() == 1);
    CHECK("oldest seq still 1",
          crit_copy_nth(0, &seq, &pmkid, &channel, dst, sizeof(dst), &len) == 1
          && seq == 1 && dst[0] == 0);
    CHECK("ack frees every stored seq", crit_ack(CRIT_SLOTS) == 0);
    CHECK("drop count survives the free", crit_dropped_count() == 1);
    CHECK("next offer is seq 33", crit_offer(body, 4, true, 3) == 1);
    CHECK("seq 33", crit_copy_nth(0, &seq, &pmkid, &channel, dst, sizeof(dst), &len) == 1
          && seq == 33 && pmkid && dst[0] == 0xff);
}

static void test_rearm(void)
{
    uint8_t body[2] = {0x0a, 0x0b};
    uint8_t dst[8];
    uint32_t seq = 0;
    uint32_t again = 0;
    uint16_t len = 0;
    bool pmkid = false;
    int channel = 0;

    crit_reset();
    CHECK("offer one", crit_offer(body, 2, false, 6) == 1);
    CHECK("first push", crit_copy_oldest_unpushed(&seq, &pmkid, &channel, dst, sizeof(dst), &len) == 1);
    CHECK("pushed seq 1", seq == 1 && len == 2 && dst[1] == 0x0b);
    CHECK("second push finds nothing",
          crit_copy_oldest_unpushed(&again, &pmkid, &channel, dst, sizeof(dst), &len) == 0);
    crit_rearm_push();
    CHECK("rearm keeps the slot", crit_pending_count() == 1);
    CHECK("rearm allows another push",
          crit_copy_oldest_unpushed(&again, &pmkid, &channel, dst, sizeof(dst), &len) == 1
          && again == seq);
    crit_clear_pushed(seq);
    CHECK("tiny destination does not push",
          crit_copy_oldest_unpushed(&again, &pmkid, &channel, dst, 0, &len) == -1);
    CHECK("failed copy did not consume the slot",
          crit_copy_oldest_unpushed(&again, &pmkid, &channel, dst, sizeof(dst), &len) == 1);
}

static void test_observe_ignores_non_eapol(void)
{
    uint8_t junk[32];

    crit_reset();
    memset(junk, 0, sizeof(junk));
    hs_observe(NULL, junk, sizeof(junk));
    CHECK("non-eapol observe does not queue", crit_pending_count() == 0);
    CHECK("non-eapol observe does not drop", crit_dropped_count() == 0);
}

int run_critical_tests(void)
{
    g_passed = 0;
    g_failed = 0;

    printf("── Critical EAPOL ring ───────────────────────\n");
    test_refuse();
    test_order_and_ack();
    test_full_does_not_evict();
    test_rearm();
    test_observe_ignores_non_eapol();
    crit_reset();

    printf("  %d passed, %d failed\n", g_passed, g_failed);
    return g_failed;
}
