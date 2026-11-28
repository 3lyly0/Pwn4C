#include "../pwn4cd.h"

#include <stdio.h>
#include <string.h>

static int g_failed;

static void check(const char *name, int ok)
{
    if (ok) {
        printf("  PASS: %s\n", name);
        return;
    }
    printf("  FAIL: %s\n", name);
    g_failed++;
}

static void test_spawn_returns_while_child_runs(void)
{
    util_child_t ch;
    char *argv[] = {"sleep", "30", NULL};
    int64_t t0;
    int64_t dt;

    memset(&ch, 0, sizeof(ch));
    ch.stdout_fd = -1;
    t0 = util_monotonic_ms();
    check("spawn sleep", util_spawn_argv(&ch, argv, false) == 0);
    dt = util_monotonic_ms() - t0;
    check("spawn did not wait", dt < 500);
    check("child still running", util_child_poll(&ch, 0, t0) == 0);
    util_child_release(&ch);
    check("released", ch.pid == 0);
}

static void test_true_exit_code(void)
{
    util_child_t ch;
    char *argv[] = {"/bin/true", NULL};
    int i;

    memset(&ch, 0, sizeof(ch));
    ch.stdout_fd = -1;
    check("spawn true", util_spawn_argv(&ch, argv, false) == 0);
    for (i = 0; i < 50; i++) {
        if (util_child_poll(&ch, 0, util_monotonic_ms()) == 1) {
            break;
        }
        util_sleep_ms(10);
    }
    check("true exit 0", ch.exit_code == 0 && ch.pid == 0);
    util_child_release(&ch);
}

static void test_shell_exit_code(void)
{
    util_child_t ch;
    int i;

    memset(&ch, 0, sizeof(ch));
    ch.stdout_fd = -1;
    check("spawn shell", util_spawn_shell(&ch, "exit 3") == 0);
    for (i = 0; i < 50; i++) {
        if (util_child_poll(&ch, 0, util_monotonic_ms()) == 1) {
            break;
        }
        util_sleep_ms(10);
    }
    check("shell exit 3", ch.exit_code == 3);
    util_child_release(&ch);
}

static void test_capture_echo(void)
{
    util_child_t ch;
    char *argv[] = {"/bin/echo", "hi", NULL};
    char buf[32];
    size_t n = 0;
    int i;

    memset(&ch, 0, sizeof(ch));
    ch.stdout_fd = -1;
    memset(buf, 0, sizeof(buf));
    check("spawn echo", util_spawn_argv(&ch, argv, true) == 0);
    for (i = 0; i < 50; i++) {
        (void)util_child_read(&ch, buf, &n, sizeof(buf));
        if (util_child_poll(&ch, 0, util_monotonic_ms()) == 1) {
            break;
        }
        util_sleep_ms(10);
    }
    (void)util_child_read(&ch, buf, &n, sizeof(buf));
    check("echo text", strcmp(buf, "hi\n") == 0);
    check("echo exit 0", ch.exit_code == 0);
    util_child_release(&ch);
}

int run_spawn_tests(void)
{
    printf("=== Non-blocking spawn ===\n");
    test_spawn_returns_while_child_runs();
    test_true_exit_code();
    test_shell_exit_code();
    test_capture_echo();
    return g_failed;
}

#ifndef TEST_COMBINED
int main(void)
{
    return run_spawn_tests() == 0 ? 0 : 1;
}
#endif
