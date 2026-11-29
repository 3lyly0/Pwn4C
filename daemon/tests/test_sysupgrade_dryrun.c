#include "../pwn4cd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

static char g_state[32];
static char g_code[64];
static bool g_terminal;
static bool g_ok;
static bool g_rebooting;

void ctrl_copy_str(char *dst, size_t cap, const char *src)
{
    snprintf(dst, cap, "%s", src != NULL ? src : "");
}

void ctrl_reply_error(daemon_t *d, const char *id, const char *code,
                      const char *msg)
{
    (void)d;
    (void)id;
    (void)code;
    (void)msg;
}

void ctrl_reply_upgrade(daemon_t *d, const char *id,
                        const pwn4c_v1_UpgradeData *msg)
{
    (void)d;
    (void)id;
    (void)msg;
}

void ctrl_event_upgrade_progress(daemon_t *d, uint32_t op_id,
                                 const char *state, int pct, int bytes_done,
                                 int bytes_total, bool terminal, bool ok,
                                 bool rebooting, const char *error_code,
                                 const char *message, bool mock)
{
    (void)d;
    (void)op_id;
    (void)pct;
    (void)bytes_done;
    (void)bytes_total;
    (void)message;
    (void)mock;
    snprintf(g_state, sizeof(g_state), "%s", state != NULL ? state : "");
    snprintf(g_code, sizeof(g_code), "%s", error_code != NULL ? error_code : "");
    if (terminal) {
        g_terminal = true;
        g_ok = ok;
    }
    if (rebooting) {
        g_rebooting = true;
    }
}

void ctrl_event_upgrade_progress_msg(daemon_t *d,
                                     const pwn4c_v1_UpgradeProgress *msg)
{
    (void)d;
    (void)msg;
}

void ctrl_flush_all(daemon_t *d)
{
    (void)d;
}

void ctrl_teardown_all_sockets(daemon_t *d)
{
    (void)d;
}

void ctrl_teardown_monitor(daemon_t *d)
{
    (void)d;
}

bool ed25519_verify_hex(const char *pubkey_hex, const char *sig_hex,
                        const uint8_t *data, size_t len)
{
    (void)pubkey_hex;
    (void)sig_hex;
    (void)data;
    (void)len;
    return false;
}

int mock_upgrade_step(daemon_t *d, int *mock_step, int64_t *last_ms,
                      int bytes_total, bool fail, mock_op_step_t *out)
{
    (void)d;
    (void)mock_step;
    (void)last_ms;
    (void)bytes_total;
    (void)fail;
    (void)out;
    return 0;
}

uint32_t op_alloc_id(daemon_t *d)
{
    (void)d;
    return 1;
}

bool sta_fsm_busy(void)
{
    return false;
}

void util_log(const char *tag, const char *fmt, ...)
{
    (void)tag;
    (void)fmt;
}

int64_t util_monotonic_ms(void)
{
    return 0;
}

static void reset_events(void)
{
    memset(g_state, 0, sizeof(g_state));
    memset(g_code, 0, sizeof(g_code));
    g_terminal = false;
    g_ok = false;
    g_rebooting = false;
}

static int write_script(const char *dir, const char *log_path, int exit_code)
{
    char path[1024];
    FILE *fp;

    snprintf(path, sizeof(path), "%.1000s/sysupgrade-stub", dir);
    fp = fopen(path, "w");
    if (fp == NULL) {
        return -1;
    }
    fprintf(fp, "#!/bin/sh\n");
    fprintf(fp, "printf '%%s\\n' \"$*\" >> '%s'\n", log_path);
    fprintf(fp, "exit %d\n", exit_code);
    fclose(fp);
    if (chmod(path, 0755) != 0) {
        return -1;
    }
    return 0;
}

static int count_lines(const char *path)
{
    FILE *fp;
    char line[1024];
    int n = 0;

    fp = fopen(path, "r");
    if (fp == NULL) {
        return 0;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        n++;
    }
    fclose(fp);
    return n;
}

static int wait_for_lines(const char *path, int want)
{
    int i;

    for (i = 0; i < 200; i++) {
        if (count_lines(path) >= want) {
            return 0;
        }
        usleep(10000);
    }
    return -1;
}

static int line_equals(const char *path, int index, const char *want)
{
    FILE *fp;
    char line[1024];
    int n = 0;

    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (n == index) {
            size_t len = strlen(line);
            if (len > 0 && line[len - 1] == '\n') {
                line[len - 1] = '\0';
            }
            fclose(fp);
            return strcmp(line, want) == 0 ? 0 : -1;
        }
        n++;
    }
    fclose(fp);
    return -1;
}

static int test_dryrun_pass(const char *dir)
{
    char log_path[1024];
    char script_dir[1024];
    char image[1024];
    char expect[1024];
    daemon_t d;
    FILE *fp;
    int rc;

    snprintf(log_path, sizeof(log_path), "%.1000s/pass.log", dir);
    snprintf(script_dir, sizeof(script_dir), "%.1000s/pass", dir);
    if (mkdir(script_dir, 0755) != 0) {
        return -1;
    }
    if (write_script(script_dir, log_path, 0) != 0) {
        return -1;
    }
    snprintf(image, sizeof(image), "%.1000s/image.bin", script_dir);
    fp = fopen(image, "wb");
    if (fp == NULL) {
        return -1;
    }
    fputs("firmware", fp);
    fclose(fp);

    {
        char script[1024];
        snprintf(script, sizeof(script), "%.1000s/sysupgrade-stub", script_dir);
        setenv("PWN4C_SYSUPGRADE_BIN", script, 1);
    }
    reset_events();
    memset(&d, 0, sizeof(d));

    rc = upgrade_flash_firmware(&d, image, 8);
    if (rc != 0) {
        fprintf(stderr, "pass: upgrade_flash_firmware returned %d\n", rc);
        return -1;
    }
    if (wait_for_lines(log_path, 2) != 0) {
        fprintf(stderr, "pass: expected two stub invocations\n");
        return -1;
    }
    snprintf(expect, sizeof(expect), "-T %.1000s", image);
    if (line_equals(log_path, 0, expect) != 0) {
        fprintf(stderr, "pass: dry-run argv mismatch\n");
        return -1;
    }
    if (line_equals(log_path, 1, image) != 0) {
        fprintf(stderr, "pass: flash argv mismatch\n");
        return -1;
    }
    if (!g_terminal || !g_ok || !g_rebooting || strcmp(g_state, "rebooting") != 0) {
        fprintf(stderr, "pass: unexpected events state=%s ok=%d rebooting=%d\n",
                g_state, g_ok, g_rebooting);
        return -1;
    }
    if (strcmp(g_code, "") != 0) {
        fprintf(stderr, "pass: unexpected error code %s\n", g_code);
        return -1;
    }
    return 0;
}

static int test_dryrun_fail(const char *dir)
{
    char log_path[1024];
    char script_dir[1024];
    char image[1024];
    char expect[1024];
    daemon_t d;
    FILE *fp;
    int rc;

    snprintf(log_path, sizeof(log_path), "%.1000s/fail.log", dir);
    snprintf(script_dir, sizeof(script_dir), "%.1000s/fail", dir);
    if (mkdir(script_dir, 0755) != 0) {
        return -1;
    }
    if (write_script(script_dir, log_path, 1) != 0) {
        return -1;
    }
    snprintf(image, sizeof(image), "%.1000s/image.bin", script_dir);
    fp = fopen(image, "wb");
    if (fp == NULL) {
        return -1;
    }
    fputs("firmware", fp);
    fclose(fp);

    {
        char script[1024];
        snprintf(script, sizeof(script), "%.1000s/sysupgrade-stub", script_dir);
        setenv("PWN4C_SYSUPGRADE_BIN", script, 1);
    }
    reset_events();
    memset(&d, 0, sizeof(d));

    rc = upgrade_flash_firmware(&d, image, 8);
    if (rc == 0) {
        fprintf(stderr, "fail: upgrade_flash_firmware accepted a failed dry-run\n");
        return -1;
    }
    if (count_lines(log_path) != 1) {
        fprintf(stderr, "fail: expected exactly one stub invocation, got %d\n",
                count_lines(log_path));
        return -1;
    }
    snprintf(expect, sizeof(expect), "-T %.1000s", image);
    if (line_equals(log_path, 0, expect) != 0) {
        fprintf(stderr, "fail: dry-run argv mismatch\n");
        return -1;
    }
    usleep(50000);
    if (count_lines(log_path) != 1) {
        fprintf(stderr, "fail: sysupgrade was spawned after a failed dry-run\n");
        return -1;
    }
    if (!g_terminal || g_ok || g_rebooting) {
        fprintf(stderr, "fail: unexpected events terminal=%d ok=%d rebooting=%d\n",
                g_terminal, g_ok, g_rebooting);
        return -1;
    }
    if (strcmp(g_state, "failed") != 0
        || strcmp(g_code, "UPGRADE_VERIFY_FAILED") != 0) {
        fprintf(stderr, "fail: state=%s code=%s\n", g_state, g_code);
        return -1;
    }
    if (access(image, F_OK) == 0) {
        fprintf(stderr, "fail: rejected artifact was not removed\n");
        return -1;
    }
    return 0;
}

int main(void)
{
    char dir[] = "/tmp/pwn4c-dryrun-XXXXXX";

    if (mkdtemp(dir) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    if (test_dryrun_pass(dir) != 0) {
        return 1;
    }
    if (test_dryrun_fail(dir) != 0) {
        return 1;
    }
    printf("PASS: sysupgrade -T dry-run gate\n");
    return 0;
}
