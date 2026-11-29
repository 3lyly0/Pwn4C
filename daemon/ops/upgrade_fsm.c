/*
 * upgrade_fsm.c — Non-blocking UPGRADE. Accepted reply first, then a polled
 * download, a polled checksum, then a detached sysupgrade. No shell.
 */
#include "pwn4cd.h"
#include "crypto/ed25519_verify.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <syslog.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/mman.h>

#define UPGRADE_TMP_PATH    "/tmp/pwn4c-upgrade.bin"
#define UPGRADE_MIN_BYTES   (512 * 1024)
#define UPGRADE_MAX_BYTES   (8 * 1024 * 1024)

#define DAEMON_MIN_BYTES    (64 * 1024)
#define DAEMON_MAX_BYTES    (4 * 1024 * 1024)

#define ELF_MAGIC_0         0x7f
#define ELF_MAGIC_1         'E'
#define ELF_MAGIC_2         'L'
#define ELF_MAGIC_3         'F'

enum {
    UP_IDLE = 0,
    UP_TEARDOWN,
    UP_FETCH,
    UP_WGET,
    UP_HASH,
    UP_SIG_VERIFY,
    UP_FLASH
};

static struct {
    bool         active;
    bool         fail;
    bool         spawned;
    uint32_t     op_id;
    int          state;
    int          pct;
    int          size;
    int          mock_step;
    int64_t      state_ms;
    int64_t      mock_last_ms;
    util_child_t child;
    char         url[256];
    char         sha[80];
    char         sum[128];
    size_t       sum_len;
    char         sig[129];
    char         target[16];
    bool         need_sig;
} u;

static void up_emit(daemon_t *d, const char *state, int pct, int bytes_done,
                    bool terminal, bool ok, bool rebooting,
                    const char *error_code, const char *message)
{
    ctrl_event_upgrade_progress(d, u.op_id, state, pct, bytes_done, u.size,
                                terminal, ok, rebooting, error_code, message,
                                d->mock_mode);
    u.pct = pct;
}

static void up_clear(void)
{
    util_child_release(&u.child);
    u.active = false;
    u.spawned = false;
    u.state = UP_IDLE;
}

static int upgrade_tmp_path(daemon_t *d, char *out, size_t out_len)
{
    size_t n;

    if (strcmp(u.target, "daemon") != 0) {
        if (strlen(UPGRADE_TMP_PATH) + 1u > out_len) {
            return -1;
        }
        memcpy(out, UPGRADE_TMP_PATH, sizeof(UPGRADE_TMP_PATH));
        return 0;
    }

    n = strlen(d->self_bin);
    if (n == 0 || n + sizeof(".new") > out_len) {
        return -1;
    }
    memcpy(out, d->self_bin, n);
    memcpy(out + n, ".new", sizeof(".new"));
    return 0;
}

static void up_emit_hotswap(daemon_t *d, int bytes_done, int pct)
{
    pwn4c_v1_UpgradeProgress msg = pwn4c_v1_UpgradeProgress_init_zero;

    msg.bytes_done   = bytes_done;
    msg.bytes_total  = u.size;
    msg.mock         = d->mock_mode;
    msg.ok           = true;
    msg.op_id        = (int32_t)u.op_id;
    msg.progress_pct = pct;
    msg.rebooting    = false;
    msg.hotswap      = true;
    msg.terminal     = true;
    (void)snprintf(msg.state, sizeof(msg.state), "hotswap");
    ctrl_event_upgrade_progress_msg(d, &msg);
    u.pct = pct;
}

static void up_fail_artifact(daemon_t *d, const char *path, const char *code,
                             const char *msg)
{
    if (path != NULL) {
        (void)unlink(path);
    }
    up_emit(d, "failed", u.pct > 0 ? u.pct : 5, 0, true, false, false, code, msg);
    up_clear();
}

static void up_fail(daemon_t *d, const char *code, const char *msg)
{
    char path[PATH_MAX];

    up_fail_artifact(d, upgrade_tmp_path(d, path, sizeof(path)) == 0 ? path : NULL,
                     code, msg);
}

static int up_bytes_done(daemon_t *d)
{
    char        path[PATH_MAX];
    struct stat st;

    if (upgrade_tmp_path(d, path, sizeof(path)) != 0) {
        return 0;
    }
    if (stat(path, &st) != 0 || st.st_size < 0) {
        return 0;
    }
    return (int)st.st_size;
}

static int up_download_pct(daemon_t *d)
{
    int done;
    int pct;
    if (u.size <= 0) {
        return 5;
    }
    done = up_bytes_done(d);
    pct = 5 + (int)((70LL * (long long)done) / (long long)u.size);
    if (pct > 70) {
        pct = 70;
    }
    if (pct < 5) {
        pct = 5;
    }
    return pct;
}

static bool url_is_mock_fail(const char *url)
{
    const char *suf = "/fail.bin";
    size_t n = strlen(url);
    size_t m = strlen(suf);
    return n >= m && strcmp(url + (n - m), suf) == 0;
}

static int hex64_matches(const char *a, const char *b)
{
    size_t i;
    uint8_t diff = 0;
    for (i = 0; i < 64u; i++) {
        diff |= (uint8_t)(tolower((unsigned char)a[i]) ^ tolower((unsigned char)b[i]));
    }
    return diff == 0;
}

bool upgrade_fsm_busy(void)
{
    return u.active;
}

int upgrade_fsm_start(daemon_t *d, const char *id,
                      const char *url, const char *sha256, int size,
                      const char *sig_hex, const char *target)
{
    if (sta_fsm_busy() || upgrade_fsm_busy()) {
        ctrl_reply_error(d, id, "ALREADY_RUNNING",
                         "a wifi or upgrade operation is already in progress");
        return -1;
    }
    if (target && target[0] != '\0'
        && strcmp(target, "firmware") != 0
        && strcmp(target, "daemon") != 0) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "target must be \"firmware\" or \"daemon\"");
        return -1;
    }
    if (sig_hex && sig_hex[0] != '\0' && strlen(sig_hex) != 128u) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "signature must be 128 hex chars (Ed25519)");
        return -1;
    }
    if (!url || strncmp(url, "http://", 7) != 0 || strlen(url) > 200) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "Missing or malformed url parameter (http://, <=200 chars)");
        return -1;
    }
    if (!sha256 || strlen(sha256) != 64u) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "Missing or malformed sha256 parameter (64 hex chars)");
        return -1;
    }
    if (target && strcmp(target, "daemon") == 0) {
        size_t n = strlen(d->self_bin);
        if (n == 0 || n + sizeof(".new") > PATH_MAX) {
            ctrl_reply_error(d, id, "INTERNAL_ERROR",
                             "daemon self path is invalid for staging");
            return -1;
        }
        if (size < DAEMON_MIN_BYTES || size > DAEMON_MAX_BYTES) {
            ctrl_reply_error(d, id, "INVALID_PARAMS",
                             "daemon binary size implausible (64KB-4MB)");
            return -1;
        }
    } else if (size < UPGRADE_MIN_BYTES || size > UPGRADE_MAX_BYTES) {
        ctrl_reply_error(d, id, "INVALID_PARAMS",
                         "Missing or implausible size parameter (512KB-8MB)");
        return -1;
    }
    if (!d->mock_mode) {
        struct statvfs vfs;
        const char    *fs_path = (target && strcmp(target, "daemon") == 0)
                                     ? d->self_bin : "/tmp";
        if (statvfs(fs_path, &vfs) == 0) {
            int64_t free_bytes = (int64_t)vfs.f_bavail * (int64_t)vfs.f_frsize;
            if (free_bytes < (int64_t)size + 512 * 1024) {
                ctrl_reply_error(d, id, "INTERNAL_ERROR",
                                 "Not enough free space for the image");
                return -1;
            }
        }
    }

    memset(&u, 0, sizeof(u));
    u.child.stdout_fd = -1;
    snprintf(u.url, sizeof(u.url), "%s", url);
    snprintf(u.sha, sizeof(u.sha), "%s", sha256);
    snprintf(u.target, sizeof(u.target), "%s",
             (target && target[0] != '\0') ? target : "firmware");
    if (sig_hex && sig_hex[0] != '\0') {
        snprintf(u.sig, sizeof(u.sig), "%s", sig_hex);
        u.need_sig = true;
    }
    u.size = size;
    u.op_id = op_alloc_id(d);
    u.active = true;
    u.fail = d->mock_mode && url_is_mock_fail(url);
    u.mock_last_ms = util_monotonic_ms();
    u.state = d->mock_mode ? UP_IDLE : UP_TEARDOWN;
    u.state_ms = u.mock_last_ms;

    {
        pwn4c_v1_UpgradeData msg = pwn4c_v1_UpgradeData_init_zero;
        msg.accepted = true;
        ctrl_copy_str(msg.op, sizeof(msg.op), "upgrade");
        msg.op_id = (int32_t)u.op_id;
        ctrl_copy_str(msg.message, sizeof(msg.message), "upgrade accepted");
        msg.rebooting = false;
        msg.mock = d->mock_mode;
        ctrl_reply_upgrade(d, id, &msg);
    }
    return 0;
}

void upgrade_fsm_abort(daemon_t *d, bool notify)
{
    if (!u.active) {
        return;
    }
    /* FLASH has already detached sysupgrade. Do not signal it. */
    if (u.state != UP_FLASH) {
        util_child_release(&u.child);
        if (!d->mock_mode) {
            char path[PATH_MAX];
            if (upgrade_tmp_path(d, path, sizeof(path)) == 0) {
                (void)unlink(path);
            }
        }
    }
    if (notify) {
        up_emit(d, "cancelled", u.pct, up_bytes_done(d), true, false, false,
                "", "operation cancelled");
    }
    u.active = false;
    u.spawned = false;
    u.state = UP_IDLE;
    u.child.pid = 0;
    u.child.stdout_fd = -1;
    (void)d;
}

static void up_tick_mock(daemon_t *d)
{
    mock_op_step_t step;
    memset(&step, 0, sizeof(step));
    if (!mock_upgrade_step(d, &u.mock_step, &u.mock_last_ms, u.size, u.fail, &step)) {
        return;
    }
    if (step.terminal && step.ok && strcmp(u.target, "daemon") == 0) {
        up_emit_hotswap(d, step.bytes_done, step.progress_pct);
        up_clear();
        return;
    }
    up_emit(d, step.state, step.progress_pct, step.bytes_done, step.terminal,
            step.ok, step.rebooting, step.error_code, step.message);
    if (step.terminal) {
        up_clear();
    }
}

static int spawn_fetch(daemon_t *d, char *argv0)
{
    char  out_path[PATH_MAX];
    char *argv[7];

    if (upgrade_tmp_path(d, out_path, sizeof(out_path)) != 0) {
        return -1;
    }
    argv[0] = argv0;
    argv[1] = "-q";
    argv[2] = "-O";
    argv[3] = out_path;
    argv[4] = "--";
    argv[5] = u.url;
    argv[6] = NULL;
    (void)unlink(out_path);
    if (util_spawn_argv(&u.child, argv, false) != 0) {
        return -1;
    }
    u.spawned = true;
    u.state_ms = util_monotonic_ms();
    return 0;
}

static void up_start_hash(daemon_t *d)
{
    char        path[PATH_MAX];
    char       *argv[3];
    struct stat st;

    if (upgrade_tmp_path(d, path, sizeof(path)) != 0) {
        up_fail(d, "INTERNAL_ERROR", "staging path too long");
        return;
    }
    argv[0] = "sha256sum";
    argv[1] = path;
    argv[2] = NULL;

    memset(&st, 0, sizeof(st));
    if (stat(path, &st) != 0 || st.st_size != (off_t)u.size) {
        up_fail(d, "UPGRADE_VERIFY_FAILED",
                "Downloaded image size mismatch — not flashing");
        return;
    }
    u.sum_len = 0;
    u.sum[0] = '\0';
    if (util_spawn_argv(&u.child, argv, true) != 0) {
        up_fail(d, "UPGRADE_VERIFY_FAILED", "sha256sum unavailable or failed");
        return;
    }
    u.state = UP_HASH;
    u.spawned = true;
    u.state_ms = util_monotonic_ms();
    up_emit(d, "verifying", 85, u.size, false, false, false, "", "");
}

static void up_do_daemon_hotswap(daemon_t *d)
{
    uint8_t magic[4];
    FILE   *fp;
    char    stage_path[PATH_MAX];

    if (upgrade_tmp_path(d, stage_path, sizeof(stage_path)) != 0) {
        up_fail(d, "INTERNAL_ERROR", "staging path too long");
        return;
    }

    up_emit(d, "replacing", 92, u.size, false, false, false, "", "");

    fp = fopen(stage_path, "rb");
    if (!fp) {
        up_fail(d, "UPGRADE_VERIFY_FAILED",
                "daemon binary missing before replace");
        return;
    }
    if (fread(magic, 1, 4, fp) != 4
        || magic[0] != ELF_MAGIC_0 || magic[1] != ELF_MAGIC_1
        || magic[2] != ELF_MAGIC_2 || magic[3] != ELF_MAGIC_3) {
        fclose(fp);
        up_fail(d, "UPGRADE_VERIFY_FAILED", "not a valid ELF binary");
        return;
    }
    fclose(fp);

    if (chmod(stage_path, 0755) != 0) {
        up_fail(d, "INTERNAL_ERROR", "chmod on new daemon binary failed");
        return;
    }
    if (rename(stage_path, d->self_bin) != 0) {
        up_fail(d, "INTERNAL_ERROR", "rename of new daemon binary failed");
        return;
    }

    up_emit_hotswap(d, u.size, 100);
    ctrl_flush_all(d);
    ctrl_teardown_all_sockets(d);

    syslog(LOG_INFO, "daemon hot-swap: re-execing %s", d->self_bin);
    execv(d->self_bin, d->orig_argv);

    syslog(LOG_ERR, "daemon hot-swap: execv(%s) failed: %s",
           d->self_bin, strerror(errno));
    _exit(1);
}

static const char *up_sysupgrade_bin(void)
{
    const char *bin = getenv("PWN4C_SYSUPGRADE_BIN");

    if (bin != NULL && bin[0] != '\0') {
        return bin;
    }
    return "sysupgrade";
}

static int up_validate_image(const char *path)
{
    char *argv[4];

    argv[0] = (char *)up_sysupgrade_bin();
    argv[1] = "-T";
    argv[2] = (char *)path;
    argv[3] = NULL;
    return util_run_exec(argv, 30);
}

int upgrade_flash_firmware(daemon_t *d, const char *path, int size)
{
    char *argv[3];

    if (up_validate_image(path) != 0) {
        syslog(LOG_ERR, "upgrade: sysupgrade -T failed, flash aborted");
        up_fail_artifact(d, path, "UPGRADE_VERIFY_FAILED",
                         "sysupgrade image validation failed; flash aborted");
        return -1;
    }
    syslog(LOG_INFO, "upgrade: sysupgrade -T passed");

    argv[0] = (char *)up_sysupgrade_bin();
    argv[1] = (char *)path;
    argv[2] = NULL;
    up_emit(d, "flashing", 95, size, false, false, false, "", "");
    if (util_spawn_detached_argv(argv) < 0) {
        up_fail_artifact(d, path, "INTERNAL_ERROR", "failed to launch sysupgrade");
        return -1;
    }
    up_emit(d, "rebooting", 100, size, true, true, true, "", "");
    return 0;
}

static void up_tick_hw(daemon_t *d)
{
    switch (u.state) {
    case UP_TEARDOWN:
        ctrl_teardown_monitor(d);
        u.state = UP_FETCH;
        u.spawned = false;
        up_emit(d, "downloading", 5, 0, false, false, false, "", "");
        return;

    case UP_FETCH:
        if (!u.spawned) {
            if (spawn_fetch(d, "uclient-fetch") != 0) {
                u.state = UP_WGET;
            }
            return;
        }
        if (util_child_poll(&u.child, 180000, u.state_ms) == 0) {
            {
                int pct = up_download_pct(d);
                if (pct != u.pct) {
                    up_emit(d, "downloading", pct, up_bytes_done(d),
                            false, false, false, "", "");
                }
            }
            return;
        }
        {
            int code = u.child.exit_code;
            bool tout = u.child.timed_out;
            util_child_release(&u.child);
            u.spawned = false;
            if (!tout && code == 0) {
                up_start_hash(d);
                return;
            }
            if (tout) {
                up_fail(d, "UPGRADE_DOWNLOAD_FAILED",
                        "Could not download the image from the host");
                return;
            }
            u.state = UP_WGET;
        }
        return;

    case UP_WGET:
        if (!u.spawned) {
            if (spawn_fetch(d, "wget") != 0) {
                up_fail(d, "UPGRADE_DOWNLOAD_FAILED",
                        "Could not download the image from the host");
                return;
            }
            return;
        }
        if (util_child_poll(&u.child, 180000, u.state_ms) == 0) {
            int pct = up_download_pct(d);
            if (pct != u.pct) {
                up_emit(d, "downloading", pct, up_bytes_done(d),
                        false, false, false, "", "");
            }
            return;
        }
        {
            int code = u.child.exit_code;
            bool tout = u.child.timed_out;
            util_child_release(&u.child);
            u.spawned = false;
            if (tout || code != 0) {
                up_fail(d, "UPGRADE_DOWNLOAD_FAILED",
                        "Could not download the image from the host");
                return;
            }
        }
        up_start_hash(d);
        return;

    case UP_HASH:
        (void)util_child_read(&u.child, u.sum, &u.sum_len, sizeof(u.sum));
        if (util_child_poll(&u.child, 60000, u.state_ms) == 0) {
            return;
        }
        (void)util_child_read(&u.child, u.sum, &u.sum_len, sizeof(u.sum));
        {
            int code = u.child.exit_code;
            bool tout = u.child.timed_out;
            char got[65];
            size_t i = 0;
            util_child_release(&u.child);
            u.spawned = false;
            if (tout || code != 0) {
                up_fail(d, "UPGRADE_VERIFY_FAILED",
                        "sha256sum unavailable or failed");
                return;
            }
            while (i < 64 && u.sum[i] != '\0'
                   && isxdigit((unsigned char)u.sum[i])) {
                got[i] = u.sum[i];
                i++;
            }
            got[i] = '\0';
            if (i != 64u || !hex64_matches(got, u.sha)) {
                up_fail(d, "UPGRADE_VERIFY_FAILED",
                        "Image checksum mismatch — not flashing");
                return;
            }
        }
        u.state = UP_SIG_VERIFY;
        return;

    case UP_SIG_VERIFY:
        if (u.need_sig) {
            char        path[PATH_MAX];
            struct stat st;
            int         fd;
            void       *map;
            bool        sig_ok;

            if (upgrade_tmp_path(d, path, sizeof(path)) != 0) {
                up_fail(d, "INTERNAL_ERROR", "staging path too long");
                return;
            }
            if (!d->ota_pubkey_loaded || d->ota_pubkey_hex[0] == '\0') {
                up_fail(d, "MISSING_PUBKEY",
                        "OTA public key not configured");
                return;
            }
            if (stat(path, &st) != 0 || st.st_size <= 0) {
                up_fail(d, "UPGRADE_VERIFY_FAILED",
                        "artifact missing for signature check");
                return;
            }
            fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                up_fail(d, "UPGRADE_VERIFY_FAILED",
                        "cannot open artifact for signature check");
                return;
            }
            map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (map == MAP_FAILED) {
                close(fd);
                up_fail(d, "INTERNAL_ERROR",
                        "cannot map artifact for signature check");
                return;
            }
            sig_ok = ed25519_verify_hex(d->ota_pubkey_hex, u.sig,
                                        (const uint8_t *)map,
                                        (size_t)st.st_size);
            (void)munmap(map, (size_t)st.st_size);
            close(fd);
            if (!sig_ok) {
                up_fail(d, "INVALID_SIGNATURE",
                        "Ed25519 signature verification failed");
                return;
            }
            syslog(LOG_INFO, "upgrade: Ed25519 signature verified");
        }
        u.state = UP_FLASH;
        return;

    case UP_FLASH:
        if (strcmp(u.target, "daemon") == 0) {
            up_do_daemon_hotswap(d);
            return;
        }
        {
            char path[PATH_MAX];

            if (upgrade_tmp_path(d, path, sizeof(path)) != 0) {
                up_fail(d, "INTERNAL_ERROR", "staging path too long");
                return;
            }
            if (upgrade_flash_firmware(d, path, u.size) != 0) {
                return;
            }
            u.child.pid = 0;
            u.child.stdout_fd = -1;
            u.active = false;
            u.spawned = false;
            u.state = UP_IDLE;
        }
        return;

    default:
        return;
    }
}

void upgrade_fsm_tick(daemon_t *d)
{
    if (!u.active) {
        return;
    }
    if (d->mock_mode) {
        up_tick_mock(d);
        return;
    }
    up_tick_hw(d);
}
