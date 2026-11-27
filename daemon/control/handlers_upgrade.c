#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>

#include "control/internal.h"

/* ── OTA firmware upgrade (UPGRADE) ───────────────────────────────────────── */

#define UPGRADE_TMP_PATH    "/tmp/pwn4c-upgrade.bin"
#define UPGRADE_MIN_BYTES   (512u * 1024u)
#define UPGRADE_MAX_BYTES   (8u * 1024u * 1024u)

static int hex64_matches(const char *a, const char *b)
{
    size_t i;
    uint8_t diff = 0;

    for (i = 0; i < 64u; i++) {
        diff |= (uint8_t)(tolower((unsigned char)a[i])
                        ^ tolower((unsigned char)b[i]));
    }
    return diff == 0;
}

void cmd_upgrade(daemon_t *d, const char *id, const char *params)
{
    char        url[256];
    char        sha_hex[80];
    char        sum_out[256];
    char        cmd[640];
    int         expected_size = 0;
    struct stat st;

    if (json_get_str(params, "url", url, sizeof(url)) < 0
        || strncmp(url, "http://", 7) != 0
        || strlen(url) > 200) {
        send_error(d, id, "INVALID_PARAMS",
                   "Missing or malformed url parameter (http://, <=200 chars)");
        return;
    }
    if (json_get_str(params, "sha256", sha_hex, sizeof(sha_hex)) < 0
        || strlen(sha_hex) != 64u) {
        send_error(d, id, "INVALID_PARAMS",
                   "Missing or malformed sha256 parameter (64 hex chars)");
        return;
    }
    if (json_get_int(params, "size", &expected_size) < 0
        || expected_size < (int)UPGRADE_MIN_BYTES
        || expected_size > (int)UPGRADE_MAX_BYTES) {
        send_error(d, id, "INVALID_PARAMS",
                   "Missing or implausible size parameter (512KB-8MB)");
        return;
    }

    if (d->mock_mode) {
        send_ok(d, id,
                "{\"message\":\"mock upgrade accepted (no flash in mock mode)\","
                "\"rebooting\":false}");
        return;
    }

    /* sysupgrade reboots the box: a live capture session ends here anyway */
    ctrl_teardown_monitor(d);

    /* /tmp headroom: the image lands on tmpfs before the flash write */
    {
        struct statvfs vfs;
        if (statvfs("/tmp", &vfs) == 0) {
            int64_t free_bytes = (int64_t)vfs.f_bavail * (int64_t)vfs.f_frsize;
            if (free_bytes < (int64_t)expected_size + 512 * 1024) {
                send_error(d, id, "INTERNAL_ERROR",
                           "Not enough free space in /tmp for the image");
                return;
            }
        }
    }

    util_log("ctrl", "UPGRADE: downloading %s (%d bytes)", url, expected_size);
    (void)util_run_cmd("rm -f " UPGRADE_TMP_PATH);
    (void)snprintf(cmd, sizeof(cmd),
        "uclient-fetch -q -O " UPGRADE_TMP_PATH " '%s' || "
        "wget -q -O " UPGRADE_TMP_PATH " '%s'",
        url, url);
    if (util_run_cmd_timeout(cmd, 180) != 0) {
        (void)util_run_cmd("rm -f " UPGRADE_TMP_PATH);
        send_error(d, id, "UPGRADE_DOWNLOAD_FAILED",
                   "Could not download the image from the host");
        return;
    }

    memset(&st, 0, sizeof(st));
    if (stat(UPGRADE_TMP_PATH, &st) != 0 || st.st_size != (off_t)expected_size) {
        (void)util_run_cmd("rm -f " UPGRADE_TMP_PATH);
        send_error(d, id, "UPGRADE_VERIFY_FAILED",
                   "Downloaded image size mismatch — not flashing");
        return;
    }

    if (util_run_cmd_capture("sha256sum " UPGRADE_TMP_PATH " 2>/dev/null",
                             sum_out, sizeof(sum_out), 60) != 0) {
        (void)util_run_cmd("rm -f " UPGRADE_TMP_PATH);
        send_error(d, id, "UPGRADE_VERIFY_FAILED",
                   "sha256sum unavailable or failed");
        return;
    }

    {
        char got[65];
        size_t i = 0;
        while (i < 64 && sum_out[i] != '\0'
               && ((sum_out[i] >= '0' && sum_out[i] <= '9')
                || (sum_out[i] >= 'a' && sum_out[i] <= 'f')
                || (sum_out[i] >= 'A' && sum_out[i] <= 'F'))) {
            got[i] = sum_out[i];
            i++;
        }
        got[i] = '\0';

        if (i != 64u || !hex64_matches(got, sha_hex)) {
            util_log("ctrl", "UPGRADE: checksum mismatch (got %.16s...)", got);
            (void)util_run_cmd("rm -f " UPGRADE_TMP_PATH);
            send_error(d, id, "UPGRADE_VERIFY_FAILED",
                       "Image checksum mismatch — not flashing");
            return;
        }
    }

    util_log("ctrl", "UPGRADE: image verified, launching sysupgrade");
    send_ok(d, id,
        "{\"message\":\"image verified; flashing now — the drone will reboot "
        "into the new firmware\",\"rebooting\":true}");
    util_sleep_ms(300);
    (void)util_run_detached("sysupgrade " UPGRADE_TMP_PATH);
}
