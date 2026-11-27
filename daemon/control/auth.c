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

/* ── Challenge-Response Authentication (§4.1) ─────────────────────────────── */

void cmd_get_challenge(daemon_t *d, const char *id)
{
    char data[128];

    /* Regenerate fresh nonce on every challenge request */
    if (util_random_hex(d->auth_nonce, 32) < 0) {
        (void)snprintf(d->auth_nonce, sizeof(d->auth_nonce),
                       "%016llx%016llx",
                       (unsigned long long)util_monotonic_us(),
                       (unsigned long long)d->frames_captured);
    }

    (void)snprintf(data, sizeof(data),
        "{\"nonce\":\"%s\",\"auth_required\":%s}",
        d->auth_nonce,
        d->psk_required ? "true" : "false");
    send_ok(d, id, data);
}

void cmd_auth(daemon_t *d, const char *id, const char *params)
{
    char hmac_in[128];
    char expected[65];
    size_t i;
    uint8_t diff = 0;

    if (!d->psk_required) {
        d->client_authed = true;
        send_ok(d, id, "{\"authenticated\":true}");
        return;
    }

    if (json_get_str(params, "hmac", hmac_in, sizeof(hmac_in)) < 0
        || strlen(hmac_in) != 64u) {
        send_error(d, id, "AUTH_FAILED", "Missing or invalid 64-char hex HMAC");
        return;
    }

    util_hmac_sha256_hex(d->psk, d->auth_nonce, expected);

    /* Constant-time case-insensitive hex comparison */
    for (i = 0; i < 64u; i++) {
        unsigned char a = (unsigned char)tolower((unsigned char)hmac_in[i]);
        unsigned char b = (unsigned char)expected[i];
        diff |= (uint8_t)(a ^ b);
    }

    /* Rotate nonce immediately to prevent replay */
    (void)util_random_hex(d->auth_nonce, 32);

    if (diff != 0) {
        d->client_authed = false;
        send_error(d, id, "AUTH_FAILED", "HMAC verification failed");
        return;
    }

    d->client_authed = true;
    send_ok(d, id, "{\"authenticated\":true}");
}
