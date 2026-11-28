#include "pwn4cd.h"
#include "crypto/ed25519_verify.h"

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <syslog.h>

void ota_pubkey_load(daemon_t *d, const char *path)
{
    FILE   *fp;
    char    buf[128];
    size_t  n = 0;
    int     c;
    int     fd;

    d->ota_pubkey_loaded = false;
    d->ota_pubkey_hex[0] = '\0';

    if (!path || path[0] == '\0') return;

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT) {
            syslog(LOG_WARNING, "ota_pubkey: cannot open %s: %s",
                   path, strerror(errno));
        }
        return;
    }
    fp = fdopen(fd, "rb");
    if (!fp) {
        syslog(LOG_WARNING, "ota_pubkey: cannot read %s: %s",
               path, strerror(errno));
        close(fd);
        return;
    }

    while (n < sizeof(buf) - 1 && (c = fgetc(fp)) != EOF) {
        if (isxdigit(c)) {
            buf[n++] = (char)tolower(c);
        } else if (isspace(c) && n >= OTA_PUBKEY_HEX_LEN) {
            break;
        } else {
            syslog(LOG_ERR, "ota_pubkey: invalid character 0x%02x in %s", c, path);
            fclose(fp);
            return;
        }
    }
    fclose(fp);
    buf[n] = '\0';

    if (n != OTA_PUBKEY_HEX_LEN) {
        syslog(LOG_ERR, "ota_pubkey: expected %d hex chars in %s, got %zu",
               OTA_PUBKEY_HEX_LEN, path, n);
        return;
    }

    {
        uint8_t tmp[32];
        if (!hex_decode(buf, tmp, 32)) {
            syslog(LOG_ERR, "ota_pubkey: invalid hex in %s", path);
            return;
        }
    }

    memcpy(d->ota_pubkey_hex, buf, OTA_PUBKEY_HEX_LEN + 1);
    d->ota_pubkey_loaded = true;
    syslog(LOG_INFO, "ota_pubkey: loaded from %s", path);
}
