#include "pwn4cd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#define FW_HASH_LEN          64
#define FW_HASH_UNKNOWN      "unknown"
#define FW_HASH_PATH_DEFAULT "/etc/pwn4c/fw.hash"

const char *fw_hash_resolve_path(const char *cli_arg)
{
    const char *env_val;

    if (cli_arg && cli_arg[0] != '\0') {
        return cli_arg;
    }
    env_val = getenv("PWN4C_FW_HASH");
    if (env_val && env_val[0] != '\0') {
        return env_val;
    }
    return FW_HASH_PATH_DEFAULT;
}

void fw_hash_load(daemon_t *d, const char *path)
{
    char   buf[80];
    char  *p;
    size_t n;
    FILE  *f;
    int    fd;

    (void)snprintf(d->fw_tree_hash, sizeof(d->fw_tree_hash), "%s",
                   FW_HASH_UNKNOWN);

    if (!path || path[0] == '\0') {
        return;
    }
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    f = fdopen(fd, "r");
    if (!f) {
        (void)close(fd);
        return;
    }
    if (!fgets(buf, sizeof(buf), f)) {
        (void)fclose(f);
        return;
    }
    (void)fclose(f);

    p = buf + strlen(buf);
    while (p > buf
        && (p[-1] == '\n' || p[-1] == '\r'
            || p[-1] == ' ' || p[-1] == '\t')) {
        *--p = '\0';
    }

    n = strlen(buf);
    if (n != FW_HASH_LEN) {
        return;
    }
    for (size_t i = 0; i < FW_HASH_LEN; i++) {
        if (!((buf[i] >= '0' && buf[i] <= '9')
            || (buf[i] >= 'a' && buf[i] <= 'f'))) {
            return;
        }
    }

    memcpy(d->fw_tree_hash, buf, FW_HASH_LEN + 1);
}
