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

void cmd_upgrade(daemon_t *d, const char *id, const char *params)
{
    char url[256];
    char sha_hex[80];
    int expected_size = 0;

    url[0] = '\0';
    sha_hex[0] = '\0';
    (void)json_get_str(params, "url", url, sizeof(url));
    (void)json_get_str(params, "sha256", sha_hex, sizeof(sha_hex));
    (void)json_get_int(params, "size", &expected_size);
    (void)upgrade_fsm_start(d, id, url, sha_hex, expected_size);
}
