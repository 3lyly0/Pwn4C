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

void cmd_upgrade(daemon_t *d, const char *id,
                 const pwn4c_v1_UpgradeParams *p)
{
    const char *url = (p && p->has_url) ? p->url : "";
    const char *sha_hex = (p && p->has_sha256) ? p->sha256 : "";
    int expected_size = (p && p->has_size) ? (int)p->size : 0;
    const char *sig_hex = (p && p->has_signature) ? p->signature : "";
    const char *target = (p && p->has_target) ? p->target : "firmware";

    (void)upgrade_fsm_start(d, id, url, sha_hex, expected_size, sig_hex, target);
}
