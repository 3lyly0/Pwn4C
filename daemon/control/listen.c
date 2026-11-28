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
#include <poll.h>

#include "control/internal.h"

/* ── Partial-read accumulation buffer (per control client) ────────────────── */
static wire_rx_t s_rx;
/* ── Public API ───────────────────────────────────────────────────────────── */

int ctrl_setup(daemon_t *d)
{
    struct sockaddr_in addr;
    int                fd;
    int                val;
    int                flags;

    fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        util_log("ctrl", "socket: %s", strerror(errno));
        return -1;
    }

    val = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val));

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        util_log("ctrl", "fcntl: %s", strerror(errno));
        close(fd);
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(CTRL_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        util_log("ctrl", "bind :4444: %s", strerror(errno));
        close(fd);
        return -1;
    }

    if (listen(fd, 1) < 0) {
        util_log("ctrl", "listen: %s", strerror(errno));
        close(fd);
        return -1;
    }

    d->ctrl_listen_fd = fd;
    util_log("ctrl", "listening on TCP :4444 (fd=%d)", fd);
    return 0;
}

int ctrl_accept(daemon_t *d)
{
    struct sockaddr_in peer;
    socklen_t          peerlen;
    int                cfd;
    int                flags;
    char               peerstr[INET_ADDRSTRLEN];
    static const int   ka_on       = 1;
    static const int   ka_idle     = 10;
    static const int   ka_intvl    = 3;
    static const int   ka_cnt      = 3;

    peerlen = sizeof(peer);
    do {
        cfd = accept(d->ctrl_listen_fd, (struct sockaddr *)&peer, &peerlen);
    } while (cfd < 0 && errno == EINTR);

    if (cfd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) { return 0; }
        util_log("ctrl", "accept: %s", strerror(errno));
        return -1;
    }

    (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);

    if (d->ctrl_client_fd >= 0) {
        util_log("ctrl", "new connection displacing stale client (fd=%d)",
                 d->ctrl_client_fd);
        ctrl_close_client(d);
    }

    flags = fcntl(cfd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(cfd, F_SETFL, flags | O_NONBLOCK);
    }

    (void)setsockopt(cfd, SOL_SOCKET,  SO_KEEPALIVE,   &ka_on,    sizeof(ka_on));
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_KEEPIDLE,   &ka_idle,  sizeof(ka_idle));
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_KEEPINTVL,  &ka_intvl, sizeof(ka_intvl));
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_KEEPCNT,    &ka_cnt,   sizeof(ka_cnt));

    d->ctrl_client_fd    = cfd;
    d->host_ip           = peer.sin_addr.s_addr;
    /* A persisted monitor session keeps running across this reconnect. */
    d->state             = (d->radio_mode == RADIO_MONITOR)
                               ? STATE_MONITORING : STATE_CONNECTED;
    d->client_authed     = !d->psk_required;
    d->last_activity_sec = util_monotonic_sec();
    (void)util_random_hex(d->auth_nonce, 32);

    if (inet_ntop(AF_INET, &peer.sin_addr, peerstr, sizeof(peerstr)) == NULL) {
        (void)snprintf(peerstr, sizeof(peerstr), "?.?.?.?");
    }
    util_log("ctrl", "client connected from %s (fd=%d, auth_req=%s)",
             peerstr, cfd, d->psk_required ? "yes" : "no");

    wire_rx_reset(&s_rx);
    return 1;
}

int ctrl_recv(daemon_t *d)
{
    static pwn4c_v1_Frame frame;
    bool   length_ok = true;
    size_t need;
    ssize_t n;
    int    rc;

    if (d->ctrl_client_fd < 0) { return -1; }

    /* A frame already buffered (the tail of a previous recv) is handled
     * before another read. */
    rc = wire_feed(&s_rx, NULL, 0, &frame);
    if (rc < 0) {
        util_log("ctrl", "rejected frame");
        ctrl_close_client(d);
        return -1;
    }
    if (rc == 0) {
        need = wire_need(&s_rx, &length_ok);
        if (!length_ok || need == 0) {
            util_log("ctrl", "rejected frame");
            ctrl_close_client(d);
            return -1;
        }
        do {
            n = recv(d->ctrl_client_fd, s_rx.buf + s_rx.len, need, MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { return 0; }
            util_log("ctrl", "recv: %s", strerror(errno));
            ctrl_close_client(d);
            return -1;
        }
        if (n == 0) {
            util_log("ctrl", "client disconnected");
            ctrl_close_client(d);
            return -1;
        }
        s_rx.len += (size_t)n;
        rc = wire_feed(&s_rx, NULL, 0, &frame);
        if (rc < 0) {
            util_log("ctrl", "rejected frame");
            ctrl_close_client(d);
            return -1;
        }
        if (rc == 0) { return 1; }
    }

    if (frame.which_body != pwn4c_v1_Frame_request_tag) {
        util_log("ctrl", "client sent a non-request frame");
        ctrl_close_client(d);
        return -1;
    }
    ctrl_handle_frame(d, &frame);
    return 1;
}

void ctrl_send(daemon_t *d, const uint8_t *bytes, size_t len)
{
    ssize_t sent;
    size_t  off = 0;
    int64_t deadline;

    if (d->ctrl_client_fd < 0 || !bytes || len == 0) { return; }
    /* A peer that stopped reading must not wedge the single-threaded loop. */
    deadline = util_monotonic_ms() + 2000;

    while (off < len) {
        do {
            sent = send(d->ctrl_client_fd, bytes + off, len - off, 0);
        } while (sent < 0 && errno == EINTR);

        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (util_monotonic_ms() >= deadline) {
                    util_log("ctrl", "send: peer stalled, dropping client");
                    ctrl_close_client(d);
                    return;
                }
                util_sleep_ms(1);
                continue;
            }
            util_log("ctrl", "send: %s", strerror(errno));
            ctrl_close_client(d);
            return;
        }
        off += (size_t)sent;
    }
}

void ctrl_flush_all(daemon_t *d)
{
    struct pollfd pfd;
    int64_t       deadline;

    if (d->ctrl_client_fd < 0) {
        return;
    }
    (void)shutdown(d->ctrl_client_fd, SHUT_WR);

    deadline = util_monotonic_ms() + 100;
    while (util_monotonic_ms() < deadline) {
        char    buf[256];
        ssize_t n;
        int     timeout = (int)(deadline - util_monotonic_ms());

        if (timeout < 0) {
            break;
        }
        pfd.fd      = d->ctrl_client_fd;
        pfd.events  = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, timeout) <= 0) {
            break;
        }
        if (!(pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
            break;
        }
        n = read(d->ctrl_client_fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
    }
}

void ctrl_teardown_all_sockets(daemon_t *d)
{
    if (d->ctrl_client_fd >= 0) {
        close(d->ctrl_client_fd);
        d->ctrl_client_fd = -1;
    }
    if (d->ctrl_listen_fd >= 0) {
        close(d->ctrl_listen_fd);
        d->ctrl_listen_fd = -1;
    }
    if (d->disc_fd >= 0) {
        close(d->disc_fd);
        d->disc_fd = -1;
    }
    if (d->stream_fd >= 0) {
        close(d->stream_fd);
        d->stream_fd = -1;
    }
    if (d->pkt_fd >= 0) {
        close(d->pkt_fd);
        d->pkt_fd = -1;
    }
    if (d->tx_fd >= 0) {
        close(d->tx_fd);
        d->tx_fd = -1;
    }
    radio_netlink_close(d);
}

void ctrl_close_client(daemon_t *d)
{
    bool was_monitoring = (d->state == STATE_MONITORING
                           || d->state == STATE_INJECTING
                           || d->radio_mode == RADIO_MONITOR);

    if (d->ctrl_client_fd >= 0) {
        close(d->ctrl_client_fd);
        d->ctrl_client_fd = -1;
    }
    /*
     * A persisted monitor session survives the disconnect: the radio keeps
     * capturing (and the TTL timer, if any, still bounds it).  Anything else
     * is torn down so the router always gets its radio back.
     */
    if (was_monitoring && !d->monitor_persist) {
        ctrl_teardown_monitor(d);
    } else if (was_monitoring) {
        util_log("ctrl", "client gone; monitor persists (ttl=%d s)",
                 d->monitor_ttl_sec);
    }
    /* Unacked EAPOL slots stay. The next client may receive the events again. */
    crit_rearm_push();
    util_log("ctrl", "client gone");
    d->state         = (d->radio_mode == RADIO_MONITOR)
                           ? STATE_MONITORING : STATE_IDLE;
    d->client_authed = false;
    d->host_ip       = 0;
    wire_rx_reset(&s_rx);
}
