#include "../pwn4cd.h"

int  g_stub_closes;
int  g_stub_teardowns;
bool g_stub_persist_at_close;

void ctrl_teardown_monitor(daemon_t *d)
{
    g_stub_teardowns++;
    d->hop_enabled = false;
    d->monitor_persist = false;
    d->monitor_ttl_sec = 0;
    d->monitor_deadline_ms = 0;
    d->state = STATE_IDLE;
    d->radio_mode = RADIO_DOWN;
}

void ctrl_close_client(daemon_t *d)
{
    bool monitoring = (d->state == STATE_MONITORING
                       || d->state == STATE_INJECTING
                       || d->radio_mode == RADIO_MONITOR);
    g_stub_closes++;
    g_stub_persist_at_close = d->monitor_persist;
    d->ctrl_client_fd = -1;
    d->client_authed = false;
    if (monitoring && !d->monitor_persist) {
        ctrl_teardown_monitor(d);
    }
    d->state = (d->radio_mode == RADIO_MONITOR) ? STATE_MONITORING : STATE_IDLE;
}