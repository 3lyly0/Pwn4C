/*
 * encode_pb.c — one static pwn4c_v1_Frame for every reply and event.
 *
 * Wire v2 replaces the line-oriented JSON encoder. Replies carry a typed
 * success payload from the oneof in pwn4c.v1.Response; events carry a typed
 * pwn4c.v1.Event. Strings are copied up to the field cap, never escaped.
 */

#include "pwn4cd.h"
#include "control/internal.h"
#include "pb_encode.h"

static pwn4c_v1_Frame s_tx;
static uint8_t s_bytes[4u + WIRE_FRAME_MAX];

static void copy_str(char *dst, size_t cap, const char *src)
{
    size_t i;
    if (!src) { src = ""; }
    for (i = 0; i + 1u < cap && src[i] != '\0'; i++) { dst[i] = src[i]; }
    dst[i] = '\0';
}

void ctrl_copy_str(char *dst, size_t cap, const char *src)
{
    copy_str(dst, cap, src);
}

static pwn4c_v1_Frame *begin_ok(const char *id)
{
    pwn4c_v1_Response *r;
    s_tx = (pwn4c_v1_Frame)pwn4c_v1_Frame_init_zero;
    s_tx.which_body = pwn4c_v1_Frame_response_tag;
    r = &s_tx.body.response;
    copy_str(r->id, sizeof(r->id), (id && id[0]) ? id : "unknown");
    r->status = pwn4c_v1_Status_STATUS_OK;
    return &s_tx;
}

static void send_tx(daemon_t *d)
{
    size_t n = 0;
    if (wire_encode(&s_tx, s_bytes, sizeof(s_bytes), &n) != 0) {
        util_log("ctrl", "encode failed");
        return;
    }
    ctrl_send(d, s_bytes, n);
}

void ctrl_reply_error(daemon_t *d, const char *id, const char *code, const char *msg)
{
    pwn4c_v1_Response *r;
    s_tx = (pwn4c_v1_Frame)pwn4c_v1_Frame_init_zero;
    s_tx.which_body = pwn4c_v1_Frame_response_tag;
    r = &s_tx.body.response;
    copy_str(r->id, sizeof(r->id), (id && id[0]) ? id : "unknown");
    r->status = pwn4c_v1_Status_STATUS_ERROR;
    r->has_error = true;
    copy_str(r->error.code, sizeof(r->error.code), code);
    copy_str(r->error.message, sizeof(r->error.message), msg);
    send_tx(d);
}

#define CTRL_REPLY_FN(name, ctype, member, tag)                             \
    void ctrl_reply_##name(daemon_t *d, const char *id,                     \
                           const pwn4c_v1_##ctype *msg)                     \
    {                                                                       \
        pwn4c_v1_Frame *f = begin_ok(id);                                   \
        f->body.response.which_data = tag;                                  \
        f->body.response.data.member = *msg;                                \
        send_tx(d);                                                         \
    }

CTRL_REPLY_FN(status, StatusData, status_data, pwn4c_v1_Response_status_data_tag)
CTRL_REPLY_FN(challenge, ChallengeData, challenge, pwn4c_v1_Response_challenge_tag)
CTRL_REPLY_FN(auth, AuthData, auth, pwn4c_v1_Response_auth_tag)
CTRL_REPLY_FN(start_monitor, StartMonitorData, start_monitor, pwn4c_v1_Response_start_monitor_tag)
CTRL_REPLY_FN(stop_monitor, StopMonitorData, stop_monitor, pwn4c_v1_Response_stop_monitor_tag)
CTRL_REPLY_FN(restore_normal, RestoreNormalData, restore_normal, pwn4c_v1_Response_restore_normal_tag)
CTRL_REPLY_FN(set_channel, SetChannelData, set_channel, pwn4c_v1_Response_set_channel_tag)
CTRL_REPLY_FN(set_filter, SetFilterData, set_filter, pwn4c_v1_Response_set_filter_tag)
CTRL_REPLY_FN(hop_start, HopStartData, hop_start, pwn4c_v1_Response_hop_start_tag)
CTRL_REPLY_FN(hop_stop, HopStopData, hop_stop, pwn4c_v1_Response_hop_stop_tag)
CTRL_REPLY_FN(injection, InjectionData, injection, pwn4c_v1_Response_injection_tag)
CTRL_REPLY_FN(tx_power, TxPowerData, tx_power, pwn4c_v1_Response_tx_power_tag)
CTRL_REPLY_FN(mac, MacData, mac, pwn4c_v1_Response_mac_tag)
CTRL_REPLY_FN(reboot, RebootData, reboot, pwn4c_v1_Response_reboot_tag)
CTRL_REPLY_FN(diagnostics, DiagnosticsData, diagnostics, pwn4c_v1_Response_diagnostics_tag)
CTRL_REPLY_FN(handshakes, HandshakesData, handshakes, pwn4c_v1_Response_handshakes_tag)
CTRL_REPLY_FN(clients, ClientsData, clients, pwn4c_v1_Response_clients_tag)
CTRL_REPLY_FN(rogue_ap, RogueApData, rogue_ap, pwn4c_v1_Response_rogue_ap_tag)
CTRL_REPLY_FN(wifi_scan, WifiScanData, wifi_scan, pwn4c_v1_Response_wifi_scan_tag)
CTRL_REPLY_FN(wifi_connect, WifiConnectData, wifi_connect, pwn4c_v1_Response_wifi_connect_tag)
CTRL_REPLY_FN(wifi_status, WifiStatusData, wifi_status, pwn4c_v1_Response_wifi_status_tag)
CTRL_REPLY_FN(wifi_disconnect, WifiDisconnectData, wifi_disconnect, pwn4c_v1_Response_wifi_disconnect_tag)
CTRL_REPLY_FN(upgrade, UpgradeData, upgrade, pwn4c_v1_Response_upgrade_tag)
CTRL_REPLY_FN(critical_frames, CriticalFramesData, critical_frames, pwn4c_v1_Response_critical_frames_tag)
CTRL_REPLY_FN(ack_critical, AckCriticalFramesData, ack_critical_frames, pwn4c_v1_Response_ack_critical_frames_tag)

static void begin_event(const char *name)
{
    s_tx = (pwn4c_v1_Frame)pwn4c_v1_Frame_init_zero;
    s_tx.which_body = pwn4c_v1_Frame_event_tag;
    copy_str(s_tx.body.event.event, sizeof(s_tx.body.event.event), name);
}

void ctrl_event_buffer_overflow(daemon_t *d, uint64_t dropped_frames,
                                uint32_t buffer_size, int channel)
{
    pwn4c_v1_BufferOverflowData *m;
    begin_event("BUFFER_OVERFLOW");
    s_tx.body.event.which_data = pwn4c_v1_Event_buffer_overflow_tag;
    m = &s_tx.body.event.data.buffer_overflow;
    m->dropped_frames = dropped_frames;
    m->buffer_size_bytes = buffer_size;
    m->channel = channel;
    send_tx(d);
}

void ctrl_event_wifi_progress(daemon_t *d, uint32_t op_id, const char *state, int pct,
                              const char *ssid, bool share, bool terminal, bool ok,
                              const char *error_code, const char *message, bool mock)
{
    pwn4c_v1_WifiConnectProgress *m;
    begin_event("WIFI_CONNECT_PROGRESS");
    s_tx.body.event.which_data = pwn4c_v1_Event_wifi_connect_progress_tag;
    m = &s_tx.body.event.data.wifi_connect_progress;
    m->op_id = (int32_t)op_id;
    copy_str(m->state, sizeof(m->state), state);
    m->progress_pct = pct;
    copy_str(m->ssid, sizeof(m->ssid), ssid);
    m->share = share;
    m->terminal = terminal;
    m->ok = ok;
    copy_str(m->error_code, sizeof(m->error_code), error_code);
    copy_str(m->message, sizeof(m->message), message);
    m->mock = mock;
    send_tx(d);
}

void ctrl_event_upgrade_progress(daemon_t *d, uint32_t op_id, const char *state, int pct,
                                 int bytes_done, int bytes_total, bool terminal, bool ok,
                                 bool rebooting, const char *error_code, const char *message,
                                 bool mock)
{
    pwn4c_v1_UpgradeProgress *m;
    begin_event("UPGRADE_PROGRESS");
    s_tx.body.event.which_data = pwn4c_v1_Event_upgrade_progress_tag;
    m = &s_tx.body.event.data.upgrade_progress;
    m->op_id = (int32_t)op_id;
    copy_str(m->state, sizeof(m->state), state);
    m->progress_pct = pct;
    m->bytes_done = bytes_done;
    m->bytes_total = bytes_total;
    m->terminal = terminal;
    m->ok = ok;
    m->rebooting = rebooting;
    copy_str(m->error_code, sizeof(m->error_code), error_code);
    copy_str(m->message, sizeof(m->message), message);
    m->mock = mock;
    send_tx(d);
}

void ctrl_event_upgrade_progress_msg(daemon_t *d,
                                     const pwn4c_v1_UpgradeProgress *msg)
{
    begin_event("UPGRADE_PROGRESS");
    s_tx.body.event.which_data = pwn4c_v1_Event_upgrade_progress_tag;
    s_tx.body.event.data.upgrade_progress = *msg;
    send_tx(d);
}

void ctrl_event_critical(daemon_t *d, const pwn4c_v1_CriticalFrameEvent *msg)
{
    begin_event("CRITICAL_FRAME");
    s_tx.body.event.which_data = pwn4c_v1_Event_critical_frame_tag;
    s_tx.body.event.data.critical_frame = *msg;
    send_tx(d);
}
