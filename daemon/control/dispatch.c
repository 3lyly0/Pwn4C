#include "pwn4cd.h"

#include <stdio.h>
#include <string.h>

#include "control/internal.h"

static void copy_id(char *dst, size_t cap, const char *src)
{
    size_t i;

    if (!src || src[0] == '\0') {
        const char *unknown = "unknown";
        for (i = 0; i + 1u < cap && unknown[i] != '\0'; i++) {
            dst[i] = unknown[i];
        }
        dst[i] = '\0';
        return;
    }
    for (i = 0; i + 1u < cap && src[i] != '\0'; i++) { dst[i] = src[i]; }
    dst[i] = '\0';
}

/*
 * ctrl_handle_frame — Dispatch one decoded pwn4c.v1.Frame request.
 */
int ctrl_handle_frame(daemon_t *d, const pwn4c_v1_Frame *frame)
{
    const pwn4c_v1_Request *req;
    const char *id;
    char idbuf[64];

    d->last_activity_sec = util_monotonic_sec();
    if (!frame || frame->which_body != pwn4c_v1_Frame_request_tag) {
        return 0;
    }
    req = &frame->body.request;
    copy_id(idbuf, sizeof(idbuf), req->id);
    id = idbuf;
    util_log("ctrl", "cmd=%u id=%s", (unsigned)req->which_params, id);

    if (req->which_params == pwn4c_v1_Request_get_challenge_tag) {
        cmd_get_challenge(d, id);
        return 0;
    }
    if (req->which_params == pwn4c_v1_Request_auth_tag) {
        cmd_auth(d, id, &req->params.auth);
        return 0;
    }
    if (d->psk_required && !d->client_authed) {
        ctrl_reply_error(d, id, "AUTH_REQUIRED",
            "Authentication required: call GET_CHALLENGE and AUTH first");
        return 0;
    }
    switch (req->which_params) {
    case pwn4c_v1_Request_get_status_tag: cmd_get_status(d, id); break;
    case pwn4c_v1_Request_start_monitor_tag:
        cmd_start_monitor(d, id, &req->params.start_monitor); break;
    case pwn4c_v1_Request_stop_monitor_tag: cmd_stop_monitor(d, id); break;
    case pwn4c_v1_Request_restore_normal_tag: cmd_restore_normal(d, id); break;
    case pwn4c_v1_Request_set_channel_tag:
        cmd_set_channel(d, id, &req->params.set_channel); break;
    case pwn4c_v1_Request_set_filter_tag:
        cmd_set_filter(d, id, &req->params.set_filter); break;
    case pwn4c_v1_Request_hop_start_tag:
        cmd_hop_start(d, id, &req->params.hop_start); break;
    case pwn4c_v1_Request_hop_stop_tag: cmd_hop_stop(d, id); break;
    case pwn4c_v1_Request_send_injection_tag:
        cmd_send_injection(d, id, &req->params.send_injection); break;
    case pwn4c_v1_Request_set_tx_power_tag:
        cmd_set_tx_power(d, id, &req->params.set_tx_power); break;
    case pwn4c_v1_Request_set_mac_tag:
        cmd_set_mac(d, id, &req->params.set_mac); break;
    case pwn4c_v1_Request_reboot_tag: cmd_reboot(d, id); break;
    case pwn4c_v1_Request_get_diagnostics_tag: cmd_get_diagnostics(d, id); break;
    case pwn4c_v1_Request_get_handshakes_tag:
        cmd_get_handshakes(d, id, &req->params.get_handshakes); break;
    case pwn4c_v1_Request_get_critical_frames_tag:
        cmd_get_critical_frames(d, id, &req->params.get_critical_frames); break;
    case pwn4c_v1_Request_ack_critical_frames_tag:
        cmd_ack_critical_frames(d, id, &req->params.ack_critical_frames); break;
    case pwn4c_v1_Request_get_clients_tag:
        cmd_get_clients(d, id, &req->params.get_clients); break;
    case pwn4c_v1_Request_start_rogue_ap_tag:
        cmd_start_rogue_ap(d, id, &req->params.start_rogue_ap); break;
    case pwn4c_v1_Request_stop_rogue_ap_tag: cmd_stop_rogue_ap(d, id); break;
    case pwn4c_v1_Request_get_rogue_ap_tag: cmd_get_rogue_ap(d, id); break;
    case pwn4c_v1_Request_wifi_scan_tag:
        cmd_wifi_scan(d, id, &req->params.wifi_scan); break;
    case pwn4c_v1_Request_wifi_connect_tag:
        cmd_wifi_connect(d, id, &req->params.wifi_connect); break;
    case pwn4c_v1_Request_wifi_status_tag: cmd_wifi_status(d, id); break;
    case pwn4c_v1_Request_wifi_disconnect_tag: cmd_wifi_disconnect(d, id); break;
    case pwn4c_v1_Request_upgrade_tag:
        cmd_upgrade(d, id, &req->params.upgrade); break;
    default:
        ctrl_reply_error(d, id, "INVALID_COMMAND", "Unknown command name");
        break;
    }
    return 0;
}
