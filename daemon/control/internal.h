#ifndef PWN4CD_CONTROL_INTERNAL_H
#define PWN4CD_CONTROL_INTERNAL_H

/* Included after pwn4cd.h. Not for files outside daemon/control/. */
void send_ok(daemon_t *d, const char *id, const char *data_json);
void send_error(daemon_t *d, const char *id, const char *code, const char *msg);
void tx_close(daemon_t *d);

void cmd_get_challenge(daemon_t *d, const char *id);
void cmd_auth(daemon_t *d, const char *id, const char *params);
void cmd_get_status(daemon_t *d, const char *id);
void cmd_start_monitor(daemon_t *d, const char *id, const char *params);
void cmd_stop_monitor(daemon_t *d, const char *id);
void cmd_restore_normal(daemon_t *d, const char *id);
void cmd_set_channel(daemon_t *d, const char *id, const char *params);
void cmd_set_filter(daemon_t *d, const char *id, const char *params);
void cmd_hop_start(daemon_t *d, const char *id, const char *params);
void cmd_hop_stop(daemon_t *d, const char *id);
void cmd_send_injection(daemon_t *d, const char *id, const char *params);
void cmd_set_tx_power(daemon_t *d, const char *id, const char *params);
void cmd_set_mac(daemon_t *d, const char *id, const char *params);
void cmd_reboot(daemon_t *d, const char *id);
void cmd_get_diagnostics(daemon_t *d, const char *id);
void cmd_get_handshakes(daemon_t *d, const char *id, const char *params);
void cmd_get_critical_frames(daemon_t *d, const char *id, const char *params);
void cmd_ack_critical_frames(daemon_t *d, const char *id, const char *params);
void cmd_get_clients(daemon_t *d, const char *id, const char *params);
void cmd_start_rogue_ap(daemon_t *d, const char *id, const char *params);
void cmd_stop_rogue_ap(daemon_t *d, const char *id);
void cmd_get_rogue_ap(daemon_t *d, const char *id);
void cmd_wifi_scan(daemon_t *d, const char *id, const char *params);
void cmd_wifi_connect(daemon_t *d, const char *id, const char *params);
void cmd_wifi_status(daemon_t *d, const char *id);
void cmd_wifi_disconnect(daemon_t *d, const char *id);
void cmd_upgrade(daemon_t *d, const char *id, const char *params);

#endif /* PWN4CD_CONTROL_INTERNAL_H */