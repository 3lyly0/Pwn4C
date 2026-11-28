#ifndef PWN4CD_CONTROL_INTERNAL_H
#define PWN4CD_CONTROL_INTERNAL_H

/* Included after pwn4cd.h. Not for files outside daemon/control/. */
#include "control/frame.h"

void tx_close(daemon_t *d);
int  ctrl_handle_frame(daemon_t *d, const pwn4c_v1_Frame *frame);

void ctrl_reply_error(daemon_t *d, const char *id, const char *code, const char *msg);
void ctrl_reply_status(daemon_t *d, const char *id, const pwn4c_v1_StatusData *msg);
void ctrl_reply_challenge(daemon_t *d, const char *id, const pwn4c_v1_ChallengeData *msg);
void ctrl_reply_auth(daemon_t *d, const char *id, const pwn4c_v1_AuthData *msg);
void ctrl_reply_start_monitor(daemon_t *d, const char *id, const pwn4c_v1_StartMonitorData *msg);
void ctrl_reply_stop_monitor(daemon_t *d, const char *id, const pwn4c_v1_StopMonitorData *msg);
void ctrl_reply_restore_normal(daemon_t *d, const char *id, const pwn4c_v1_RestoreNormalData *msg);
void ctrl_reply_set_channel(daemon_t *d, const char *id, const pwn4c_v1_SetChannelData *msg);
void ctrl_reply_set_filter(daemon_t *d, const char *id, const pwn4c_v1_SetFilterData *msg);
void ctrl_reply_hop_start(daemon_t *d, const char *id, const pwn4c_v1_HopStartData *msg);
void ctrl_reply_hop_stop(daemon_t *d, const char *id, const pwn4c_v1_HopStopData *msg);
void ctrl_reply_injection(daemon_t *d, const char *id, const pwn4c_v1_InjectionData *msg);
void ctrl_reply_tx_power(daemon_t *d, const char *id, const pwn4c_v1_TxPowerData *msg);
void ctrl_reply_mac(daemon_t *d, const char *id, const pwn4c_v1_MacData *msg);
void ctrl_reply_reboot(daemon_t *d, const char *id, const pwn4c_v1_RebootData *msg);
void ctrl_reply_diagnostics(daemon_t *d, const char *id, const pwn4c_v1_DiagnosticsData *msg);
void ctrl_reply_handshakes(daemon_t *d, const char *id, const pwn4c_v1_HandshakesData *msg);
void ctrl_reply_clients(daemon_t *d, const char *id, const pwn4c_v1_ClientsData *msg);
void ctrl_reply_rogue_ap(daemon_t *d, const char *id, const pwn4c_v1_RogueApData *msg);
void ctrl_reply_wifi_scan(daemon_t *d, const char *id, const pwn4c_v1_WifiScanData *msg);
void ctrl_reply_wifi_connect(daemon_t *d, const char *id, const pwn4c_v1_WifiConnectData *msg);
void ctrl_reply_wifi_status(daemon_t *d, const char *id, const pwn4c_v1_WifiStatusData *msg);
void ctrl_reply_wifi_disconnect(daemon_t *d, const char *id, const pwn4c_v1_WifiDisconnectData *msg);
void ctrl_reply_upgrade(daemon_t *d, const char *id, const pwn4c_v1_UpgradeData *msg);
void ctrl_reply_critical_frames(daemon_t *d, const char *id, const pwn4c_v1_CriticalFramesData *msg);
void ctrl_reply_ack_critical(daemon_t *d, const char *id, const pwn4c_v1_AckCriticalFramesData *msg);

void cmd_get_challenge(daemon_t *d, const char *id);
void cmd_auth(daemon_t *d, const char *id, const pwn4c_v1_AuthParams *p);
void cmd_get_status(daemon_t *d, const char *id);
void cmd_start_monitor(daemon_t *d, const char *id, const pwn4c_v1_StartMonitorParams *p);
void cmd_stop_monitor(daemon_t *d, const char *id);
void cmd_restore_normal(daemon_t *d, const char *id);
void cmd_set_channel(daemon_t *d, const char *id, const pwn4c_v1_SetChannelParams *p);
void cmd_set_filter(daemon_t *d, const char *id, const pwn4c_v1_SetFilterParams *p);
void cmd_hop_start(daemon_t *d, const char *id, const pwn4c_v1_HopStartParams *p);
void cmd_hop_stop(daemon_t *d, const char *id);
void cmd_send_injection(daemon_t *d, const char *id, const pwn4c_v1_SendInjectionParams *p);
void cmd_set_tx_power(daemon_t *d, const char *id, const pwn4c_v1_SetTxPowerParams *p);
void cmd_set_mac(daemon_t *d, const char *id, const pwn4c_v1_SetMacParams *p);
void cmd_reboot(daemon_t *d, const char *id);
void cmd_get_diagnostics(daemon_t *d, const char *id);
void cmd_get_handshakes(daemon_t *d, const char *id, const pwn4c_v1_GetHandshakesParams *p);
void cmd_get_critical_frames(daemon_t *d, const char *id, const pwn4c_v1_GetCriticalFramesParams *p);
void cmd_ack_critical_frames(daemon_t *d, const char *id, const pwn4c_v1_AckCriticalFramesParams *p);
void cmd_get_clients(daemon_t *d, const char *id, const pwn4c_v1_GetClientsParams *p);
void cmd_start_rogue_ap(daemon_t *d, const char *id, const pwn4c_v1_StartRogueApParams *p);
void cmd_stop_rogue_ap(daemon_t *d, const char *id);
void cmd_get_rogue_ap(daemon_t *d, const char *id);
void cmd_wifi_scan(daemon_t *d, const char *id, const pwn4c_v1_WifiScanParams *p);
void cmd_wifi_connect(daemon_t *d, const char *id, const pwn4c_v1_WifiConnectParams *p);
void cmd_wifi_status(daemon_t *d, const char *id);
void cmd_wifi_disconnect(daemon_t *d, const char *id);
void cmd_upgrade(daemon_t *d, const char *id, const pwn4c_v1_UpgradeParams *p);

#endif /* PWN4CD_CONTROL_INTERNAL_H */
