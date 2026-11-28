#ifndef PWN4CD_CONTROL_H
#define PWN4CD_CONTROL_H

#include "control/frame.h"

int     ctrl_setup(daemon_t *d);
int     ctrl_accept(daemon_t *d);
int     ctrl_recv(daemon_t *d);
void    ctrl_send(daemon_t *d, const uint8_t *bytes, size_t len);
void    ctrl_close_client(daemon_t *d);
void    ctrl_teardown_monitor(daemon_t *d);
void    ctrl_flush_all(daemon_t *d);
void    ctrl_teardown_all_sockets(daemon_t *d);
/*
 * ctrl_teardown_monitor covers every path that ends a capture session.
 * It also fires when radio_mode is RADIO_MONITOR (e.g. an in-flight
 * WIFI_SCAN) even if the daemon state has not been flipped.
 */
int     tx_queue_drain_step(daemon_t *d);

void    ctrl_reply_error(daemon_t *d, const char *id, const char *code, const char *msg);
void    ctrl_copy_str(char *dst, size_t cap, const char *src);
void    ctrl_reply_wifi_connect(daemon_t *d, const char *id, const pwn4c_v1_WifiConnectData *msg);
void    ctrl_reply_upgrade(daemon_t *d, const char *id, const pwn4c_v1_UpgradeData *msg);
void    ctrl_event_buffer_overflow(daemon_t *d, uint64_t dropped_frames, uint32_t buffer_size, int channel);
void    ctrl_event_wifi_progress(daemon_t *d, uint32_t op_id, const char *state, int pct,
                                 const char *ssid, bool share, bool terminal, bool ok,
                                 const char *error_code, const char *message, bool mock);
void    ctrl_event_upgrade_progress(daemon_t *d, uint32_t op_id, const char *state, int pct,
                                    int bytes_done, int bytes_total, bool terminal, bool ok,
                                    bool rebooting, const char *error_code, const char *message,
                                    bool mock);
void    ctrl_event_upgrade_progress_msg(daemon_t *d,
                                        const pwn4c_v1_UpgradeProgress *msg);
void    ctrl_event_critical(daemon_t *d, const pwn4c_v1_CriticalFrameEvent *msg);

#endif /* PWN4CD_CONTROL_H */
