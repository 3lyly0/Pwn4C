#ifndef PWN4CD_CONTROL_H
#define PWN4CD_CONTROL_H

int     ctrl_setup(daemon_t *d);
int     ctrl_accept(daemon_t *d);
int     ctrl_handle_line(daemon_t *d, const char *line);
int     ctrl_recv(daemon_t *d);
void    ctrl_send(daemon_t *d, const char *json_line);
void    ctrl_close_client(daemon_t *d);
void    ctrl_teardown_monitor(daemon_t *d);
/*
 * ctrl_teardown_monitor covers every path that ends a capture session.
 * It also fires when radio_mode is RADIO_MONITOR (e.g. an in-flight
 * WIFI_SCAN) even if the daemon state has not been flipped.
 */
int     tx_queue_drain_step(daemon_t *d);

#endif /* PWN4CD_CONTROL_H */