#ifndef PWN4CD_RADIO_H
#define PWN4CD_RADIO_H

/* Mock-only. 0 unless PWN4C_MOCK_CHANNEL_DELAY_MS is set or a unit test assigns it.
 * radio_set_channel sleeps this long before recording d->channel. */
extern int g_mock_channel_delay_ms;

int     radio_set_down(daemon_t *d);
int     radio_enter_monitor(daemon_t *d, int channel);
int     radio_exit_monitor(daemon_t *d);
int     radio_set_channel(daemon_t *d, int channel);
int     radio_get_channel(daemon_t *d, int *channel);
int     radio_set_txpower(daemon_t *d, int dbm, int *actual_dbm);
int     radio_get_txpower(daemon_t *d, int *dbm);
int     radio_set_mac(daemon_t *d, const uint8_t mac[6]);
int     radio_read_mac(daemon_t *d, uint8_t mac[6]);
int     radio_restore_normal(daemon_t *d);
void    radio_netlink_close(daemon_t *d);
/* Resolve the real AP/monitor and station netdev names for this image. */
int     radio_detect_ifaces(daemon_t *d);
const char *radio_sta_netdev(daemon_t *d);
/* Re-apply MAC/TX power persisted in UCI after a reboot or wifi reload. */
int     radio_apply_persisted(daemon_t *d);

#endif /* PWN4CD_RADIO_H */