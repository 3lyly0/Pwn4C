#ifndef PWN4CD_RADIO_INTERNAL_H
#define PWN4CD_RADIO_INTERNAL_H

/* Included after pwn4cd.h. Not for files outside daemon/radio/. */
#define MOCK_RETURN(d) do { if ((d)->mock_mode) { return 0; } } while(0)

int  iw_run(const char *fmt, ...);
int  iw_run_argv(char *const argv[]);
int  iface_set_up(const char *ifname, bool up);
int  iface_set_mac(const char *ifname, const uint8_t mac[6]);
int  iface_is_up(const char *ifname);
int  nl80211_set_channel(daemon_t *d, int channel);
int  nl80211_set_txpower(daemon_t *d, int mbm);
int  nl80211_set_type(daemon_t *d, uint32_t iftype);
bool radio_profile_enabled(void);

#endif /* PWN4CD_RADIO_INTERNAL_H */