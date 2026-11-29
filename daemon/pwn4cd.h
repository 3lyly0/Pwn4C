/*
 * pwn4cd.h — Shared types, constants, and declarations for the pwn4cd daemon.
 *
 * Target: mipsel-openwrt-linux-musl (MT7628N, MIPS 24KEc, no FPU)
 * C standard: C99
 * Constraints: no float/double, no dynamic allocation in hot paths,
 *              snprintf bounds everywhere, check every syscall.
 */

#ifndef PWN4CD_H
#define PWN4CD_H

/* ── Portability ──────────────────────────────────────────────────────────── */
/* _GNU_SOURCE and _POSIX_C_SOURCE are defined via -D on the compiler CLI
 * (see Makefile COMMON_CFLAGS).  Do NOT redefine here to avoid -Werror
 * redefinition diagnostics. */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>
#include <linux/filter.h>

/* ── Build-time constants ─────────────────────────────────────────────────── */
/* DAEMON_VERSION comes from the build (Makefile VERSION, default: git
 * describe). Keep the fallback for direct cc invocations. */
#ifndef DAEMON_VERSION
#define DAEMON_VERSION      "1.3.0"
#endif
#define DAEMON_HARDWARE     "mi4c-mt7628n"
#define DAEMON_CHIPSET      "MT7628N"
#define DAEMON_BAND         "2.4GHz"
#define DAEMON_MAX_TXPWR    20          /* dBm — hardware ceiling             */

#define DISC_PORT           4440        /* UDP discovery                      */
#define CTRL_PORT           4444        /* TCP control                        */
#define STREAM_PORT         5555        /* UDP frame stream                   */

#define PROTO_VERSION       2

/* Ring-buffer capacity (bytes): must be power-of-two for mask trick */
#define RING_BYTES          (512u * 1024u)  /* 512 KiB — 8x burst headroom   */
#define RING_MASK           (RING_BYTES - 1u)

/* Per-frame slot inside the ring: 16-byte stream header + up to 2316 bytes  *
 * (max 802.11 MPDU with RadioTap).  We cap at this so the slot fits.        */
#define FRAME_SLOT_MAX      2332u

/* UDP stream: max payload per datagram (1500 - 20 IP - 8 UDP = 1472)        */
#define STREAM_FRAG_MAX     1472u
#define STREAM_HDR_LEN      16u

/* Control JSON line buffer */
#define JSON_BUF_LEN        8192

/* Interface names.  OpenWrt 23.05 on MT7628N names the netdevs after the phy
 * (`phy0-ap0`, `phy0-sta0`), while older images used the flat `wlan0` name.
 * These are only fallbacks: radio_detect_ifaces() resolves the real names at
 * start-up from `iw dev` + UCI, and every command re-resolves the station
 * netdev because netifd creates/destroys it at runtime. */
#define WLAN_IFACE_DEFAULT  "wlan0"
#define STA_IFACE_DEFAULT   "phy0-sta0"
#define ETH_IFACE_DEFAULT   "eth0"

/* Default pre-shared key file path on OpenWrt rootfs (§4.1) */
#define PSK_FILE_DEFAULT    "/etc/pwn4c.key"

/* OTA Ed25519 public key (32 bytes raw, 64 hex chars). */
#define OTA_PUBKEY_HEX_LEN      64
#define OTA_PUBKEY_PATH_DEFAULT "/etc/pwn4c/ota.pub"

/* Hot-swap support: saved argv for re-exec after a daemon upgrade. */
#define SELF_BIN_DEFAULT "/usr/sbin/pwn4cd"
#define SELF_BIN_ENV     "PWN4C_SELF_BIN"
#define SELF_ARGV_MAX    64

/* Max channels in the 2.4 GHz band */
#define CHAN_MIN            1
#define CHAN_MAX            13

/* TX injection retry policy (hardware.md §kmod-mt76) */
#define TX_RETRY_COUNT      10
#define TX_RETRY_MS         1

/* iw timeout: 2-second hard limit per architecture.md */
#define IW_TIMEOUT_SECS     2

/* ── Rogue AP (evil twin) ─────────────────────────────────────────────────── */
/* A dedicated `__ap` vif on the same phy, driven by hostapd with a generated
 * /tmp config. The twin lives on its own subnet so it never touches the
 * drone's 192.168.4.0/24 LAN. */
#define ROGUE_IFACE         "pwn4c-ap"
#define ROGUE_SSID_MAX      32
#define ROGUE_IP            "192.168.66.1"
#define ROGUE_NET_PREFIX    "192.168.66"
#define ROGUE_NETMASK       "24"
#define ROGUE_HOSTAPD_CONF  "/tmp/pwn4c-hostapd.conf"
#define ROGUE_HOSTAPD_PID   "/tmp/pwn4c-hostapd.pid"
#define ROGUE_HOSTAPD_LOG   "/tmp/pwn4c-hostapd.log"
#define ROGUE_DNSMASQ_CONF  "/tmp/pwn4c-dnsmasq.conf"
#define ROGUE_DNSMASQ_PID   "/tmp/pwn4c-dnsmasq.pid"

/* ── Radio mode states ────────────────────────────────────────────────────── */
typedef enum {
    RADIO_DOWN    = 0,  /* boot-safe: radio administratively down            */
    RADIO_NORMAL  = 1,  /* managed / AP: UCI wireless profile active          */
    RADIO_MONITOR = 2,  /* monitor: AF_PACKET capture active                  */
} radio_mode_t;

/* ── Daemon lifecycle states ──────────────────────────────────────────────── */
typedef enum {
    STATE_IDLE       = 0,
    STATE_CONNECTED  = 1,
    STATE_MONITORING = 2,
    STATE_INJECTING  = 3,
} daemon_state_t;

/* ── Stream datagram header (network byte order = big-endian) ─────────────── */
/* Matches api_reference.md §UDP Frame Stream Format exactly.                 */
typedef struct __attribute__((packed)) {
    uint32_t seq_num;         /* monotonically increasing, wraps at 2^32       */
    uint32_t timestamp_lo32;  /* lower 32 bits of µs since START_MONITOR       */
    uint16_t frag_index;      /* 0-based                                        */
    uint16_t frag_count;      /* 1 = unfragmented                               */
    uint16_t frame_len;       /* total reassembled frame length                 */
    uint16_t timestamp_hi16;  /* upper 16 bits of 48-bit µs timestamp          */
} stream_hdr_t;

/* ── Ring-buffer slot header ──────────────────────────────────────────────── */
/* Stored in the ring before each captured frame's bytes.                     */
typedef struct __attribute__((packed)) {
    uint16_t frame_bytes;   /* byte count of the RadioTap+802.11 payload      */
    uint16_t _pad;
} slot_hdr_t;

/* ── Non-blocking TX Injection Queue (§3.3, §3.5.7) ───────────────────────── */
/* The API accepts up to 256 frames per SEND_INJECTION.  The queue must be able
 * to hold the whole burst, otherwise the tail is silently discarded and the
 * caller's "frames_sent" count is a lie. */
#define TX_QUEUE_MAX        256u
/* Per-slot payload cap.  Deauth/disassoc/assoc frames are < 128 bytes; 1 KiB
 * keeps headroom for beacon frames with long IEs while bounding BSS usage to
 * 256 KiB on a 64 MiB router. */
#define TX_SLOT_BYTES       1024u

typedef struct {
    uint8_t  frame[TX_SLOT_BYTES];
    uint16_t len;
    uint8_t  retries;
} tx_slot_t;

typedef struct {
    tx_slot_t slots[TX_QUEUE_MAX];
    uint32_t  head;
    uint32_t  tail;
    uint32_t  count;
    uint32_t  interval_ms;   /* inter-frame pacing; 0 = drain immediately  */
    int64_t   next_tx_ms;    /* monotonic ms of next permitted transmission */
} tx_queue_t;

/* ── Daemon global state ──────────────────────────────────────────────────── */
typedef struct {
    /* Identity */
    char        drone_id[32];           /* "pwn4c-XXXX" derived from MAC     */
    char        wlan_iface[16];         /* AP / monitor netdev (phy0-ap0)    */
    char        sta_iface[16];          /* station netdev (phy0-sta0)        */
    char        eth_iface[16];          /* e.g. "eth0"                       */
    bool        cli_iface;              /* --iface given: never auto-detect  */
    uint8_t     base_mac[6];            /* read from /sys/class/net/.../address */
    uint8_t     current_mac[6];         /* last MAC read back from wlan_iface */

    /* Radio state */
    radio_mode_t radio_mode;
    int          channel;               /* 1-13, current channel              */
    int          tx_power_dbm;          /* 1-20                               */
    uint8_t      mac_override[6];       /* 0-filled = no override             */
    bool         mac_override_set;

    /* Daemon lifecycle */
    daemon_state_t state;
    bool         mock_mode;             /* --mock: no hardware ops            */

    /* Sockets */
    int          disc_fd;               /* UDP :4440                          */
    int          ctrl_listen_fd;        /* TCP :4444 listen                   */
    int          ctrl_client_fd;        /* TCP accepted client (-1 = none)    */
    int          stream_fd;             /* UDP tx socket for :5555            */
    int          pkt_fd;                /* AF_PACKET raw capture socket (-1)  */
    int          tx_fd;                 /* AF_PACKET injection socket (-1)    */
    int          nl_fd;                 /* persistent Generic Netlink (-1)     */
    int          nl_family_id;          /* cached nl80211 family id (-1)       */

    /* Non-blocking frame injection queue (§3.3) */
    tx_queue_t   tx_q;

    /* Classic BPF kernel filter state (§3.4) */
    bool         filter_active;
    bool         filter_mgmt_only;
    bool         filter_bssid_set;
    uint8_t      filter_bssid[6];

    /* Control & Discovery Pre-Shared Key Authentication (§4.1) */
    bool         psk_required;          /* true if --psk or /etc/pwn4c.key set*/
    char         psk[128];              /* pre-shared key secret              */
    bool         client_authed;         /* true if current TCP client authed  */
    char         auth_nonce[33];        /* 32-hex-char per-connection nonce   */

    /* OTA Ed25519 public key (64 hex chars, NUL-terminated). */
    char         ota_pubkey_hex[OTA_PUBKEY_HEX_LEN + 1];
    bool         ota_pubkey_loaded;
    char         fw_tree_hash[65];
    char         fw_hash_path[256];

    /* Self-healing & dead-man failsafe (§4.2) */
    int          idle_timeout_sec;      /* 0 = disabled; >0 = dead-man timer  */
    int64_t      last_activity_sec;     /* monotonic sec of the last accepted control connection or complete control line; UDP sends do not update it */
    uint64_t     iface_recoveries;      /* count of self-healed ENETDOWN/DEV  */

    /* Peer address (filled from TCP connect, used for stream UDP target)     */
    uint32_t     host_ip;               /* network byte order                 */

    /* Capture ring buffer (fixed, BSS-allocated in main)                     */
    uint8_t     *ring_buf;              /* pointer to 512KB static array      */
    uint32_t     ring_head;             /* write cursor                       */
    uint32_t     ring_tail;             /* read cursor                        */

    /* Telemetry counters */
    uint64_t     frames_captured;
    uint64_t     frames_dropped;
    uint64_t     ring_overruns;         /* ring buffer drops (tail advance count)  */
    uint64_t     drops_reported;        /* frames_dropped at last async event      */
    int64_t      drops_report_ms;       /* monotonic ms of the last async event    */
    uint64_t     inject_frames;         /* frames accepted by the driver           */
    uint64_t     inject_failures;       /* injection TX failures                   */
    uint64_t     inject_requested;      /* frames requested by SEND_INJECTION      */
    uint64_t     inject_dropped;        /* frames rejected because queue was full  */
    uint32_t     stream_seq;            /* next stream sequence number        */

    /* Autonomous channel hopping state (§3.2) */
    bool         hop_enabled;
    int          hop_interval_ms;            /* dwell time in ms (e.g. 250)    */
    int          hop_channels[CHAN_MAX];     /* list of channels 1-13          */
    int          hop_channel_count;          /* count of channels in hop_channels */
    int          hop_index;                  /* current index in hop_channels  */
    int64_t      next_hop_ms;                /* monotonic millisecond timestamp*/

    /* Monitor session lifetime.  `monitor_persist` keeps the radio in monitor
     * mode when the control client disconnects (radio stays owned by the
     * daemon); `monitor_ttl_sec` stops it even if the client vanished. */
    bool         monitor_persist;
    int          monitor_ttl_sec;
    int64_t      monitor_deadline_ms;   /* 0 = no deadline                  */

    /* Monitor session start (for timestamp_us) — stored as struct timespec   *
     * to avoid float; we compute µs diff using integer arithmetic.           */
    int64_t      monitor_start_sec;
    int32_t      monitor_start_nsec;

    /* Uptime (daemon start) */
    int64_t      start_sec;

    /* Saved pre-monitor radio state (for restoration) */
    int          saved_channel;
    radio_mode_t saved_radio_mode;

    /* Evil twin (rogue_ap.c): hostapd on a dedicated __ap vif. */
    struct {
        bool    active;
        bool    wpa;
        bool    hidden;
        bool    hostapd;
        bool    dnsmasq;
        bool    monitor_active;     /* a capture was live when we started    */
        int     channel;
        int     clients;
        int64_t clients_ms;         /* last `iw station dump` refresh        */
        int64_t start_ms;
        char    ssid[ROGUE_SSID_MAX + 1];
        uint8_t bssid[6];
    } rogue;

    uint32_t     next_op_id;       /* 0 is never issued */
    int          mock_op_step_ms;  /* mock only; 0 = every tick */
    bool         mock_udp_drop;    /* mock only; PWN4C_MOCK_UDP_DROP=1 discards UDP payloads */

    /* Hot-swap support: original argv and own binary path. */
    int          orig_argc;
    char       **orig_argv;
    char         self_bin[256];

    /* Signal flags (set by signal handler, read in main loop) */
    volatile int sig_term;
    volatile int sig_hup;
} daemon_t;

/* ── Function declarations ────────────────────────────────────────────────── */

/* util.c */
int     util_read_file(const char *path, char *buf, size_t bufsize);
int     util_read_int_file(const char *path, int *out);
void    util_log(const char *tag, const char *fmt, ...);
void    util_trace(const char *tag, const char *fmt, ...);
int     util_run_cmd(const char *cmd);
int     util_run_cmd_timeout(const char *cmd, int timeout_secs);
int     util_run_cmd_timeout_quiet(const char *cmd, int timeout_secs);
int     util_run_cmd_capture(const char *cmd, char *out, size_t outsz, int timeout_secs);
/* util/run_exec.c — fork+execve(argv), never /bin/sh -c */
int     util_run_exec(char *const argv[], int timeout_secs);

typedef struct {
    pid_t pid;        /* 0 = no child */
    int   stdout_fd;  /* -1 = not capturing; never leave this at 0 */
    int   exit_code;  /* WEXITSTATUS, 128+signal, or -1 on timeout */
    bool  timed_out;
} util_child_t;

/* argv is char *const[]. Bare names use execvp after execve fails.
 * environ is passed through. capture_stdout makes ch->stdout_fd a
 * non-blocking read end. Returns 0, or -1 if fork/pipe failed.
 * Does not wait. */
int  util_spawn_argv(util_child_t *ch, char *const argv[], bool capture_stdout);

/* Runs /bin/sh with a separate "-c" argument. Cold path. Not for hot paths. */
int  util_spawn_shell(util_child_t *ch, const char *cmd);

/* Returns 0 while running, 1 when reaped, -1 when no child.
 * On timeout_ms > 0, SIGKILL then a blocking wait, timed_out=true, return 1.
 * Does not close stdout_fd. */
int  util_child_poll(util_child_t *ch, int timeout_ms, int64_t started_ms);

/* SIGKILL+wait if pid > 0. close stdout_fd if >= 0. */
void util_child_release(util_child_t *ch);

/* Append available stdout. Returns 0 on EAGAIN/EOF, -1 on a real read error. */
int  util_child_read(util_child_t *ch, char *buf, size_t *len, size_t cap);

/* fork+setsid+execvp, no wait, stdio to /dev/null. Returns pid or -1. */
int  util_spawn_detached_argv(char *const argv[]);

int     util_run_detached(const char *cmd);
void    util_json_escape(const char *in, char *out, size_t outsz);
int     util_uptime_seconds(void);
int     util_free_ram_bytes(int64_t *out);
int     util_cpu_temp(int *out_celsius);  /* integer tenths → rounded int    */
int     util_read_mac(const char *iface, uint8_t mac[6]);
void    util_mac_to_str(const uint8_t mac[6], char *buf, size_t n);
int     util_parse_mac(const char *s, uint8_t mac[6]);
int64_t util_monotonic_sec(void);
int64_t util_monotonic_ms(void);
int64_t util_monotonic_us(void);
int     util_clock_gettime_sec(int64_t *sec, int32_t *nsec);
void    util_sleep_ms(int ms);
int     util_get_kernel_version(char *buf, size_t n);
void    util_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void    util_hmac_sha256(const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len,
                         uint8_t out[32]);
void    util_hmac_sha256_hex(const char *key, const char *msg, char out_hex[65]);
int     util_random_hex(char *out, size_t hex_chars);

/*
 * util_wpa_psk_hex — Derive the 64-hex WPA PSK from an 8-63 char passphrase
 * and the SSID using PBKDF2-HMAC-SHA1 (4096 iterations, IEEE 802.11i).
 * Returns 0 on success, -1 on invalid input.
 *
 * Feeding the derived hex key to wpa_supplicant avoids every passphrase
 * parsing/quoting corner case in the UCI -> netifd -> supplicant chain.
 */
int     util_wpa_psk_hex(const char *passphrase, const char *ssid,
                         char out_hex[65]);

#include "pwn4cd/radio.h"

/* ops/hop.c */
int hop_timeout_ms(const daemon_t *d, int64_t now_ms);
int hop_on_tick(daemon_t *d);

/* ops/deadman.c */
typedef enum {
    DEADMAN_QUIET = 0,
    DEADMAN_CLOSE_KEEP = 1,       /* persist and TTL: close client, leave monitor */
    DEADMAN_CLOSE_TEARDOWN = 2    /* close client and tear monitor down */
} deadman_verdict_t;

deadman_verdict_t deadman_eval(const daemon_t *d, int64_t now_sec);
void deadman_format(deadman_verdict_t v, int idle_sec, int ttl_sec,
                    char *buf, size_t n);
void deadman_apply(daemon_t *d);

/* capture.c */
int     capture_open(daemon_t *d);
void    capture_close(daemon_t *d);
int     capture_read_frame(daemon_t *d);   /* returns 1=frame, 0=none, -1=err, -2=ifdown */
int     capture_get_kernel_drops(daemon_t *d, uint32_t *tp_drops_out);
int     capture_build_bpf(bool mgmt_only, const uint8_t *bssid,
                          struct sock_filter *insns, unsigned short max_insns,
                          unsigned short *len_out);
int     capture_set_filter(daemon_t *d, bool mgmt_only, const uint8_t *bssid);
int     capture_recover_interface(daemon_t *d);

/* stream.c */
int     stream_open(daemon_t *d);
void    stream_close(daemon_t *d);
int     stream_send_next(daemon_t *d);     /* drain one ring slot to UDP      */

#include "pwn4cd/control.h"

/* discovery.c */
int     disc_setup(daemon_t *d);
int     disc_handle(daemon_t *d);

/* json_parse.c */
/* Tiny zero-allocation JSON field extractor */
int     json_get_str(const char *json, const char *key, char *out, size_t n);
int     json_get_int(const char *json, const char *key, int *out);
int     json_get_bool(const char *json, const char *key, bool *out);
int     json_get_int_array(const char *json, const char *key, int *out, size_t max_out, size_t *out_len);
int     json_field_exists(const char *json, const char *key);

/* wifi_scan.c — monitor-mode survey (WIFI_SCAN) */
#define SCAN_MAX_NETS       24
#define SCAN_SSID_MAX       32

typedef struct {
    char     ssid[SCAN_SSID_MAX + 1];
    uint8_t  bssid[6];
    int      channel;
    int      signal_dbm;      /* 0 when unknown                              */
    uint16_t ssid_len;        /* advertised length even when hidden          */
    bool     hidden;
    uint16_t beacons;         /* announcement frames seen for this BSSID     */
    /* WPS (WSC IE, 0xdd / OUI 00:50:f2 / type 4).  Also drives the WPS
     * "locked" heuristic: an AP that answers with the locked bit set has been
     * rate-limited after failed PIN attempts. */
    bool     wps;             /* WSC IE present                              */
    uint8_t  wps_state;       /* 1 unconfigured, 2 configured                */
    uint8_t  wps_dp_id;       /* device password id (0 = default PIN)        */
    uint16_t wps_config_methods;
    bool     wps_locked;
} scan_net_t;

int     scan_fill(daemon_t *d, int dwell_ms, pwn4c_v1_WifiScanData *out);
int     scan_parse_beacon(const uint8_t *frame, size_t len,
                          int fallback_channel, scan_net_t *out);

/*
 * rt_info_t — RadioTap facts shared by every frame parser: where the 802.11
 * header starts, and the antenna signal / frequency when the header carries
 * them. has_signal distinguishes a real 0 dBm reading from "not present".
 */
typedef struct {
    size_t rt_len;
    int    signal_dbm;
    bool   has_signal;
    int    freq_mhz;
} rt_info_t;

int     scan_radiotap(const uint8_t *frame, size_t len, rt_info_t *out);

/* ── Client inventory (probe/PNL + associated stations) ───────────────────── */
#define CL_MAX_CLIENTS      32u     /* concurrent station slots             */
#define CL_SSID_MAX         32u     /* longest probe SSID kept              */
#define CL_JSON_PAGE        6u      /* stations per GET_CLIENTS page        */

/*
 * client_frame_t — one decoded station observation.
 *
 * `probe` carries the SSID the station is looking for (its PNL entry);
 * `assoc`/`data` say it is talking to the BSSID; `left` says the AP just
 * kicked it, so the association flag must be cleared.
 */
typedef struct {
    uint8_t  sta[6];
    uint8_t  bssid[6];
    bool     has_bssid;
    int      signal_dbm;
    bool     has_signal;
    bool     probe;
    bool     assoc;
    bool     data;
    bool     left;
    bool     has_ssid;
    uint8_t  ssid[CL_SSID_MAX];
    uint8_t  ssid_len;
} client_frame_t;

/* client_parse.c */
int     client_parse_frame(const uint8_t *frame, size_t len,
                          client_frame_t *out);

/* clients.c */
void        cl_reset(void);
void        cl_observe(daemon_t *d, const uint8_t *frame, size_t len);
void        cl_mock_inject(daemon_t *d);
int         cl_tracked_count(void);
/* Serialise up to CL_JSON_PAGE stations into a static buffer. */
const char *cl_report(int offset, bool reset, int *total_out);
/* Fill up to CL_JSON_PAGE stations into a typed response. 0 ok, -1 failure. */
int         cl_fill(pwn4c_v1_ClientsData *out, int offset, bool reset);

/* ── EAPOL-Key capture (harvest) ──────────────────────────────────────────── */
/* The 4-way handshake is tiny (95-byte body plus key data), so 256 bytes per
 * side is plenty even for M1 frames carrying a PMKID KDE and RSN IEs. */
#define HS_EAPOL_MAX        256u    /* max EAPOL-Key bytes kept per side   */
#define HS_MAX_PAIRS        16u     /* concurrent (BSSID, STA) slots       */
#define HS_MAX_BSSIDS       16u     /* BSSID -> SSID cache entries         */
#define HS_JSON_PAIRS       6u      /* ready pairs per GET_HANDSHAKES page */

/*
 * eapol_msg_t — one decoded EAPOL-Key frame.
 *
 * `eapol` borrows the caller's capture buffer; it is only valid until the
 * next recv().  Consumers that keep the frame (handshake.c) must copy it.
 */
typedef struct {
    uint8_t        msg;        /* 1..4; 0 when not a pairwise EAPOL-Key     */
    uint8_t        bssid[6];
    uint8_t        sta[6];
    uint16_t       key_info;
    uint8_t        replay[8];  /* big-endian replay counter as received     */
    uint8_t        nonce[32];  /* ANonce for M1/M3, SNonce for M2/M4        */
    uint8_t        mic[16];
    uint8_t        pmkid[16];
    bool           has_pmkid;
    uint16_t       eapol_len;
    const uint8_t *eapol;      /* start of the EAPOL header, not LLC/SNAP   */
} eapol_msg_t;

/* eapol_parse.c */
int     eapol_parse_frame(const uint8_t *frame, size_t len, eapol_msg_t *out);

/* handshake.c */
void        hs_reset(void);
void        hs_observe(daemon_t *d, const uint8_t *frame, size_t len);
void        hs_mock_inject(daemon_t *d);
int         hs_ready_count(void);
/* Serialise up to HS_JSON_PAIRS ready pairs into a static buffer. */
const char *hs_report(int offset, bool reset, int *total_out);
/* Fill up to HS_JSON_PAIRS ready pairs into a typed response. 0 ok, -1 failure. */
int         hs_fill(pwn4c_v1_HandshakesData *out, int offset, bool reset);

/* critical/eapol_ring.c — bounded copy of EAPOL/PMKID frames. */
#define CRIT_SLOTS      32u
#define CRIT_FRAME_MAX  320u
#define CRIT_PAGE_MAX   4u

void     crit_reset(void);
int      crit_offer(const uint8_t *frame, size_t len, bool pmkid, int channel);
uint32_t crit_pending_count(void);
uint32_t crit_dropped_count(void);
void     crit_rearm_push(void);
void     crit_clear_pushed(uint32_t seq);
uint32_t crit_ack(uint32_t through_seq);
int      crit_copy_nth(int nth, uint32_t *seq, bool *pmkid, int *channel,
                       uint8_t *dst, uint16_t dst_cap, uint16_t *len);
int      crit_copy_oldest_unpushed(uint32_t *seq, bool *pmkid, int *channel,
                                   uint8_t *dst, uint16_t dst_cap, uint16_t *len);

/* critical/flush.c — typed event, pull, and ack for the critical ring. */
void        crit_fill_page(pwn4c_v1_CriticalFramesData *out, int limit);
void        crit_fill_ack(pwn4c_v1_AckCriticalFramesData *out, uint32_t through_seq);
void        crit_flush(daemon_t *d);

/* wifi_sta.c — managed station mode (WIFI_CONNECT / STATUS / DISCONNECT)   */
typedef struct {
    char ssid[SCAN_SSID_MAX + 1];
    char key[80];
    char enc[32];
    char bssid[32];
    char mac[18];
    char netdev[16];
    bool open_net;
    bool share;
} sta_apply_t;

/* 0 ok, -1 INVALID_PARAMS, -2 INTERFACE_ERROR. Message via wifi_sta_last_error. */
int         wifi_sta_prepare(daemon_t *d, const char *ssid, const char *psk,
                             const char *bssid, const char *encryption,
                             const char *mac, bool share, sta_apply_t *out);
const char *wifi_sta_last_error(void);
/* UCI commit script only. No wifi up, no sleep, no ifup. 0 ok, -1 overflow. */
int         wifi_sta_format_apply_cmd(const sta_apply_t *job, char *cmd, size_t n);

int     wifi_sta_fill(daemon_t *d, pwn4c_v1_WifiStatusData *out);
int     wifi_sta_disconnect(daemon_t *d);

/* wifi/sta_fsm.c — non-blocking WIFI_CONNECT */
int   sta_fsm_start(daemon_t *d, const char *id, const char *ssid, const char *psk,
                    const char *bssid, const char *encryption, const char *mac,
                    bool share);
void  sta_fsm_tick(daemon_t *d);
void  sta_fsm_abort(daemon_t *d, bool notify);
bool  sta_fsm_busy(void);

/* ops/ota_pubkey.c */
void  ota_pubkey_load(daemon_t *d, const char *path);

const char *fw_hash_resolve_path(const char *cli_arg);
void        fw_hash_load(daemon_t *d, const char *path);

/* ops/upgrade_fsm.c — non-blocking UPGRADE */
int   upgrade_fsm_start(daemon_t *d, const char *id,
                        const char *url, const char *sha256, int size,
                        const char *sig_hex, const char *target);
void  upgrade_fsm_tick(daemon_t *d);
void  upgrade_fsm_abort(daemon_t *d, bool notify);
bool  upgrade_fsm_busy(void);
int   upgrade_flash_firmware(daemon_t *d, const char *path, int size);

uint32_t op_alloc_id(daemon_t *d);

/* rogue_ap.c — evil twin: hostapd on a dedicated __ap vif (START_ROGUE_AP) */
/* Pure builders: the exact hostapd/dnsmasq text, covered by unit tests. */
int         rogue_hostapd_conf(const char *ssid, const char *passphrase,
                               int channel, bool hidden,
                               char *out, size_t outsz);
int         rogue_dnsmasq_conf(char *out, size_t outsz);
/* Returns 0 on success, -1 on invalid params, -2 on a setup failure. */
int         rogue_start(daemon_t *d, const char *ssid, const char *bssid,
                        int channel, const char *passphrase, bool hidden);
int         rogue_stop(daemon_t *d);
const char *rogue_report(daemon_t *d);
void        rogue_fill(daemon_t *d, pwn4c_v1_RogueApData *out);
const char *rogue_error(void);

/* mock.c */
void    mock_run(daemon_t *d);
void    mock_scan_fill(pwn4c_v1_WifiScanData *out);
void    mock_sta_status_fill(pwn4c_v1_WifiStatusData *out);

typedef struct {
    bool        terminal;
    bool        ok;
    bool        rebooting;
    int         progress_pct;
    int         bytes_done;
    int         bytes_total;
    const char *state;
    const char *error_code;
    const char *message;
} mock_op_step_t;

int mock_wifi_connect_step(daemon_t *d, int *mock_step, int64_t *last_ms,
                           bool share, bool fail, mock_op_step_t *out);

int mock_upgrade_step(daemon_t *d, int *mock_step, int64_t *last_ms,
                      int bytes_total, bool fail, mock_op_step_t *out);

#endif /* PWN4CD_H */
