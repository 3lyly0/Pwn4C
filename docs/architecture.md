# Architecture

## System Overview

Pwn4C is a split-architecture Wi-Fi penetration testing platform. Two physical nodes connect over a direct Ethernet cable:

| Component | Role | Hardware | Software |
|-----------|------|----------|----------|
| **Drone** | Headless RF implant: captures and injects 802.11 frames | Xiaomi Mi Router 4C (MT7628N) | Custom OpenWrt rootfs + `pwn4cd` daemon |
| **Host** | Command-and-control: orchestrates attacks, stores captures, deploys firmware | Any PC with Ethernet | `pwn4c` Go CLI binary |

The Drone never touches the internet. All communication flows over a single point-to-point Ethernet cable.

---

## System Diagram

```mermaid
graph LR
    subgraph Host PC
        CLI["pwn4c (Go CLI)"]
    end

    subgraph Drone - Mi Router 4C
        D["pwn4cd (C daemon)"]
        WLAN["MT7628N 2.4GHz Radio"]
        ETH["Ethernet Port"]
    end

    subgraph RF Environment
        AP1["Target AP"]
        STA1["Target STA"]
    end

    CLI -- "TCP :4444 - Control (JSON)" --> ETH
    CLI -- "UDP :5555 - Frame Stream (PCAP)" --> ETH
    CLI -. "UDP Broadcast :4440 - Discovery" .-> ETH
    CLI -. "pwn4c infect - Exploit + Flash" .-> ETH
    ETH --- D
    D --- WLAN
    WLAN -. "Monitor / Inject" .-> AP1
    WLAN -. "Monitor / Inject" .-> STA1
```

---

## Role Separation

### Drone Responsibilities

- Place the MT7628N radio into monitor mode on a specified channel.
- Capture raw 802.11 frames (with RadioTap headers) and stream them to the Host over UDP.
- Accept injection payloads from the Host and transmit them on the active channel.
- Respond to UDP autodiscovery beacons.
- Expose an emergency Dropbear SSH server on TCP port 22 for out-of-band recovery.

The Drone performs no attack logic. Its only frame analysis is the bounded
EAPOL-Key decoding (plus the SSID extraction it shares with the survey parser)
that feeds the handshake table behind `GET_HANDSHAKES`, and the station
observation parser that feeds the inventory behind `GET_CLIENTS`; formatting,
cracking and scheduling all happen on the Host.

### Host Responsibilities

- Deploy firmware to a stock Xiaomi router via the automated `infect` command (see [Automated Infection Lifecycle](#automated-infection-lifecycle)).
- Discover the Drone on the local Ethernet segment via UDP broadcast.
- Issue operational commands (channel selection, monitor start/stop, injection dispatch) over TCP.
- Receive, buffer, and write PCAP captures streamed from the Drone.
- Run all attack logic and deauthentication scheduling, and turn harvested
  handshakes/PMKIDs into hashcat mode-22000 lines (`pwn4c harvest`).
- Check for firmware updates via the GitHub Releases API and orchestrate local reflashing.

---

## Automated Infection Lifecycle

The Go client includes a built-in `infect` command that converts a stock Xiaomi Mi Router 4C into a Pwn4C Drone in a single step. This leverages the CVE-2019-18370 and CVE-2019-18371 exploit chain (command injection in the stock Xiaomi web interface). The primary path is a direct air-gapped flash: no BusyBox, dropbear, or interactive shell is required.

### Exploit Flow

```
Host                                    Stock Xiaomi Router 4C
  |                                                |
  |-- 1. HTTP request to web API ---------------->|  (CVE-2019-18371: config download)
  |<------------- stok token + config ------------|
  |                                                |
  |-- 2. Upload small tar.gz + trigger ---------->|  (CVE-2019-18370: command injection)
  |   (speedtest_urls.xml + script.sh only)        |
  |                                                |
  |<-- 3. Router requests "firmware" --------------|  (injected script)
  |-- 4. Stream sysupgrade.bin ------------------->|
  |                                                |
  |                                                |  5. mtd -r write /tmp/pwn4c.bin OS1
  |                                                |  6. reboot into Pwn4C OS
  |                                                |
  |   (Host reconnects on 192.168.4.0/24)          |
  |-- 7. pwn4c discover / UDP :4440 -------------->|
  |<-- 8. ANNOUNCE (Drone is online) --------------|
  |                                                |
  |   [INFECTION COMPLETE]                         |
```

### Steps in Detail

1. **Credential extraction**: The client sends an HTTP request to the router's web API, exploiting CVE-2019-18371 to extract the `stok` authentication token and device configuration.
2. **Command injection**: Using the `stok` token, the client uploads a small `tar.gz` containing only `speedtest_urls.xml` and `script.sh`, then triggers the poisoned netspeed request via CVE-2019-18370. No router-side binaries are embedded and no shell session is opened.
3. **Firmware fetch**: The injected script connects back to the host's temporary TCP server and requests `firmware`. The host streams the sysupgrade image; the router needs no internet access.
4. **Flash write**: The script verifies the image is non-empty and runs `mtd -r write /tmp/pwn4c.bin OS1`, overwriting the operating system partition. The factory calibration partition is not touched.
5. **Reboot**: `mtd -r` reboots the router into the Pwn4C OpenWrt image on `192.168.4.0/24`.
6. **Verification**: After reconnecting to the Drone network, the client broadcasts UDP discovery packets on port 4440. Once the Drone responds with an `ANNOUNCE` packet, infection is confirmed.

The entire process takes 60-90 seconds on a typical network.

### Prerequisites

- The target router must be running **stock Xiaomi firmware** vulnerable to CVE-2019-18370/18371.
- The Host must be on the same LAN segment as the router (connected via Ethernet or Wi-Fi to the router's network).
- With `--flash`, the host firewall must allow inbound TCP on the temporary firmware port printed by the CLI (allow `pwn4c.exe` on Windows Private networks).
- Routers with patched firmware require manual flashing via TFTP or UART (see [installation.md](installation.md#path-b-manual-build-and-advanced-installation)).

---

## Transport Specification

Pwn4C uses three distinct network paths, all bound to the direct Ethernet link between Host and Drone.

### 1. UDP Autodiscovery (Port 4440)

Zero-configuration device pairing. No static IPs required.

**Workflow:**

```
Host                                              Drone
  |                                                  |
  |--- UDP Broadcast :4440 ---- DISCOVER ---------->|
  |                                                  |
  |<-- UDP Unicast   :4440 ---- ANNOUNCE ---------- |
  |                                                  |
  |    (Host records Drone IP, proceeds to TCP)      |
```

1. The Host sends a `DISCOVER` request to UDP port 4440 from one socket per IPv4 interface, using both the subnet-directed broadcast (e.g. `192.168.4.255`) and `255.255.255.255`.
2. `pwn4cd`, listening on `0.0.0.0:4440`, responds with a unicast `ANNOUNCE` packet containing the Drone's identity, firmware version, and capabilities.
3. The Host extracts the Drone's IP from the response source address and opens the TCP/UDP data channels.

If multiple Drones exist on the segment, the Host receives multiple `ANNOUNCE` responses and prompts the user to select one.

See [api_reference.md](api_reference.md#udp-autodiscovery-protocol) for exact packet schemas.

### 2. TCP Control Channel (Port 4444)

Reliable, ordered command/response path for all operational control.

| Property | Value |
|----------|-------|
| Transport | TCP |
| Port | 4444 |
| Framing | Newline-delimited JSON (`\n`-terminated) |
| Direction | Bidirectional (Host initiates; Drone may push async events) |
| Encoding | UTF-8 |

The Host opens a persistent TCP connection to `<drone_ip>:4444`. Each message is a single JSON object terminated by `\n` (0x0A). No raw binary on this channel.

**Message categories:**

| Category | Direction | Examples |
|----------|-----------|----------|
| Command | Host -> Drone | `START_MONITOR`, `SET_CHANNEL`, `SEND_INJECTION` |
| Response | Drone -> Host | Synchronous result for each command |
| Event | Drone -> Host | Asynchronous status pushes (`LINK_DOWN`, `BUFFER_OVERFLOW`) |

Commands are serialized: the Host waits for a response before sending the next command. Events may arrive between command/response pairs.

See [api_reference.md](api_reference.md#tcp-control-protocol) for the full command catalog.

### 3. UDP Frame Stream (Port 5555)

High-throughput, low-latency path for raw 802.11 frame delivery.

| Property | Value |
|----------|-------|
| Transport | UDP |
| Port | 5555 |
| Direction | Drone -> Host (unidirectional) |
| Payload | Raw frame prefixed with a fixed 16-byte stream header |
| MTU | Frames exceeding Ethernet MTU (1500 bytes) are fragmented at the stream layer |

Once `START_MONITOR` succeeds, the Drone streams captured frames to `<host_ip>:5555`. Each UDP datagram contains:

```
+------------------+-------------------------------+
| Stream Header    | RadioTap Header + 802.11 Frame|
| (16 bytes)       | (variable length)             |
+------------------+-------------------------------+
```

The stream header carries a 32-bit sequence number, 32-bit timestamp (microseconds since monitor start), 16-bit fragment info, and 16-bit frame length. The Host uses sequence numbers to detect dropped frames.

UDP is chosen intentionally: TCP head-of-line blocking on a busy RF channel introduces unacceptable latency and backpressure stalls.

See [api_reference.md](api_reference.md#udp-frame-stream-format) for byte-level layout.

---

## `pwn4cd` Daemon Architecture

`pwn4cd` is a single-threaded, event-driven C binary cross-compiled for `mips_24kc` with `musl` libc. Zero runtime dependencies beyond the kernel and libc.

### Internal Structure

```
┌─────────────────────────────────────────────────────┐
│                     pwn4cd                          │
│                                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────┐ │
│  │ Discovery    │  │ Control      │  │ Frame     │ │
│  │ Listener     │  │ Handler      │  │ Streamer  │ │
│  │ (UDP :4440)  │  │ (TCP :4444)  │  │ (UDP :5555)│ │
│  └──────┬───────┘  └──────┬───────┘  └─────┬─────┘ │
│         │                 │                │        │
│         └────────┬────────┘                │        │
│                  │                         │        │
│          ┌───────▼────────┐        ┌───────▼──────┐ │
│          │  Command       │        │  Capture     │ │
│          │  Executor      │        │  Ring Buffer │ │
│          │                │        │  (512KB)      │ │
│          └───────┬────────┘        └───────┬──────┘ │
│                  │                         │        │
│          ┌───────▼─────────────────────────▼──────┐ │
│          │         Wireless Interface Manager     │ │
│          │  (netlink / iw / iwconfig wrappers)    │ │
│          └────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────┘
                         │
                    ┌────▼────┐
                    │ MT7628N │
                    │ Radio   │
                    └─────────┘
```

### Subsystem Details

**Discovery Listener**: Binds `SOCK_DGRAM` on `0.0.0.0:4440`. Parses incoming `DISCOVER` JSON payloads, validates version compatibility, replies with `ANNOUNCE`. Stateless.

**Control Handler**: Binds `SOCK_STREAM` on `0.0.0.0:4444`. Accepts exactly one TCP connection at a time (subsequent connections are refused). Reads newline-delimited JSON commands, dispatches to the Command Executor, writes back responses. If the TCP connection drops, monitor mode and injection halt and the daemon returns to idle — unless the session was started with `persist`, in which case the capture survives reconnects (bounded by `ttl_sec`). Separately, when the daemon is started with `--idle-timeout N` and no control command arrives for N seconds, it closes the client and tears the monitor down. UDP frame traffic does not refresh that timer. The idle timer leaves the radio up only when that session has both `persist` and a non-zero `ttl_sec`; the TTL expiry path then restores the radio.

**Command Executor**: Translates abstract commands into concrete wireless interface operations. `START_MONITOR` resolves the wireless netdev at runtime (`phy0-ap0` on OpenWrt 23.05, `wlan0` on older images) and configures it into monitor mode via `iw`. `SET_CHANNEL` issues a channel-switch command. `SEND_INJECTION` opens a raw packet socket and transmits the provided frame bytes. All operations are synchronous.

**Frame Builders (Host)**: Frames are built on the host, not the daemon, so the drone stays a dumb radio. `internal/drone/packet.go` renders the shared 16-byte RadioTap header (Flags/Rate/Channel/TX) and the 24-byte management header — without rate and channel, `mt76` accepts a frame and transmits nothing. `internal/drone/flood.go` holds `beaconBody` (the fixed beacon parameters and elements), the beacon/auth builders for `pwn4c beacon-flood` / `pwn4c auth-flood`, and the random MAC/SSID generators. `internal/drone/csa.go` builds Channel Switch Announcements as either a spoofed beacon (reusing `beaconBody`) or a Spectrum Management action frame, with an incrementing sequence number and a countdown so clients do not discard the copies as duplicates. All are pure functions covered by unit tests; the pacing loop lives in the CLI, so the daemon only ever sees `SEND_INJECTION`.

**Capture Ring Buffer**: Fixed 512KB circular buffer in user-space. The wireless interface (in monitor mode) delivers frames via a raw socket. The ring buffer absorbs burst traffic and feeds the Frame Streamer. When full, oldest frames are silently dropped and a `BUFFER_OVERFLOW` event is pushed to the control channel. The injection queue is separate: 256 slots of 1024 bytes, paced by `interval_ms`, with the depth reported in `GET_STATUS`.

**Frame Streamer**: Reads frames from the ring buffer, prepends the 16-byte stream header, sends UDP datagrams to the Host's IP (learned from the TCP connection's peer address). Fragmentation logic splits frames exceeding 1472 bytes (1500 MTU minus 20 IP minus 8 UDP overhead).

**Handshake Harvester**: Every frame delivered by the capture socket passes through a standalone EAPOL-Key parser (`eapol_parse.c`, no daemon state, no allocation) before it enters the ring, so a full ring or a slow client cannot hide an exchange. Decoded messages update a bounded table of 16 `(BSSID, STA)` slots (`handshake.c`): an AP-side message supplies the ANonce and, when the AP includes the RSN PMKID KDE, the PMKID; a client-side message supplies the MIC and the client's verbatim EAPOL frame. A small `BSSID -> SSID` cache is filled from beacons and probe responses because hashcat mode 22000 needs the ESSID. `GET_HANDSHAKES` reports only ready units, six per page. The table is reset by `START_MONITOR` but survives `STOP_MONITOR`, so the host can stop the radio and still collect the result.

**Station Inventory**: The same capture loop feeds a second standalone parser (`client_parse.c`), which turns one frame into one station observation: a probe request (the station and the SSID it is looking for — its PNL entry), an authentication or association request, a ToDS/FromDS data frame, or a deauth/disassoc (which clears the association flag but keeps the station). `clients.c` keeps at most 32 station slots with the BSSID, last antenna signal, probed SSID, frame count and first/last-seen timestamps; when the table is full it evicts the station that has been quiet the longest. `GET_CLIENTS` pages six stations per response, newest observation first. Like the handshake table it is reset by `START_MONITOR` and survives `STOP_MONITOR`. Both parsers share the radiotap walker in `beacon_parse.c` (`scan_radiotap`), so the field walk — including extended present bitmaps — exists once.

**Evil Twin (Rogue AP)**: `rogue_ap.c` runs a hostapd access point beside the capture. It never touches the UCI wireless profile — netifd bringing the wireless stack up would kill the monitor — and instead adds a second virtual interface to the same phy (`iw ... interface add pwn4c-ap type __ap`), assigns `192.168.66.1/24` to it, launches hostapd from a generated `/tmp/pwn4c-hostapd.conf`, and launches a second dnsmasq (`port=0`, DHCP only, `bind-dynamic`) from `/tmp/pwn4c-dnsmasq.conf` serving `192.168.66.0/24` on that interface alone. Both configs are rendered by pure builders: the SSID goes in as hex `ssid2`, and the passphrase is converted to the standard 64-hex WPA PSK before it is written, so no user value is ever interpolated into a shell command or a config file — the exact text is pinned by `tests/test_rogue_ap.c`. The twin shares the monitor's channel by design: `rogue_start` refuses a different channel (hostapd would silently move the whole phy, capture included), and while the twin runs, `SET_CHANNEL` to another channel, `HOP_START` and `START_MONITOR` are refused, so nothing can pull the phy out from under hostapd. `STOP_ROGUE_AP` is idempotent, and every path that leaves monitor mode — `STOP_MONITOR`, `RESTORE_NORMAL`, monitor TTL expiry, daemon shutdown — stops the twin first. `GET_ROGUE_AP` reports the state, including the associated-client count refreshed from `iw station dump` at most every 2 s. mac80211 permits the monitor+AP combination on most drivers but mt7603 is not guaranteed to: a hostapd that dies during setup is reported as a clear error pointing at the hostapd log.

**Wireless Interface Manager**: Abstraction layer over `iw` and `ip link`. Manages monitor mode transitions, channel switching, TX power, and MAC randomization. Wraps `system()` calls with 2-second timeout enforcement to prevent daemon hangs from unresponsive drivers. MAC and TX-power changes are persisted to UCI and read back from the driver, so the daemon reports what the hardware actually applied.

### Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Idle : Boot / Connection Lost
    Idle --> Discovering : UDP DISCOVER received
    Discovering --> Idle : ANNOUNCE sent
    Idle --> Connected : TCP accepted on :4444
    Connected --> Monitoring : START_MONITOR command
    Monitoring --> Connected : STOP_MONITOR command
    Monitoring --> Injecting : SEND_INJECTION command
    Injecting --> Monitoring : Injection complete
    Connected --> Idle : TCP disconnected
    Monitoring --> Idle : TCP disconnected
```

On boot, `pwn4cd` starts as an `init.d` service (`/etc/init.d/pwn4cd`), binds its sockets, and enters the Idle state.

### Build and Cross-Compilation

`pwn4cd` is compiled with the OpenWrt SDK toolchain:

```
Target:     mips_24kc
Libc:       musl
Compiler:   mipsel-openwrt-linux-musl-gcc
CFLAGS:     -Os -s -ffunction-sections -fdata-sections
LDFLAGS:    -Wl,--gc-sections -static
Binary size: ~48KB stripped
```

The resulting static binary is embedded directly into the OpenWrt rootfs image during the firmware build.

---

## Radio Mode Machine

This section documents the dual-use radio state machine introduced in `pwn4cd` v0.1.0.

### Design Principle

The drone hardware is **shared between two use modes**:

| Mode | Who controls | Purpose |
|------|-------------|---------|
| `NORMAL` | UCI wireless stack (hostapd/wpa_supplicant) | Regular AP/client networking |
| `MONITOR` | `pwn4cd` (AF_PACKET socket) | Implant: frame capture + injection |
| `DOWN` | Boot safety guard (`pwn4c-radio`, START=21) | Safe default — no beaconing |

**Key invariant**: Entering monitor mode is always reversible with a single `STOP_MONITOR` command. The radio is never left in a state that requires serial-console recovery.

### States

| State | Radio condition | Managed by |
|-------|----------------|------------|
| `DOWN` | `ip link down`, UCI `disabled=1` | `pwn4c-radio` init script |
| `NORMAL` | UCI `disabled=0`, `wifi up` running | hostapd / wpa_supplicant |
| `MONITOR` | `iw set type monitor`, `ip link up`, UCI irrelevant | `pwn4cd` AF_PACKET socket |

### Transitions

```mermaid
stateDiagram-v2
    [*] --> DOWN : Boot (pwn4c-radio START=21)

    DOWN --> MONITOR : START_MONITOR command
    DOWN --> NORMAL : RESTORE_NORMAL command

    NORMAL --> MONITOR : START_MONITOR command\n(saves NORMAL as pre-state)
    MONITOR --> NORMAL : RESTORE_NORMAL command\nor STOP_MONITOR (pre-state was NORMAL)
    MONITOR --> DOWN : STOP_MONITOR (pre-state was DOWN)\nor TCP client disconnect
    NORMAL --> DOWN : radio_set_down()
```

### Transition Rules

1. **`DOWN → MONITOR`**: `radio_enter_monitor()` saves pre-state `DOWN`, runs `wifi down`, sets `iw type monitor`, brings link up, sets channel.
2. **`NORMAL → MONITOR`**: Same as above, but saves pre-state `NORMAL` so restoration brings the managed stack back.
3. **`MONITOR → NORMAL`**: `radio_exit_monitor()` sees saved pre-state `NORMAL`, calls `radio_restore_normal()`: flips UCI `disabled=0`, calls `wifi up`. **UCI AP profile is never deleted** — only the `disabled` flag is toggled.
4. **`MONITOR → DOWN`**: `radio_exit_monitor()` sees saved pre-state `DOWN`, brings link down, sets UCI `disabled=1`. No managed stack is started.
5. **TCP disconnect while MONITOR**: Daemon automatically calls `radio_exit_monitor()` — identical to `STOP_MONITOR`. The operator is never left with a stuck radio.
6. **SIGTERM**: Same cleanup path as TCP disconnect. Exit code 0.

### UCI Profile Safety

The following operations are **explicitly forbidden** to prevent destroying the AP configuration:

- ❌ `uci delete wireless.radio0` — never executed
- ❌ `uci delete wireless.default_radio0` — never executed
- ❌ Overwriting `ssid`, `encryption`, `key`, `mode` — never executed

Only `disabled` flags are modified. The SSID, security, and channel settings survive any number of monitor mode cycles.

**Station-mode exception (v1.3.0):** the daemon owns exactly one additional profile, `wireless.pwn4c_sta`. It is the only profile `WIFI_CONNECT` may create and `WIFI_DISCONNECT` may delete, because it exists solely for the drone's own upstream link. While the station is up, `wireless.default_radio0.disabled` is set to `1` (the AP stays quiet) and `network.wan` switches to `proto=dhcp`; both flags are restored on disconnect, and the radio returns to the boot-safe DOWN state.

**LAN sharing (v1.4.0):** `WIFI_CONNECT` also NATs `192.168.4.0/24` behind the station link so hosts on the LAN ports reach the internet. The image excludes `firewall4` and therefore has no zone model or masquerade, so this is one nftables table installed by `/usr/lib/pwn4c/share.sh`: a postrouting `masquerade` on `phy0-sta0` plus an MSS clamp. `WIFI_DISCONNECT` deletes the table. `nftables` and `kmod-nft-nat` are in the image for this purpose; `firewall4` stays excluded and the build asserts it.

### Recovery Path

If `pwn4cd` crashes without restoring the radio, the operator can recover with a single command over SSH:

```sh
/etc/init.d/pwn4cd stop && wifi up
```

This works because the UCI profile is intact. No serial console required.

