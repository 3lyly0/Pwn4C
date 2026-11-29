# Troubleshooting

## Drone Not Discovered

### Symptom

`pwn4c discover` times out with no response:

```
[+] Probing all IPv4 interfaces (timeout 3s)...
[-] No active Pwn4C drones discovered on the local subnet.
```

### Diagnosis Checklist

**1. Verify physical link**

Check that the Ethernet cable is connected and the link LED is active on both ends.

```bash
# Linux
ip link show eth0 | grep "state UP"

# Windows (PowerShell)
Get-NetAdapter -Name "Ethernet" | Select-Object Status
```

If the link is down, try a different cable or port. The Mi Router 4C has 3 Ethernet ports: use any **LAN** port (not WAN, which is isolated in the default config).

**2. Verify IP configuration**

The Drone's DHCP server assigns addresses in `192.168.4.0/24`. If DHCP fails, configure a static address:

```bash
# Linux
sudo ip addr add 192.168.4.10/24 dev eth0
sudo ip link set eth0 up

# macOS
sudo ifconfig en0 192.168.4.10 netmask 255.255.255.0 up
```

```powershell
# Windows (as Administrator)
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 192.168.4.10 -PrefixLength 24
```

Verify: `ping 192.168.4.1`

**3. Verify broadcast routing**

`pwn4c discover` binds one UDP socket per IPv4 interface and sends both the
subnet-directed broadcast (e.g. `192.168.4.255`) and the limited broadcast
(`255.255.255.255`) from it. That way a multi-homed host — Hyper-V/WSL
`vEthernet`, VMware VMnet, VPN adapters — cannot silently send the probe out
the wrong NIC. Send failures are reported instead of being ignored.

To restrict the probe to one interface, name it explicitly:

```bash
# Linux
pwn4c discover --interface eth0
```

```powershell
# Windows: list interface names first
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress
pwn4c discover --interface "Ethernet"
```

If discovery still fails, run it again with `--interface` for the LAN adapter.
A send error such as `discovery broadcast failed on every interface` points at
the host (firewall/permissions), not at the drone.

> **Why the old single-broadcast probe failed on Windows:** a packet sent to
> `255.255.255.255` from a socket bound to `0.0.0.0` follows the lowest
> *interface metric*, not the route to the drone's subnet. With WSL/Hyper-V
> adapters (metric 15) and Ethernet (metric 35), the probe left via the virtual
> switch and never reached the router, while TCP to the same router worked
> normally.

**4. Firewall blocking UDP port 4440**

```bash
# Linux (iptables)
sudo iptables -L -n | grep 4440

# macOS
sudo pfctl -sr | grep 4440
```

```powershell
# Windows
Get-NetFirewallRule | Where-Object { $_.LocalPort -eq 4440 }
```

Add exceptions:

```bash
# Linux
sudo iptables -A INPUT -p udp --dport 4440 -j ACCEPT
sudo iptables -A OUTPUT -p udp --dport 4440 -j ACCEPT
```

```powershell
# Windows
New-NetFirewallRule -DisplayName "Pwn4C Discovery" -Direction Inbound -Protocol UDP -LocalPort 4440 -Action Allow
New-NetFirewallRule -DisplayName "Pwn4C Discovery Out" -Direction Outbound -Protocol UDP -RemotePort 4440 -Action Allow
```

**5. `pwn4cd` not running**

If the Drone is reachable via ping but does not respond to discovery:

```bash
ssh root@192.168.4.1 "ps | grep pwn4cd"
```

If not running:

```bash
ssh root@192.168.4.1 "/etc/init.d/pwn4cd start"
ssh root@192.168.4.1 "logread | grep pwn4cd"
```

---

## Drone Disappears After a Deauth Burst

### Symptom

Right after `pwn4c deauth` finishes, the drone stops answering: discovery
fails, TCP 4444 refuses connections, and a minute later the drone is back
with a fresh uptime (the daemon restarted, or the whole box rebooted).

```
[+] Injection completed. Frames sent: 15, Failed: 0
PS> pwn4c discover
[-] No active Pwn4C drones discovered on the local subnet.
...
[+] Found 1 drone(s):   ... UPTIME 6s
```

### What used to happen

`deauth` responded and dropped the control session immediately. The daemon
then tore the radio down while the paced TX queue still held deauth frames:
the TX ring was ripped out mid-transmission and the interface was flipped out
of monitor mode a fraction of a second after real RF activity. mt76x8 does
not tolerate that sequence, and the drone either restarted the daemon or
rebooted outright.

### Fix (v1.2.0)

Two changes, one on each side:

1. **Daemon** — every teardown path (STOP_MONITOR, RESTORE_NORMAL, REBOOT,
   client disconnect, SIGTERM) now runs `ctrl_teardown_monitor()`: it gives
   queued injection frames a bounded 2-second window to leave the air, lets
   the driver settle for 100 ms, and only then closes sockets and restores
   the radio mode.
2. **CLI** — `deauth` reports queued / accepted / failed separately, waits for
   the drone TX queue to drain, then prints the real TX-counter delta, and stops
   monitor mode explicitly before closing.

### Verification

```bash
pwn4c deauth -b AA:BB:CC:DD:EE:FF -i 6 -n 15 --interval 10
pwn4c discover        # should answer immediately with the SAME uptime
```

If the drone still disappears after this fix, capture the evidence before
reconnecting:

```bash
ssh root@192.168.4.1 "logread | grep -iE 'pwn4cd|procd' | tail -20"
ssh root@192.168.4.1 "dmesg | tail -30"
```

`procd` respawn messages point at a daemon crash; kernel trace lines point at
a driver-level fault (include both when reporting).

### Prefer the combined flow

`pwn4c deauth --monitor -o handshake.pcap` keeps a single control session
open — inject, then listen — so the teardown storm never happens in the first
place and the handshake lands in the PCAP. Pass the associated client MAC with
`-c` (a broadcast client is refused, because clients ignore it) and add
`--filter-bssid <AP_BSSID>` to keep the PCAP small.

---

## Radio Is Dead After `listen` / `deauth` (No AP, No Uplink)

### Symptom

The capture finishes normally, the shell returns to its menu, but the drone is
off the air: `wlan0` and `phy0-sta0` are gone, the station uplink is down, and
`pwn4c discover` only answers over Ethernet. A reboot brings everything back.

```
[radio] monitor exited; radio is DOWN
[ctrl] client gone — monitor stopped, radio restored     # <- not true
```

### Cause

`radio_enter_monitor()` saved `d->radio_mode` as the state to return to. When a
station profile is stored, netifd brings the radio up during boot, **before**
`pwn4cd` starts, so the daemon still believes `RADIO_DOWN`. The first monitor
session therefore saved "down" and dutifully restored the radio to
administratively down.

### Fix (unreleased)

Monitor entry now derives the saved mode from UCI
(`wireless.radio0.disabled`), not from the daemon's stale view, and the teardown
log states the real outcome. `radio_restore_normal()` also leaves
`radio0.channel` alone when a station profile exists, so the STA can follow its
AP's channel when it rejoins.

### Verifying a crash that wipes the log

`logread` lives in RAM, so a watchdog reset or kernel panic destroys the
evidence. The daemon now appends every radio transition to a file on the
overlay:

```bash
ssh root@192.168.4.1 "cat /root/pwn4c-trace.log"
```

After a reset, the last line tells you exactly which step was reached:

```
2026-10-26 02:10:51 [radio] enter-monitor ch=1 saved=1 daemon=0
2026-10-26 02:10:52 [radio] managed-stack-down wlan0=gone
2026-10-26 02:10:52 [radio] monitor-active iface=wlan0 ch=1
2026-10-26 02:11:02 [inject] frames=10 interval_ms=10 queued=10 sent=0 failed=0
```

- ends at `inject` → the reset happened during TX injection;
- ends at `restored-normal` → the reset happened while netifd was re-creating
  the managed interfaces;
- ends at `monitor-active` with no `exit` → the phy died while capturing.

---

## Exploit Failures

### Symptom

`pwn4c infect` fails at one of its stages.

### `stok extraction failed`

```
[!] Failed to extract stok token from 192.168.31.1
```

**Cause:** The router's firmware is patched against CVE-2019-18371. Xiaomi firmware updates released after mid-2020 often close this vulnerability.

**Fix:** Use manual installation (Path B). Flash via TFTP recovery mode or UART. See [installation.md](installation.md#path-b-manual-build-and-advanced-installation).

**Verification:** Check the router's firmware version via its web interface at `http://192.168.31.1`. Compare against the known vulnerable versions listed in [installation.md](installation.md#path-a-automated-zero-touch-installation-recommended).

### `Command injection failed`

```
[!] Payload injection via stok endpoint returned HTTP 403
```

**Cause:** The `stok` token was extracted, but the injection endpoint is patched (CVE-2019-18370 closed independently of 18371 in some firmware builds).

**Fix:** Same as above. Fall back to Path B.

### Direct flash: router did not request the firmware

```
[!] Infection failed: router did not request the firmware within 1m0s; ...
```

**Cause:** The primary `--flash` path does not use BusyBox or an interactive
shell. The uploaded tarball contains only `speedtest_urls.xml` and `script.sh`
(a few KB). Success requires the injected script to connect back to the host's
temporary TCP listener and request `firmware`. If that request never arrives,
either the command injection did not run or the router could not reach the
host listener.

**Fix:**
1. Retry `pwn4c infect <ip> --flash <image>` once; the netspeed trigger is not
   always deterministic.
2. **Windows firewall:** allow `pwn4c.exe` on the **Private** network when
   prompted, or allow the random TCP port printed by the CLI. Check
   third-party firewalls too.
3. **LAN:** the host must be on the router's LAN subnet
   (`192.168.31.0/24` by default), connected to a **LAN** port (not WAN).
   Try `ping 192.168.31.1` and open `http://192.168.31.1`.
4. If the upload returned `1629` and the router never requests the firmware,
   the firmware is probably patched. Downgrade to a vulnerable build or use
   Path B.

> **Payload detail (CVE-2019-18370):** the stock speedtest collects every
> `<item url="..."/>` entry from `speedtest_urls.xml`, then picks `cfg.nc`
> random entries (10 on `LESSMEM` builds, 15 otherwise). If the list holds
> fewer entries than `cfg.nc`, it executes **nothing at all** — the log still
> shows `download using /tmp/speedtest_urls.xml...`, which makes this look like
> a network or firewall problem. Pwn4C repeats the injection 15 times so that
> any random subset the router picks still triggers it.

### `busybox` / `telnetd` / SSH are not used by the primary flash path

The primary `--flash` path does not need BusyBox, dropbear, telnetd, or an
interactive root shell. The payload is only XML + script, and the injected
script fetches the sysupgrade image from the host and runs
`mtd -r write /tmp/pwn4c.bin OS1`. A stock telnetd/dropbear attempt is made
only when `--flash` is omitted (debug path).

### `router rejected archive: code=1629` (解压失败，可能文件已经损坏)

```
[!] WARNING: router reported upload code=1629 msg=解压失败，可能文件已经损坏
```

**Cause:** This is returned by the router's `c_upload` endpoint itself, not by `pwn4c`'s payload construction. Verified: even a trivial hand-made `tar.gz` (single 12-byte text file, USTAR/PAX/GNU, with or without inner `Content-Type`) uploaded with stock `python-requests` gets the same `1629` on affected firmware. Known-affected: R4CM (Mi Router 4C) on `2.14.502` (latest release channel; supported versions stop at `2.14.92`). Same pattern as the 4A Gigabit on `2.30.20`, where Xiaomi changed the upload/speedtest handling server-side. Your tarball is almost certainly fine — the firmware refuses all archives.

**Fix:**
1. Confirm your firmware at `http://192.168.31.1` (or `api/misystem/status` → `hardware.version`). If it is newer than the last known-vulnerable build for your model, the CVE-2019-18370 upload path is closed.
2. Downgrade to a vulnerable build (4C: `2.14.75`–`2.14.92`, or Global `3.0.23` per community reports), then re-run `pwn4c infect`. Note the stock web UI usually rejects downgrade images at file-check, so use the Xiaomi Repair Tool / `mtd write` route (see OpenWrt wiki for the 4C) or UART.
3. Alternatively try a newer exploit primitive for your model/firmware (e.g. the `get_icon` vector used by community patcher tools), or fall back to Path B (TFTP/UART flash).

**Note:** `pwn4c infect` deliberately does not abort on `1629` — it still runs the `netspeed` trigger. On the `--flash` path, success is decided by whether the router requests the firmware and completes the transfer, not by ports 22/23.

### `router rejected archive: code=1630` (payload too large)

```
[!] Infection failed: payload too large: router rejected the <n>-byte archive with code=1630 ...
```

**Cause:** `c_upload` rejected the archive because it exceeded the router's size
limit. With the current XML + script payload (a few KB) this should not happen;
it usually means a build accidentally re-added binaries or a different archive
was uploaded. The CLI also enforces a local 100 KB safety limit.

**Fix:** Rebuild the CLI from current sources and confirm the `payload size=`
log is a few KB. Do not embed BusyBox, dropbear, or the firmware image in the
tarball.

### Stock shell path: `telnet (23) and ssh (22) are both closed`

This only applies when `--flash` is **not** provided. The primary flash path
does not depend on these ports. If the stock shell path fails, check:

1. **Patched firmware** — the upload or command-injection vector is closed
   (China `2.14.502`, some 4A Gigabit builds). Downgrade to a vulnerable build
   or use Path B (TFTP/UART). This is the most common cause.
2. **Wrong admin password** — authentication normally fails earlier with
   `login rejected (code=...)`, but a stale/incorrect saved password can leave
   you triggering against a session that never had permission to upload.
3. **LAN issues** — the host must be on a LAN port (not WAN), on the router's
   subnet (`192.168.31.0/24` by default), with no host firewall blocking
   outbound TCP to the router. Try `ping 192.168.31.1` and open
   `http://192.168.31.1` in a browser.
4. **Trigger not deterministic** — retry `pwn4c infect` once. The `netspeed`
   request occasionally does not execute the injected command.
5. **No `/tmp` space or noexec** — reboot the router to clear `/tmp`, then
   retry. A full tmpfs prevents the archive from being extracted.

To diagnose manually, watch the port check while retrying:

```bash
# Linux/macOS
nc -vz 192.168.31.1 23
nc -vz 192.168.31.1 22
```

### Stock shell path: `SSH connection refused after injection`

```
[+] Command injection successful. SSH enabled.
[!] SSH connection to 192.168.31.1:22 refused.
```

**Cause:** The optional stock-shell path ran, but the stock SSH/telnet daemon
failed to start. The primary `--flash` path does not use these daemons.
Possible reasons: stock dropbear is disabled or missing, `/tmp` is full, or the
init system blocks new services.

**Fix:**
1. Use `--flash` for deployment.
2. Retry `pwn4c infect <ip>` once. The injection is not always deterministic.
3. If you need a debug shell, try `telnet 192.168.31.1`; otherwise use Path B.

### `mtd write failed`

```
[!] mtd write returned exit code 1
```

**Cause:** Flash write error. Possible insufficient space in `/tmp` (the firmware binary is uploaded there before flashing), or a flash hardware issue.

**Fix:**
1. Reboot the router to stock firmware.
2. Clear `/tmp`: `rm -rf /tmp/*`
3. Retry `pwn4c infect`.
4. If persistent, the flash chip may have bad blocks. Use UART to flash directly from U-Boot (see [installation.md](installation.md#b3-flash-via-uart-serial-console)).

### `Drone not discovered after reboot`

```
[*] Waiting for Drone to come online (timeout: 120s)...
[!] Timeout: Drone did not respond.
```

**Cause:** The firmware was written but did not boot successfully, or it booted
with the wrong LAN address (see the JFFS2 section below).

**Fix:**
1. Wait up to 2 minutes. First boot with JFFS2 initialization can be slow; `rcS`
   does not reach `S95pwn4cd` until `mount_root` finishes.
2. Try `ping 192.168.4.1`. If reachable, try `pwn4c discover` again.
3. Try `ping 192.168.1.1` as well — if that answers, the overlay did not
   persist and the drone fell back to the stock OpenWrt LAN address. See
   [`mount_root: failed to sync jffs2 overlay`](#mount_root-failed-to-sync-jffs2-overlay).
4. Connect via UART serial console to observe boot output and identify kernel panics or mount failures.
5. Reflash via UART if the image is corrupted.

### `mount_root: failed to sync jffs2 overlay`

```
user.notice kernel: mount_root: jffs2 not ready yet, using temporary tmpfs overlay
daemon.info mount_root: synchronizing overlay
daemon.err mount_root: failed to sync jffs2 overlay
```

**What happened:** on the very first boot after flashing, `rootfs_data`
(`/dev/mtdblock9`) is blank, so OpenWrt boots on a temporary tmpfs overlay
while it formats JFFS2 in the background. When the format finishes, fstools
copies the tmpfs upper layer into the new JFFS2 overlay
(`cp -a /tmp/root/upper/* /`) and logs the error if that copy returns non-zero.
Anything written during that ~60–90 s window — including everything
`/etc/uci-defaults/99-pwn4c` sets — may therefore be partially or fully lost.

**Symptom after the next reboot:** the drone comes back at the stock
`192.168.1.1`, `pwn4cd` is not running, and `/etc/rc.d/S95pwn4cd` is missing.

**Built-in protection:** the image bakes `/etc/rc.d/S19pwn4c-net` into the
squashfs (not the overlay), and that script re-applies
`/usr/lib/pwn4c/provision.sh` whenever the marker `/etc/pwn4c.initialized` is
missing. So a wiped overlay is repaired before `network` starts, and the drone
returns on `192.168.4.1` without a reflash. It never touches a config that has
the marker, so operator changes are preserved.

**Verify persistence once, after the first flash:**

```bash
ssh root@192.168.4.1
uci get network.lan.ipaddr        # expect 192.168.4.1
ls /etc/rc.d/S95pwn4cd            # expect the symlink
ls /etc/pwn4c.initialized         # expect the marker
reboot
# after ~60 s:
ping 192.168.4.1
pwn4c discover
```

If the marker is gone after a reboot, the overlay migration failed again; the
repair script has re-applied the defaults (check
`logread | grep pwn4c-net`), but the flash may be worn or the overlay
partition may be too small. Re-flash with `sysupgrade -n` to recreate
`rootfs_data` from scratch.


---

## `harvest` Finds No Handshake

### Symptom

```
[*] Listening on channel 6 for up to 180s...
[!] No handshake captured.
```

or the unit is reported but skipped:

```
[!] Skipping AA:BB:CC:DD:EE:FF / 12:22:33:44:55:66: ESSID unknown (no beacon captured for AA:BB:CC:DD:EE:FF)
```

### Causes and fixes

**1. The AP is not on the selected channel.** A single radio hears one channel
at a time, so a deauth or a client re-association happening on channel 1 is
invisible while the drone sits on 6. Confirm with `pwn4c networks` and pass the
reported channel with `-c`.

**2. Nobody re-associated.** `harvest` only listens; it does not kick anyone.
Add `--deauth` (broadcast) or `--deauth --client <MAC>` to force a fresh 4-way
handshake, then keep `--timeout` long enough for the client to come back.

**3. The network uses PMF or WPA3-SAE.** 802.11w protects deauth/disassoc with a
MIC, so the kick is ignored, and WPA3-SAE has no classic 4-way PSK handshake to
harvest at all. `harvest` cannot produce a hashcat 22000 line for SAE; only a
WPA2-PSK network (optionally with PMF, if a client roams naturally) yields one.

**4. The AP never sends a PMKID.** PMKID harvesting depends on the AP including
the RSN PMKID KDE in M1. Many do; some do not. Without a client there is then
nothing to capture — wait for a natural roaming event or use a client-side kick.

**5. The ESSID was never learned.** A hashcat 22000 line needs the ESSID. The
daemon learns it from any beacon or probe response captured while harvesting,
so a beacon interval or two on the AP's channel is usually enough — but a hidden
SSID stays unknown until a client reveals it.

**6. The `-b` filter hides the unit.** `-b` filters host-side; if the handshake
belongs to another BSSID on the same channel, drop the flag or target the right
AP.

### Verification

```bash
# Is the radio actually on the AP's channel?
pwn4c status

# Which BSSIDs and channels are visible?
pwn4c networks

# Force a re-handshake and watch the units appear
pwn4c harvest -b AA:BB:CC:DD:EE:FF -c 6 --deauth --timeout 60 -o hs.hc22000
```

---

## `csa` Does Not Move Clients

### Symptom

The injection reports accepted frames, but no client shows up on the target
channel and the network keeps working as if nothing happened.

### Causes and fixes

**1. The beacon has no SSID.** In beacon mode the frame must look like the AP's
own beacon. Without `-s` the SSID element is empty and clients discard the
frame. Pass the real SSID (take it from `pwn4c networks`).

**2. The frames went out on the wrong channel.** CSA is injected on the channel
the AP is currently using, not the target one. Pass `-c` explicitly, or let the
drone's current monitor channel be used (the default when monitor mode is
already active).

**3. The real AP keeps beaconing.** A client that obeys the CSA still hears its
AP on the old channel, so it returns. CSA alone is a herd step, not a takeover:
it is useful right before an evil twin answers on the new channel, or to prove
that a client is CSA-hardened when it refuses to move.

**4. Broadcast action frames are ignored.** With `--mode action`, pass
`--client <MAC>` to unicast the announcement; most stacks drop the broadcast
form.

**5. The client is not associated to that BSSID.** CSA only affects clients of
the impersonated AP. Confirm the BSSID from `pwn4c networks`.

### Verification

```bash
# Watch the target channel while the announcement runs
pwn4c csa -b AA:BB:CC:DD:EE:FF -s lab-net -c 6 --to 11 -n 20 --follow
```

`--follow` moves the radio to the new channel and keeps monitoring, so a client
that obeyed appears in the capture immediately.

---

## `clients` Reports No Stations

### Symptom

`pwn4c clients` finishes its listen window and prints `[-] No stations heard.`

### Causes and fixes

**1. The drone is listening on an empty channel.** Probes and data frames only
exist where clients are. Confirm the AP channel with `pwn4c networks` and pass
`-c`, or use `pwn4c hop` to sweep while you watch.

**2. The listen window is too short.** Phones probe in bursts, and an idle
network may go minutes without a data frame. Try `--seconds 60`, or `--watch`
to keep the table refreshing.

### Monitor stops while the CLI is still running

The daemon idle timer (`pwn4cd --idle-timeout`) closes the control connection when the host sends no command for N seconds. Frames on UDP port 5555 do not keep that timer alive. A capture that should outlive a quiet control socket has to be started with both persistence and a TTL (`pwn4c monitor --persist --seconds N`, or `START_MONITOR` with `persist: true` and `ttl_sec` > 0). `--persist` alone still survives a dropped TCP connection; it does not survive the idle timer. The default firmware start does not pass `--idle-timeout`, so this timer is off unless you set it.

**3. A BSSID frame filter is still installed.** `pwn4c clients` clears it, but a
daemon left in a filtered state by another tool keeps dropping everything else.
Start a fresh monitor session without `--filter-bssid` (`pwn4c monitor -c 6`) to
reset the kernel filter.

**4. Every station is associated to a different AP than the one you filtered
on.** `--bssid` keeps only stations seen with that exact BSSID; a client that is
probing has no BSSID at all, so it disappears. Drop the filter.

**5. The table was cleared.** `START_MONITOR` resets the inventory. If you
started a new monitor session, the previous stations are gone by design — the
table only survives `STOP_MONITOR`.

### Verification

```bash
# Inventory everything on the AP's channel, refreshing every two seconds
pwn4c clients -c 6 --watch

# Just the stations that are actually associated
pwn4c clients -c 6 -s 30 --assoc-only

# Machine-readable, one object per station
pwn4c clients -c 6 -s 30 --json
```

`RSSI` shows `n/a` when the radiotap header carries no antenna-signal field
(`has_rssi:false` in JSON). That is a property of the capture, not a failure.

---

## A Flood Has No Visible Effect

### Symptom

`pwn4c beacon-flood` or `pwn4c auth-flood` reports frames on air, but a scan on
another device looks unchanged and the target AP keeps working.

### Causes and fixes

**1. The frames went out on the wrong channel.** Injection happens on whatever
channel the radio is tuned to. `-c` must be the channel of the target AP (for
`auth-flood`) or any busy channel (for `beacon-flood`). Check with
`pwn4c status`.

**2. You are watching from the device being flooded.** A phone that is already
associated does not rescan just because new beacons appear, and its UI keeps
showing the connected network. Scan from a second device, or use
`pwn4c networks` from another drone.

**3. The drone's own AP is gone.** This router has one radio: monitor mode takes
it down, so the network the drone was serving disappears while the flood runs.
That is expected, not a failure.

**4. The driver is dropping frames.** `pwn4c status` reports `inject_frames` and
`inject_dropped`. A climbing drop counter means the queue is overflowing —
raise `--interval` or lower `--count` per run.

**5. The AP rate-limits authentication.** Modern APs (and most WIDS) cap the
number of half-open authentication entries, so an auth flood saturates at that
cap instead of taking the AP down. That is the correct, intended behaviour of
the defence; the flood is still the way to measure where the cap is.

**6. The PHY rate is wrong for the environment.** Management frames normally go
out at 1 Mbps CCK. In a noisy band or on a long link, `--rate 6` (OFDM) is
sometimes received more reliably.

### Verification

```bash
# Are frames actually leaving the radio?
pwn4c status | grep -i inject

# 500 beacons on the AP's channel, then scan from another device
pwn4c beacon-flood -c 6 -n 500

# Auth flood one AP and watch its client table behaviour
pwn4c auth-flood -b AA:BB:CC:DD:EE:FF -c 6 -n 500
```

---

## The Evil Twin Does Not Come Up (or Nobody Joins It)

### Symptom

`pwn4c eviltwin` fails with `[!] failed to start the twin: ...`, or the twin
runs but `GET_ROGUE_AP` keeps reporting `"clients": 0` and no handshake is
ever captured.

### Causes and fixes

**1. hostapd died during setup.** The single radio is running one phy for two
roles: the monitor capture and the twin's AP. mac80211 usually allows the
combination, but mt7603 is not guaranteed to on every firmware build. The
error message says so explicitly; confirm with the log:

```bash
cat /tmp/pwn4c-hostapd.log
```

A twin that cannot coexist with the monitor is a firmware-level limit, not a
CLI bug — run it with `--no-monitor` (no capture, no `--kick`, handshakes are
then lost with the session) or on a build with a newer mt76.

**2. The monitor is on a different channel than the twin.** The daemon refuses
to start a twin whose channel differs from the active capture's, because
hostapd would silently drag the whole phy — the capture with it — onto the
twin's channel. The error names both channels:

> monitor is on channel 6; switch it to 11 before starting the twin

Pass the same `-c` you want the monitor on, or switch first.

**3. Nothing forces a client to the twin.** A client that is happily
associated to the real AP does not rescan just because a copy appeared. Use
`--kick`: a short broadcast deauth burst from the real BSSID drops its
stations, they rescan, and the twin — same SSID, same BSSID, often the
strongest signal — wins the reassociation. Without the kick only a client
that connects on its own produces anything.

**4. An open twin can never produce a handshake.** Without a passphrase there
is no 4-way handshake to capture; the command says so in its hints. Give the
twin the real network's security (`--passphrase`, 8-63 chars) if the goal is
hashcat 22000 output.

**5. dnsmasq did not start.** The twin still comes up and handshakes are
unaffected, but clients get no DHCP lease, so a phone that joins may show
"no internet" and drop off again before you see it. Check
`"dnsmasq": false` in `GET_ROGUE_AP` and `/tmp/pwn4c-dnsmasq.log`; the usual
cause is a second dnsmasq instance that failed to bind. Clients with a static
address can still join.

**6. A BSSID filter from an earlier `listen` is still installed.** Like
`harvest` and `clients`, `eviltwin` clears it at start — but if you started a
capture session yourself and then run the twin manually, the filter would
hide exactly the frames the twin needs. A fresh `pwn4c monitor` run without
`--filter-bssid` clears it; or just stop and restart the monitor session:

```bash
pwn4c monitor -c 6 --seconds 2 -o /dev/null   # filter-less session clears the BPF filter
```

**7. Wrong identity copy.** The twin's SSID, BSSID and channel must match the
real AP. Some clients validate the BSSID they reconnect to; a mismatched pair
is ignored. Confirm all three with `pwn4c networks` before starting.

### Verification

```bash
# Run the twin and watch it catch clients; every unit is written to -o
pwn4c eviltwin -b AA:BB:CC:DD:EE:FF -s lab-net -c 6 --passphrase '12345678' --kick --duration 120 -o eviltwin.hc22000

# On the drone itself
iw dev pwn4c-ap station dump   # who associated to the twin
cat /tmp/pwn4c-hostapd.log     # why hostapd refused, if it did
cat /tmp/pwn4c-dnsmasq.log     # why DHCP is silent, if it is
```

---

## Dropped Frames on High-Traffic Channels

### Symptom

High drop rate during capture:

```
[*] Received 8,412 frames in 60.0s (avg 140.2 fps)
[*] Dropped: 1,247 frames (12.91%)
```

Or `BUFFER_OVERFLOW` events on the control channel.

### Fixes

**1. Increase Host UDP socket buffer**

The default OS UDP receive buffer is often too small for burst traffic.

```bash
# Linux: check current values
sysctl net.core.rmem_default
sysctl net.core.rmem_max

# Increase to 4 MB
sudo sysctl -w net.core.rmem_default=4194304
sudo sysctl -w net.core.rmem_max=4194304

# Persist across reboots
echo "net.core.rmem_default=4194304" | sudo tee -a /etc/sysctl.conf
echo "net.core.rmem_max=4194304" | sudo tee -a /etc/sysctl.conf
```

```powershell
# Windows: increase via registry
# HKLM\SYSTEM\CurrentControlSet\Services\AFD\Parameters
# Add DWORD: DefaultReceiveWindow = 4194304
# Requires reboot.
```

**2. Avoid dense channels**

Use `pwn4c scan` to survey channel utilization before committing to a capture channel. Channels 1, 6, and 11 are typically the busiest in urban environments.

**3. Ethernet bandwidth limits**

At 100 Mbps (the Mi Router 4C's Ethernet speed), theoretical max throughput is ~11.9 MB/s.

| Frame Rate | Avg Frame Size | Bandwidth | Status |
|------------|----------------|-----------|--------|
| 500 fps | 200 bytes | 0.8 Mbps | Fine |
| 2,000 fps | 500 bytes | 8.0 Mbps | Fine |
| 5,000 fps | 1,000 bytes | 40 Mbps | Moderate |
| 10,000 fps | 1,000 bytes | 80 Mbps | Near saturation |

Exceeding ~80 Mbps causes Ethernet-layer drops. This is rare under normal monitoring conditions.

**4. Drone CPU bottleneck**

```bash
ssh root@192.168.4.1 "top -bn1 | head -5"
```

If `pwn4cd` exceeds 90% CPU, the frame rate exceeds daemon processing capacity. This is unlikely under typical conditions.

---

## Firmware Recovery

### Scenario A: Drone boots but `pwn4cd` is broken

SSH in and inspect:

```bash
ssh root@192.168.4.1
logread | grep pwn4cd
dmesg | grep -i error
/etc/init.d/pwn4cd stop
/etc/init.d/pwn4cd start
```

Reflash via `sysupgrade` (preserves config):

```bash
scp pwn4c-firmware-mi4c.bin root@192.168.4.1:/tmp/
ssh root@192.168.4.1 "sysupgrade /tmp/pwn4c-firmware-mi4c.bin"
```

Reset all configuration:

```bash
ssh root@192.168.4.1 "sysupgrade -n /tmp/pwn4c-firmware-mi4c.bin"
```

### Scenario B: Drone boots but network is unreachable

Connect via UART serial console (see [hardware.md](hardware.md#uart-serial-console)):

```bash
screen /dev/ttyUSB0 115200
```

Log in as `root`, then fix networking:

```bash
uci show network
uci set network.lan.ipaddr='192.168.4.1'
uci commit network
/etc/init.d/network restart
ip link show eth0   # verify "state UP"
```

### Scenario C: Drone does not boot (bricked)

1. Enter U-Boot recovery mode:
   - Power off.
   - Hold RESET.
   - Power on while holding RESET.
   - Wait for rapid amber LED (~10 seconds).
   - Release RESET.

2. Flash via TFTP (see [installation.md](installation.md#b2-flash-via-tftp-stock-recovery-mode)).

3. If U-Boot recovery fails, use UART:
   - Connect USB-UART adapter.
   - Interrupt U-Boot by pressing a key within 1 second of power-on.
   - Flash from the U-Boot command line (see [installation.md](installation.md#b3-flash-via-uart-serial-console)).

### Scenario D: Factory partition corrupted

If Wi-Fi calibration is lost (no beacons received, wildly inaccurate RSSI):

```bash
ssh root@192.168.4.1 "hexdump -C /dev/mtd2 | head -5"
```

If all `0xFF`, the partition is erased.

**Restore from backup** (if available):

```bash
scp factory_backup.bin root@192.168.4.1:/tmp/
ssh root@192.168.4.1 "mtd write /tmp/factory_backup.bin factory"
ssh root@192.168.4.1 "reboot"
```

If no backup exists, calibration data is unrecoverable. The radio will operate with default (uncalibrated) parameters.

**Prevention:** Back up the factory partition before first flash:

```bash
# On the Drone
dd if=/dev/mtd2 of=/tmp/factory_backup.bin
scp root@192.168.4.1:/tmp/factory_backup.bin ./
```

---

## Control Channel Connection Refused

### Symptom

```
[*] Connecting to 192.168.4.1:4444...
[!] Connection refused.
```

### Causes

1. **Another client is connected.** `pwn4cd` accepts only one TCP connection. Check:

```bash
# Linux
ss -tnp | grep 4444

# macOS
lsof -i :4444

# Windows
netstat -an | findstr 4444
```

Kill the other client or wait for it to disconnect.

2. **`pwn4cd` is not running.** See [pwn4cd not running](#5-pwn4cd-not-running) above.

---

## Frame Stream Not Received

### Symptom

`START_MONITOR` succeeds but no frames arrive.

**1. Firewall blocking UDP 5555**

```bash
# Linux
sudo iptables -A INPUT -p udp --dport 5555 -j ACCEPT
```

```powershell
# Windows
New-NetFirewallRule -DisplayName "Pwn4C Stream" -Direction Inbound -Protocol UDP -LocalPort 5555 -Action Allow
```

**2. Wrong stream target IP**

The Drone derives the Host's IP from the TCP connection's peer address. Check:

```bash
pwn4c status
# Look for "stream_target"
```

Ensure the reported address matches an IP the Host is listening on.

**3. Empty channel**

If monitoring a genuinely empty channel (e.g., channel 13 in a sparse environment), zero frames is correct. Switch to a busier channel (1, 6, or 11).

---

## Wi-Fi Station Mode Issues

### `pwn4c connect` reports `Authentication failed`

The access point used the WPA 4-way handshake and rejected the key
(`MIC_FAILURE` / `WRONG_KEY` in `logread`). The station profile stays
configured; correct it with:

```bash
pwn4c connect "MyNetwork" 's3cret-pass' --encryption psk2
pwn4c wifi-status
```

- **Security mode** — `--encryption psk2` for WPA2-Personal, `sae` for
  WPA3-only, `sae-mixed` for WPA2/WPA3 transition mode. The default is psk2.
- **Special characters** — the daemon derives the 64-hex WPA PSK locally
  (PBKDF2-HMAC-SHA1) for psk/psk2, so `#`, `$`, `"`, `'`, `\` and `<>&` no
  longer pass through the UCI/supplicant config parser. A 64-hex PSK can also
  be supplied directly.
- **Cleared ignore list** — each `connect` restarts the supplicant, so a
  corrected password is retried immediately instead of waiting out
  wpa_supplicant's 600-second BSSID blacklist.

### Inspecting the station supplicant

OpenWrt 23.05 runs `wpa_supplicant` with a single **global** control socket
(`/var/run/wpa_supplicant/global`) and creates no per-interface socket, so
`wpa_cli -i phy0-sta0 ...` fails with `Failed to connect to non-global
ctrl_ifname: phy0-sta0`. Prefix the request with `IFNAME=` on the global socket
instead:

```bash
ssh root@192.168.4.1 \
  "wpa_cli -g /var/run/wpa_supplicant/global IFNAME=phy0-sta0 status"
ssh root@192.168.4.1 \
  "wpa_cli -g /var/run/wpa_supplicant/global IFNAME=phy0-sta0 list_networks"
ssh root@192.168.4.1 "ubus call wpa_supplicant phy_status '{\"phy\":\"phy0\"}'"
```

`wpa_state=COMPLETED` means the 4-way handshake succeeded. A network flagged
`[TEMP-DISABLED]` means the supplicant gave up — it is set both for a rejected
key (`reason=WRONG_KEY`) and for ordinary association failures
(`reason=CONN_FAILED`), so it is not proof of a bad password. The daemon reads
the `reason=` field from `logread` and reports `auth_failed` only for
`WRONG_KEY`; anything else becomes `connect_failed` with `error_detail`.
`WIFI_STATUS` reads the same sources (falling back to ubus, then `iw`) and only
reports `connected` after `COMPLETED` plus a DHCP lease.

### `pwn4c connect` joins but no IP is assigned

The CLI now waits for both the 4-way handshake and a DHCP lease. If it
reports `Joined the access point, but no DHCP lease was assigned`, the key is
correct and the upstream DHCP server is the problem:

```bash
ssh root@192.168.4.1 "ifstatus wan; ip -4 addr show dev phy0-sta0"
ssh root@192.168.4.1 "logread | grep -i dhcp"
```

The daemon waits for `phy0-sta0` to exist before running `ifup wan`, then
retries the logical interface once if no address appears.

### `pwn4c connect` joins but the host on the LAN has no internet

Check `pwn4c wifi-status`: it prints `LAN sharing: enabled` when the NAT table
is installed. If it says disabled, either `--no-share` was used or the image
predates v1.4.0 (no `nft`, so nothing can masquerade).

The drone routes out on its own but `192.168.4.0/24` is unroutable upstream:
the upstream router has no route back, so replies to forwarded packets are
dropped. The image ships without `firewall4`, so sharing is a single nftables
table rather than a firewall zone:

```bash
# The optional argument is the station netdev (phy0-sta0 on 23.05, wlan0 on older images)
ssh root@192.168.4.1 "/usr/lib/pwn4c/share.sh on phy0-sta0; /usr/lib/pwn4c/share.sh status"
ssh root@192.168.4.1 "nft list table ip pwn4c_share; sysctl net.ipv4.ip_forward"
```

If `nft` is missing, the firmware is older than v1.4.0 and must be reflashed.
If the table exists but the host still stalls, check the host's own gateway and
DNS: it must use `192.168.4.1` as both, and the drone's `dnsmasq` forwards to
whatever DNS the upstream DHCP lease provided.

Sharing is not restored across a reboot: `pwn4c-radio` returns the radio to the
boot-safe DOWN state on every boot, so the station link and the NAT table both
have to be recreated with `pwn4c connect`.

### `pwn4c connect` still cannot associate

1. **Hidden network** — supported: pass the SSID normally; the profile sets
   `scan_ssid=1` implicitly through OpenWrt. If the AP filters by MAC, spoof an
   accepted address or use the Ethernet path instead.
2. **Signal / wrong BSSID** — run `pwn4c networks` and compare signal levels;
   pin the strongest AP explicitly with `--bssid`.
3. **Passphrase length** — 8-63 characters (or a 64-hex PSK). Shorter keys are
   rejected by the CLI before anything is sent.
4. **Daemon log** — the station shell script is quiet by design (it embeds the
   key), but failures are logged as `WIFI_CONNECT: ...` and `cmd: timeout ...`:
   `ssh root@192.168.4.1 "logread | grep -E 'sta|pwn4cd'"`.

### Monitor mode refused after joining a network

The radio is single-band: station mode and monitor mode are mutually
exclusive. Leave the upstream network first (`pwn4c wifi-disconnect`), then
start the capture.

### SSH/CLI connection resets right after `pwn4c monitor`

This is expected if the SSH session itself rides the drone's Wi-Fi (either
the drone's own AP or the upstream station link): monitor mode tears the
wireless stack down and the radio cannot keep a Wi-Fi link up while capturing.
It is not a reboot. Use the direct Ethernet cable for the control channel
(`192.168.4.0/24`), which is unaffected by `wifi down`/`wifi up`.

A *daemon* restart during `pwn4c connect` or `wifi-disconnect` was a separate
bug: the init script registered a procd reload trigger on `network`, and those
commands intentionally edit `/etc/config/network`. The trigger has been
removed. Verify with:

```bash
ssh root@192.168.4.1 "logread | grep -E 'pwn4cd|procd' | tail -20"
# uptime must not reset after pwn4c connect / monitor
pwn4c status
```

### `deauth` reboots the drone (MT7628 mt76 injection crash)

Symptom: the drone survives `monitor` and `listen`, but the first `deauth`
burst drops the control connection and the board comes back with
`uptime` near zero. `/root/pwn4c-trace.log` ends at the injection line with
no `exit-monitor`:

```
[... ] enter-monitor saved=1 daemon=1
[... ] monitor-active
[... ] [inject] frames=10 interval_ms=10 queued=10 sent=0 failed=0
```

This is a kernel bug in the stock 23.05.5 `mt7603` driver, not in the
daemon. `mt7603` publishes a private "global station" WCID and never calls
`mt76_wcid_init()` on it. Frames injected through a monitor vif have neither
a station nor a vif, so `mt7603_tx()` hands that WCID to `mt76_tx()`, which
queues the skb on a zeroed `sk_buff_head`; `__skb_queue_tail()` then
dereferences a NULL `prev` and the MIPS core panics (`BadVA : 00000000`,
`epc : mt76_tx+0xa4`), the watchdog reboots the board, and `logread` loses
everything because it only lives in RAM.

Any single injected frame is enough — lowering `count` does not avoid it,
and `NL80211_CMD_FRAME` takes the same path.

The image now ships fixed kernel modules built by
`firmware/build-mt76-kmod.sh`:

- `0010-mt7603-init-global-station-wcid.patch` — backport of upstream
  `c50f17ec046e ("wifi: mt76: mt7603: initialize global station WCID")`,
  which calls `mt76_wcid_init()` before publishing the WCID.
- `0011-mt76-tx-guard-uninitialised-wcid-queue.patch` — `mt76_tx()` sets up
  `tx_pending`/`tx_list` if it is ever handed another uninitialised WCID,
  instead of panicking.

Verify the patched build is installed (release `-2`, not `-1`):

```bash
ssh root@192.168.4.1 "opkg list-installed | grep -E 'kmod-mt76-core|kmod-mt7603'"
# kmod-mt7603 - 5.15.167+2024-04-03-1e336a85-2
# kmod-mt76-core - 5.15.167+2024-04-03-1e336a85-2
```

Then retest; `uptime` must keep counting and the trace must show
`exit-monitor` after `[inject]`:

```bash
pwn4c monitor
pwn4c deauth --bssid <AP_BSSID> --client <CLIENT_MAC> --count 10
pwn4c status
ssh root@192.168.4.1 "tail -5 /root/pwn4c-trace.log; uptime"
```

Rebuild the modules after changing the patches:

```bash
cd firmware
./build-mt76-kmod.sh      # writes prebuilt/*.ipk + checksums.sha256
./build.sh                # bakes them into the sysupgrade image
```

`build.sh` fails its manifest assertion if the stock `-1` package would end
up in the image, so a firmware without the fix cannot be shipped silently.

### `pwn4c upgrade` fails at verification

- `UPGRADE_DOWNLOAD_FAILED` — the drone could not fetch the image from the
  host. Check the Windows firewall rule for the TCP port printed by the CLI
  (same requirement as `infect`).
- `UPGRADE_VERIFY_FAILED` — the downloaded image did not match the expected
  size or SHA-256. Nothing was flashed; re-run the command. Do **not** power
  the router off during a verified flash — wait for the reboot.

---

## SSH Issues

### `Connection refused` on port 22

Dropbear may not have started. Via UART:

```bash
/etc/init.d/dropbear start
```

### `Host key verification failed`

After reflashing, the Drone generates new host keys. Remove the stale entry:

```bash
ssh-keygen -R 192.168.4.1
```

### SSH works but `pwn4c` commands fail

SSH and `pwn4cd` are independent services. SSH confirms network connectivity but not daemon health. Check via SSH:

```bash
ssh root@192.168.4.1 "ps | grep pwn4cd"
ssh root@192.168.4.1 "logread | grep pwn4cd"
```

---

## SSH Credential Policy and Non-Interactive Access

### Default State

The Pwn4C drone ships with **no root password and no authorized keys**. This
matches the OpenWrt first-boot default: telnet is available on port 23 until a
password is set.

| Condition | Telnet (23) | SSH (22) |
|-----------|------------|----------|
| No password, no authorized_keys | Open | Refused — nothing to authenticate against (set a password or key first) |
| Password set, no authorized_keys | Closed | Password auth |
| No password, authorized_keys present | Closed | Key auth |
| Password + authorized_keys | Closed | Key auth (password also works) |

> [!CAUTION]
> Deploy a drone without credentials only on air-gapped or physically controlled
> networks. On any shared network, set a password or install an authorized key
> **before** operational use.

### Setting Up Non-Interactive SSH for Automation

The host CLI (`pwn4c`) uses SSH for the `infect`→flash sequence. For
non-interactive (passwordless) access:

```bash
# Generate a deployment key pair (one-time):
ssh-keygen -t ed25519 -f ~/.ssh/pwn4c_deploy -N "" -C "pwn4c-deploy"

# Push the public key over the initial passwordless session:
ssh-copy-id -i ~/.ssh/pwn4c_deploy.pub -o StrictHostKeyChecking=no \
    root@192.168.4.1

# Verify:
ssh -i ~/.ssh/pwn4c_deploy -o StrictHostKeyChecking=no root@192.168.4.1 "id"
```

The key persists across `sysupgrade` because `/etc/dropbear/authorized_keys`
is listed in `/etc/sysupgrade.conf`.

### Changing the Root Password

```bash
ssh root@192.168.4.1 "passwd root"
# Enter new password twice.
# Once set, telnet is disabled (OpenWrt default behaviour).
```

To revert to no-password (re-enable telnet for recovery):

```bash
ssh root@192.168.4.1 "passwd -d root"
```

---

## Quick Reference

| Issue | Command | Expected |
|-------|---------|----------|
| Link status | `ip link show eth0` | `state UP` |
| IP config | `ip addr show eth0` | `192.168.4.x/24` |
| Drone reachable | `ping 192.168.4.1` | Reply |
| Daemon running | `ssh root@192.168.4.1 "ps \| grep pwn4cd"` | Process listed |
| Daemon logs | `ssh root@192.168.4.1 "logread \| grep pwn4cd"` | Check for errors |
| TCP port open | `nc -zv 192.168.4.1 4444` | Connection succeeded |
| UDP buffer size | `sysctl net.core.rmem_default` | >= 4194304 |
| Broadcast route | `ip route get 255.255.255.255` | Exits via `eth0` |
| Firewall rules | `sudo iptables -L -n` | No DROP on 4440/4444/5555 |
| Flash partitions | `ssh root@192.168.4.1 "cat /proc/mtd"` | All partitions present |
| System resources | `ssh root@192.168.4.1 "free -m; df -h"` | Sufficient RAM and flash |
