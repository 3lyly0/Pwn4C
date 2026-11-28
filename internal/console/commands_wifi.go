package console

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

func (s *shellState) doConnect() {
	ssid := ""
	if s.selected != nil {
		ssid = s.selected.ssid
	}
	fmt.Print("[*] SSID to join (empty = selected network): ")
	typed, err := s.readLine()
	if err != nil {
		return
	}
	typed = strings.TrimSpace(typed)
	if typed != "" {
		ssid = typed
	}
	if ssid == "" {
		fmt.Println("[!] No SSID — run 'networks' + 'use' first, or type a name.")
		return
	}
	hidden := s.selected != nil && (s.selected.hidden || s.selected.ssid == "") && typed == ""

	fmt.Print("[*] Password (hidden input; empty = open network): ")
	password, err := s.readPassword()
	if err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}

	if hidden {
		fmt.Printf("[*] '%s' is not visible in the air — the drone will scan for it by name.\n", ssid)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	op, err := s.client.WifiConnect(ctx, ssid, password, "", "", true)
	if err != nil {
		fmt.Printf("[!] Connect failed: %v\n", err)
		return
	}
	if err := s.client.WaitWifiConnect(ctx, op.OpID, func(p drone.WifiConnectProgress) {
		fmt.Printf("[*] %s (%d%%)\n", p.State, p.ProgressPct)
	}); err != nil {
		fmt.Printf("[!] Connect failed: %v\n", err)
		return
	}

	fmt.Println("[*] Waiting for association (up to 45s)...")
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.client.WifiStatus(context.Background())
		if err == nil && st.Connected {
			fmt.Printf("[+] Joined '%s' — IP: %s (channel %d)\n", st.SSID, st.IP, st.Channel)
			if st.Sharing {
				fmt.Println("[+] LAN sharing active: hosts on 192.168.4.0/24 have internet via the drone.")
			}
			return
		}
		time.Sleep(2 * time.Second)
	}
	fmt.Println("[!] Association timed out. Check the password and retry; 'wifi' shows the current state.")
}

func (s *shellState) doWifiStatus() {
	st, err := s.client.WifiStatus(context.Background())
	if err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	if !st.Connected {
		fmt.Println("[-] Not associated with any network.")
		return
	}
	fmt.Printf("[+] Upstream: %s (BSSID %s, ch%d, IP %s)\n", st.SSID, st.BSSID, st.Channel, st.IP)
	if st.Sharing {
		fmt.Println("[+] LAN sharing: enabled (192.168.4.0/24 NATed through the upstream link)")
	} else {
		fmt.Println("[-] LAN sharing: disabled (hosts on 192.168.4.0/24 cannot route out)")
	}
}

func (s *shellState) doLeave() {
	if err := s.client.WifiDisconnect(context.Background()); err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	fmt.Println("[+] Left the network; radio is back to idle (DOWN).")
}
