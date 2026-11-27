package console

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (s *shellState) doStatus() {
	st, err := s.client.GetStatus(context.Background())
	if err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	fmt.Println("\n================ DRONE TELEMETRY ================")
	fmt.Printf(" Drone ID         : %s\n", st.DroneID)
	fmt.Printf(" Firmware         : %s\n", st.FirmwareVersion)
	fmt.Printf(" State            : %s\n", st.State)
	fmt.Printf(" Monitor Active   : %t\n", st.MonitorActive)
	fmt.Printf(" Current Channel  : %d\n", st.Channel)
	fmt.Printf(" Uptime           : %s\n",
		(time.Duration(st.UptimeSeconds) * time.Second).Round(time.Second))
	fmt.Printf(" Free RAM         : %d MB\n", st.FreeRAMBytes/(1024*1024))
	fmt.Printf(" RX / Stream      : %d / %d\n", st.RxFrames, st.TxFrames)
	if st.InjectFrames != nil {
		fmt.Printf(" Injected Frames  : %d\n", *st.InjectFrames)
	}
	fmt.Println("=================================================")
}

func (s *shellState) doNetworks() {
	fmt.Println("[*] Surveying networks (the drone sweeps channels 1-13)...")
	nets, err := s.client.ScanNetworks(context.Background(), 4000)
	if err != nil {
		fmt.Printf("[!] Scan failed: %v\n", err)
		return
	}
	s.nets = nets
	if len(nets) == 0 {
		fmt.Println("[-] Nothing heard. Try again or move the antenna.")
		return
	}
	s.ops.PrintNetworkTable(nets)
	fmt.Println("    Pick one with: use <# or SSID>")
}

func (s *shellState) doUse(arg string) {
	if len(s.nets) == 0 {
		fmt.Println("[!] Run 'networks' first to build the survey list.")
		return
	}
	if arg == "" {
		fmt.Print("[*] Network # or SSID (empty = cancel): ")
		typed, err := s.readLine()
		if err != nil {
			return
		}
		arg = strings.TrimSpace(typed)
		if arg == "" {
			return
		}
	}

	var pick *shellNet
	if idx, err := strconv.Atoi(arg); err == nil && idx >= 1 && idx <= len(s.nets) {
		n := s.nets[idx-1]
		pick = &shellNet{ssid: n.SSID, bssid: n.BSSID, channel: n.Channel, hidden: n.Hidden}
	} else {
		for i := range s.nets {
			if strings.EqualFold(s.nets[i].SSID, arg) || strings.EqualFold(s.nets[i].BSSID, arg) {
				n := s.nets[i]
				pick = &shellNet{ssid: n.SSID, bssid: n.BSSID, channel: n.Channel, hidden: n.Hidden}
				break
			}
		}
	}

	if pick == nil {
		fmt.Printf("[!] '%s' is not in the last survey — run 'networks' again.\n", arg)
		return
	}
	s.selected = pick
	label := pick.ssid
	if pick.hidden || label == "" {
		label = fmt.Sprintf("<hidden network, BSSID %s>", pick.bssid)
	}
	fmt.Printf("[+] Selected: %s (BSSID %s, channel %d)\n", label, pick.bssid, pick.channel)
	fmt.Println("    Available actions: connect · listen · deauth · harvest")
}
func (s *shellState) doStop() {
	st, err := s.client.GetStatus(context.Background())
	if err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	if !st.MonitorActive {
		fmt.Println("[-] Monitor mode is not active.")
		return
	}
	_ = s.client.StopHop(context.Background())
	if err := s.client.StopMonitor(context.Background()); err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	fmt.Println("[+] Monitor mode stopped; radio restored.")
}

func (s *shellState) doHop(arg string) {
	channels := []int{1, 6, 11}
	if arg != "" {
		parsed, err := s.ops.ParseChannelList(arg)
		if err != nil {
			fmt.Printf("[!] %v\n", err)
			return
		}
		channels = parsed
	}
	st, err := s.client.GetStatus(context.Background())
	if err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	if !st.MonitorActive {
		if err := s.client.StartMonitor(context.Background(), channels[0]); err != nil {
			fmt.Printf("[!] Failed to start monitor: %v\n", err)
			return
		}
	}
	if err := s.client.StartHop(context.Background(), channels, 250); err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	fmt.Printf("[+] Hopping across %v (250ms dwell). 'stop' ends it.\n", channels)
}

func (s *shellState) doPower(arg string) {
	if arg == "" {
		fmt.Print("[*] TX power in dBm (1-20, empty = cancel): ")
		v, err := s.readLine()
		if err != nil {
			return
		}
		arg = strings.TrimSpace(v)
		if arg == "" {
			return
		}
	}
	dbm, err := strconv.Atoi(arg)
	if err != nil || dbm < 1 || dbm > 20 {
		fmt.Println("[!] Power must be 1-20.")
		return
	}
	if err := s.client.SetTxPower(context.Background(), dbm); err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	fmt.Printf("[+] TX power set to %d dBm.\n", dbm)
}

func (s *shellState) doReboot() {
	if !s.askYN("[*] Reboot the drone now?", false) {
		return
	}
	if err := s.client.Reboot(context.Background()); err != nil {
		fmt.Printf("[!] %v\n", err)
		return
	}
	fmt.Println("[+] Rebooting. Re-run 'pwn4c shell' once the drone is back (~60s).")
}
