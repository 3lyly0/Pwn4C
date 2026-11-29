package console

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/3lyly0/Pwn4C/internal/config"
	"github.com/3lyly0/Pwn4C/internal/drone"
	"github.com/3lyly0/Pwn4C/internal/updater"
)

const shellMenu = `
  1) status       drone telemetry
  2) networks     survey nearby networks
  3) use          select a network from the last survey (# or SSID)
  4) connect      join the selected network (asks password; hidden OK)
  5) wifi         show the drone's upstream link
  6) leave        disconnect the drone from the upstream network
  7) listen       capture the selected network into a PCAP (Ctrl+C stops)
  8) deauth       deauth the selected network, then capture automatically
  9) harvest      capture a crackable handshake/PMKID, write a hashcat file
 10) clients      inventory stations (associated clients + PNL probes)
 11) flood        beacon or authentication flood (asks which)
 12) eviltwin     twin the selected network, harvest the clients it catches
 13) stop         stop monitor mode / hopping
 14) hop          hop across channels (default 1,6,11)
 15) power        set TX power (1-20 dBm)
 16) reboot       reboot the drone
 17) jobs         list background jobs
 18) attach       follow a job log (Ctrl+C detaches)
 19) kill         cancel a background job
 20) profile      save, load, list, or delete a target profile
     upgrade      flash image: upgrade <path> [--sig <hex>] [--dest firmware|daemon]
     update       sync drone and CLI from the latest signed release
     monitor      same as listen

`

func (s *shellState) run() {
	defer s.shutdown()

	for {
		fmt.Print("\n╔══ Pwn4C shell — ")
		if s.selected != nil {
			label := s.selected.ssid
			if s.selected.hidden || label == "" {
				label = "<hidden network>"
			}
			fmt.Printf("target %s · selected: %s (ch%d)", s.target, label, s.selected.channel)
		} else {
			fmt.Printf("target %s · no network selected", s.target)
		}
		fmt.Println(" ══╗")
		fmt.Print(shellMenu)
		if notice := s.pendingUpdateNotice(); notice != "" {
			fmt.Println(notice)
		}
		fmt.Print("pwn4c> ")
		line, err := s.readLine()
		if err != nil {
			// Ctrl+D / closed stdin ends the session cleanly.
			fmt.Println()
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !s.dispatch(line) {
			return
		}
	}
}

// shutdown stops background jobs before the control socket goes away. A job
// may be blocked in a reconnect backoff or mid-RPC; canceling it first lets
// that call unwind against a live session instead of racing the teardown.
func (s *shellState) shutdown() {
	if s.jobs != nil {
		s.jobs.CancelAll()
		s.jobs.Wait(2 * time.Second)
	}
	if s.session != nil {
		_ = s.session.Close()
	}
}

// dispatch handles one menu input; returns false when the shell should exit.
func (s *shellState) dispatch(line string) bool {
	arg := ""
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		arg = strings.TrimSpace(line[i+1:])
		line = line[:i]
	}
	line = strings.ToLower(line)

	switch line {
	case "jobs", "attach", "kill", "17", "18", "19", "20", "profile", "update", "q", "quit", "exit", "menu", "help", "h", "?":
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := s.session.Ensure(ctx)
		cancel()
		if err != nil {
			s.printf("[!] control session down: %v\n", err)
			return true
		}
	}

	switch line {
	case "1", "status":
		s.doStatus()
	case "2", "networks", "scan":
		s.doNetworks()
	case "3", "use":
		s.doUse(arg)
	case "4", "connect":
		s.doConnect()
	case "5", "wifi":
		s.doWifiStatus()
	case "6", "leave":
		s.doLeave()
	case "7", "listen":
		s.listenPersist = strings.EqualFold(strings.TrimSpace(arg), "persist")
		s.doListen(false)
	case "8", "deauth":
		s.doListen(true)
	case "9", "harvest":
		s.doHarvest()
	case "10", "clients":
		s.doClients()
	case "11", "flood":
		s.doFlood()
	case "12", "eviltwin":
		s.doEvilTwin()
	case "13", "stop":
		s.doStop()
	case "14", "hop":
		s.doHop(arg)
	case "15", "power":
		s.doPower(arg)
	case "16", "reboot":
		s.doReboot()
	case "17", "jobs":
		s.doJobs()
	case "18", "attach":
		s.doAttach(arg)
	case "19", "kill":
		s.doKill(arg)
	case "20", "profile":
		s.doProfile(arg)
	case "upgrade":
		s.doUpgrade(arg)
	case "update":
		s.doUpdate(arg)
	case "monitor":
		s.listenPersist = strings.EqualFold(strings.TrimSpace(arg), "persist")
		s.doListen(false)
	case "menu", "help", "h", "?":
		// the menu prints every round already
	case "q", "quit", "exit":
		fmt.Println("[*] Closing the session (monitor mode is stopped automatically).")
		return false
	default:
		fmt.Println("[!] Unknown option — pick a number from the menu or 'quit'.")
	}
	return true
}

// stopMonitorQuietly restores the radio after a listen session. Leaving monitor
// mode on would keep the single radio unavailable for 'connect'/'wifi', and a
// stale capture vif makes netifd create phy0-ap1 on the next restart.
func (s *shellState) stopMonitorQuietly() {
	c := s.rpc()
	if c == nil {
		return
	}
	if err := c.StopMonitor(context.Background()); err != nil {
		fmt.Printf("[!] Warning: failed to stop monitor mode: %v\n", err)
	}
}

// reportCapture flags a capture window that produced no frames at all. A live
// monitor interface on a busy channel always yields beacons, so zero frames
// means the radio (not a filter) is the problem — usually a wedge or a reset.
func reportCapture(frames uint64) {
	if frames > 0 {
		return
	}
	fmt.Println("[!] 0 frames captured — the monitor interface produced nothing.")
	fmt.Println("    The drone's radio may have wedged or reset; check `pwn4c discover`.")
}

func (s *shellState) startReceiver(outPath string) (*drone.FrameReceiver, *atomic.Uint64) {
	var frames atomic.Uint64
	receiver, err := drone.StartStreamReceiver(drone.DefaultStreamPort, outPath, func(seq uint32, frame []byte) {
		n := frames.Add(1)
		if n == 1 || n%50 == 0 {
			fmt.Printf("\r[+] Captured %d frames...", n)
		}
	})
	if err != nil {
		fmt.Printf("[!] Failed to bind UDP stream receiver: %v\n", err)
		os.Exit(1)
	}
	return receiver, &frames
}

// Run is the numbered menu. The cobra command resolves the target and dials
// before calling Run. Close happens when the menu returns.
func Run(client *drone.ControlClient, target string, in *bufio.Reader, ops Ops, prof *config.Profile) {
	session := drone.NewReconnecting(client, drone.ReconnectConfig{Addr: target})
	updates := make(chan *updater.Release, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if rel := updater.Check(ctx, updater.CheckOpts{Current: drone.ClientVersion}); rel != nil {
			updates <- rel
		}
	}()
	s := &shellState{
		session:  session,
		target:   target,
		in:       in,
		ops:      ops,
		jobs:     NewManager(),
		updateCh: updates,
	}
	if prof != nil {
		s.applyProfile(*prof)
	}
	s.run()
}

func (s *shellState) pendingUpdateNotice() string {
	if s.updateCh == nil || s.updateNotified {
		return ""
	}
	select {
	case rel := <-s.updateCh:
		s.updateNotified = true
		if rel == nil || rel.Manifest == nil {
			return ""
		}
		notice := fmt.Sprintf("Update available: pwn4c %s (run: pwn4c update)", rel.Manifest.Version)
		if droneNotice := s.droneUpdateNotice(rel); droneNotice != "" {
			notice += "\n" + droneNotice
		}
		return notice
	default:
		return ""
	}
}

func (s *shellState) droneUpdateNotice(rel *updater.Release) string {
	if s.session == nil || rel == nil || rel.Manifest == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.session.Ensure(ctx); err != nil {
		return ""
	}
	client := s.rpc()
	if client == nil {
		return ""
	}
	st, err := client.GetStatus(ctx)
	if err != nil {
		return ""
	}
	plan, err := updater.PlanDrone(rel.Manifest, st, updater.ProtoVersion, drone.ClientVersion)
	if err != nil || plan.Target == "none" {
		return ""
	}
	return "Drone update available (run: update --drone)"
}
