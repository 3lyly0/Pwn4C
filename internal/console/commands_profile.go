package console

import (
	"strings"

	"github.com/3lyly0/Pwn4C/internal/config"
)

// applyProfile copies a loaded profile onto the shell. It is shared by the
// `--profile` startup path and the in-session `profile load` command.
func (s *shellState) applyProfile(p config.Profile) {
	s.profile = &p
	s.channels = p.Channels
	s.dwellMs = p.DwellMs
	s.persist = p.Persist
	s.ttlSec = p.TTLSec
	s.outDir = p.OutputDir
	s.band = p.Band
	s.droneID = p.DroneID
	if s.session != nil {
		s.session.SetDroneID(p.DroneID)
	}
	if p.BSSID != "" {
		channel := 0
		if len(p.Channels) > 0 {
			channel = p.Channels[0]
		}
		s.selected = &shellNet{bssid: p.BSSID, channel: channel}
	}
}

const profileUsage = "usage: profile list | save <name> [notes...] | load <name> | delete <name>"

func (s *shellState) doProfile(arg string) {
	fields := strings.Fields(arg)
	if len(fields) == 0 {
		s.printf("%s\n", profileUsage)
		return
	}
	switch strings.ToLower(fields[0]) {
	case "list":
		profiles, err := config.List()
		if err != nil {
			s.printf("[!] %v\n", err)
			return
		}
		if len(profiles) == 0 {
			s.printf("[-] No profiles saved.\n")
			return
		}
		for _, p := range profiles {
			s.printf("%s\n", p.Name)
		}
	case "save":
		if len(fields) < 2 {
			s.printf("[!] profile save needs a name.\n%s\n", profileUsage)
			return
		}
		if s.selected == nil || s.selected.bssid == "" {
			s.printf("[!] profile save needs a selected network (run 'networks' then 'use').\n")
			return
		}
		channels := s.channels
		if len(channels) == 0 {
			channels = []int{s.selected.channel}
		}
		band := s.band
		if band == "" {
			band = "2.4"
		}
		dwell := s.dwellMs
		if dwell == 0 {
			dwell = 250
		}
		p := config.Profile{
			Name:      fields[1],
			DroneID:   s.droneID,
			BSSID:     s.selected.bssid,
			Channels:  channels,
			Band:      band,
			DwellMs:   dwell,
			OutputDir: s.outDir,
			Persist:   s.persist,
			TTLSec:    s.ttlSec,
			Notes:     strings.Join(fields[2:], " "),
		}
		if err := config.Save(p); err != nil {
			s.printf("[!] %v\n", err)
			return
		}
		s.printf("[+] saved %s\n", p.Name)
	case "load":
		if len(fields) < 2 {
			s.printf("[!] profile load needs a name.\n%s\n", profileUsage)
			return
		}
		p, err := config.Load(fields[1])
		if err != nil {
			s.printf("[!] %v\n", err)
			return
		}
		s.applyProfile(p)
		s.printf("[+] loaded %s: bssid=%s channels=%v persist=%t ttl=%d\n",
			p.Name, p.BSSID, p.Channels, p.Persist, p.TTLSec)
	case "delete":
		if len(fields) < 2 {
			s.printf("[!] profile delete needs a name.\n%s\n", profileUsage)
			return
		}
		if err := config.Delete(fields[1]); err != nil {
			s.printf("[!] %v\n", err)
			return
		}
		s.printf("[+] deleted %s\n", fields[1])
	default:
		s.printf("%s\n", profileUsage)
	}
}
