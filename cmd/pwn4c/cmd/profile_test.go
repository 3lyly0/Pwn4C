package cmd

import (
	"strings"
	"testing"

	"github.com/3lyly0/Pwn4C/internal/config"
)

func resetProfileSaveFlags(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		for _, name := range []string{"bssid", "channels", "band", "dwell", "out", "persist", "ttl", "drone-id", "notes"} {
			f := profileSaveCmd.Flags().Lookup(name)
			if f == nil {
				continue
			}
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
		profileBSSID = ""
		profileChannels = ""
		profileBand = ""
		profileDwell = 0
		profileOut = ""
		profilePersist = false
		profileTTL = 0
		profileDroneID = ""
		profileNotes = ""
	})
}

func TestProfileCommandSaveListDelete(t *testing.T) {
	t.Setenv("PWN4C_CONFIG_DIR", t.TempDir())
	resetProfileSaveFlags(t)

	rootCmd.SetArgs([]string{
		"profile", "save", "lab",
		"--bssid", "aa:bb:cc:dd:ee:ff",
		"--channels", "6,11",
		"--band", "2.4",
		"--dwell", "250",
		"--out", t.TempDir(),
		"--persist",
		"--ttl", "120",
		"--drone-id", "drone-a",
		"--notes", "bench",
	})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("save: %v", err)
	}

	p, err := config.Load("lab")
	if err != nil {
		t.Fatal(err)
	}
	if p.BSSID != "aa:bb:cc:dd:ee:ff" || len(p.Channels) != 2 || p.Channels[0] != 6 ||
		p.Channels[1] != 11 || p.Band != "2.4" || p.DwellMs != 250 || !p.Persist ||
		p.TTLSec != 120 || p.DroneID != "drone-a" || p.Notes != "bench" || p.OutputDir == "" {
		t.Fatalf("saved = %+v", p)
	}

	rootCmd.SetArgs([]string{"profile", "list"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("list: %v", err)
	}

	rootCmd.SetArgs([]string{"profile", "delete", "lab"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := config.Load("lab"); err == nil {
		t.Fatal("profile still loads after delete")
	}
}

func TestHarvestProfileDoesNotOverrideExplicitChannel(t *testing.T) {
	flag := harvestCmd.Flags().Lookup("channel")
	if flag == nil {
		t.Fatal("harvest has no channel flag")
	}
	t.Cleanup(func() {
		flag.Changed = false
		harvestChannel = 1
		harvestBSSID = ""
		harvestOutput = "hs.hc22000"
	})

	flag.Changed = true
	harvestChannel = 11
	if err := applyHarvestProfile(harvestCmd, config.Profile{Channels: []int{6}}); err != nil {
		t.Fatal(err)
	}
	if harvestChannel != 11 {
		t.Fatalf("channel = %d, want the explicit 11", harvestChannel)
	}

	flag.Changed = false
	harvestChannel = 1
	if err := applyHarvestProfile(harvestCmd, config.Profile{Channels: []int{6}}); err != nil {
		t.Fatal(err)
	}
	if harvestChannel != 6 {
		t.Fatalf("channel = %d, want the profile 6", harvestChannel)
	}
}

func TestMonitorProfileDoesNotOverrideExplicitFlags(t *testing.T) {
	persist := monitorCmd.Flags().Lookup("persist")
	channel := monitorCmd.Flags().Lookup("channel")
	if persist == nil || channel == nil {
		t.Fatal("monitor flags missing")
	}
	t.Cleanup(func() {
		persist.Changed = false
		channel.Changed = false
		monitorPersist = false
		monitorChannel = 1
		monitorSeconds = 0
		monitorOutput = "capture.pcap"
		monitorHopChannels = "1,6,11"
		monitorHopDwell = 250
	})

	persist.Changed = true
	channel.Changed = true
	monitorPersist = false
	monitorChannel = 11
	p := config.Profile{Channels: []int{6}, Persist: true, TTLSec: 90, DwellMs: 400}
	if err := applyMonitorProfile(monitorCmd, p); err != nil {
		t.Fatal(err)
	}
	if monitorPersist || monitorChannel != 11 {
		t.Fatalf("persist=%t channel=%d, explicit flags must win", monitorPersist, monitorChannel)
	}

	persist.Changed = false
	channel.Changed = false
	monitorPersist = false
	monitorChannel = 1
	monitorSeconds = 0
	if err := applyMonitorProfile(monitorCmd, p); err != nil {
		t.Fatal(err)
	}
	if !monitorPersist || monitorChannel != 6 || monitorSeconds != 90 || monitorHopDwell != 400 {
		t.Fatalf("persist=%t channel=%d seconds=%d dwell=%d", monitorPersist, monitorChannel, monitorSeconds, monitorHopDwell)
	}
	if monitorHopChannels != "6" {
		t.Fatalf("hop channels = %q, want 6", monitorHopChannels)
	}
}

func TestHopProfileDoesNotOverrideExplicitFlags(t *testing.T) {
	channels := hopCmd.Flags().Lookup("channels")
	dwell := hopCmd.Flags().Lookup("dwell")
	if channels == nil || dwell == nil {
		t.Fatal("hop flags missing")
	}
	t.Cleanup(func() {
		channels.Changed = false
		dwell.Changed = false
		hopChannels = "1,2,3,4,5,6,7,8,9,10,11,12,13"
		hopDwellMs = 250
	})

	channels.Changed = true
	dwell.Changed = true
	hopChannels = "11"
	hopDwellMs = 500
	if err := applyHopProfile(hopCmd, config.Profile{Channels: []int{6}, DwellMs: 400}); err != nil {
		t.Fatal(err)
	}
	if hopChannels != "11" || hopDwellMs != 500 {
		t.Fatalf("channels=%q dwell=%d, explicit flags must win", hopChannels, hopDwellMs)
	}

	channels.Changed = false
	dwell.Changed = false
	hopChannels = "1,2,3,4,5,6,7,8,9,10,11,12,13"
	hopDwellMs = 250
	if err := applyHopProfile(hopCmd, config.Profile{Channels: []int{6, 11}, DwellMs: 400}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hopChannels, "6") || !strings.Contains(hopChannels, "11") || hopDwellMs != 400 {
		t.Fatalf("channels=%q dwell=%d", hopChannels, hopDwellMs)
	}
}
