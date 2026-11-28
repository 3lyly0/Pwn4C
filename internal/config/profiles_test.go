package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileRoundTrip(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PWN4C_CONFIG_DIR", root)
	outDir := t.TempDir()

	p := Profile{
		Name:      "lab",
		DroneID:   "drone-a",
		BSSID:     "aa:bb:cc:dd:ee:ff",
		Channels:  []int{6, 11},
		Band:      "2.4",
		DwellMs:   250,
		OutputDir: outDir,
		Persist:   true,
		TTLSec:    120,
		Notes:     "bench",
	}
	if err := Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := Load("lab")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != p.Name || got.DroneID != p.DroneID || got.BSSID != p.BSSID ||
		got.Band != p.Band || got.DwellMs != p.DwellMs || got.OutputDir != p.OutputDir ||
		got.Persist != p.Persist || got.TTLSec != p.TTLSec || got.Notes != p.Notes {
		t.Fatalf("loaded = %+v, want %+v", got, p)
	}
	if len(got.Channels) != 2 || got.Channels[0] != 6 || got.Channels[1] != 11 {
		t.Fatalf("channels = %v", got.Channels)
	}

	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "lab" {
		t.Fatalf("list = %+v", list)
	}

	path := filepath.Join(root, "profiles", "lab.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}

	if err := Delete("lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("lab"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("load after delete = %v", err)
	}
	list, err = List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("list after delete = %+v", list)
	}
}

func TestProfileRejectsBadName(t *testing.T) {
	t.Setenv("PWN4C_CONFIG_DIR", t.TempDir())
	for _, name := range []string{"../x", "a/b", "", ".."} {
		if err := Save(Profile{Name: name}); err == nil {
			t.Fatalf("Save(%q) succeeded", name)
		}
		if _, err := Load(name); err == nil {
			t.Fatalf("Load(%q) succeeded", name)
		}
	}
}

func TestProfileRejectsUnknownField(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PWN4C_CONFIG_DIR", root)
	dir := filepath.Join(root, "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.json"), []byte(`{"name":"lab","nope":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("lab"); err == nil {
		t.Fatal("Load accepted an unknown field")
	}
}

func TestProfileRejectsBadBand(t *testing.T) {
	t.Setenv("PWN4C_CONFIG_DIR", t.TempDir())
	if err := Save(Profile{Name: "lab", Band: "5"}); err == nil {
		t.Fatal("Save accepted band 5")
	}
}
