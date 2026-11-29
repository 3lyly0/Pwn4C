package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

type fakeDrone struct {
	statuses      []*drone.StatusData
	addr          string
	upgradeURL    string
	upgradeSize   int64
	upgradeSHA    string
	upgradeSig    string
	upgradeTarget string
	upgradeCalls  int
	waitCalls     int
	waitErr       error
}

func (f *fakeDrone) Addr() string { return f.addr }

func (f *fakeDrone) GetStatus(context.Context) (*drone.StatusData, error) {
	if len(f.statuses) == 0 {
		return &drone.StatusData{}, nil
	}
	st := f.statuses[0]
	if len(f.statuses) > 1 {
		f.statuses = f.statuses[1:]
	}
	return st, nil
}

func (f *fakeDrone) Upgrade(_ context.Context, url string, size int64, sha, sig, target string) (drone.AcceptedOp, error) {
	f.upgradeCalls++
	f.upgradeURL = url
	f.upgradeSize = size
	f.upgradeSHA = sha
	f.upgradeSig = sig
	f.upgradeTarget = target
	return drone.AcceptedOp{Accepted: true, OpID: 7}, nil
}

func (f *fakeDrone) WaitUpgrade(_ context.Context, opID int32, onProgress func(drone.UpgradeProgress)) error {
	f.waitCalls++
	if onProgress != nil {
		onProgress(drone.UpgradeProgress{OpID: opID, ProgressPct: 100, State: "rebooting", Terminal: true})
	}
	return f.waitErr
}

func stubArtifact(t *testing.T, body []byte) *string {
	t.Helper()
	oldFetch, oldServe := fetchArtifact, serveOnce
	t.Cleanup(func() {
		fetchArtifact = oldFetch
		serveOnce = oldServe
	})

	var path string
	fetchArtifact = func(context.Context, string, string) (string, error) {
		f, err := os.CreateTemp("", "pwn4c-test-artifact-*")
		if err != nil {
			return "", err
		}
		path = f.Name()
		if _, err := f.Write(body); err != nil {
			_ = f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		return path, nil
	}
	serveOnce = func(string, string) (string, func(), error) {
		return "http://192.0.2.5:9999/token", func() {}, nil
	}
	return &path
}

func firmwareManifest(body []byte) (*Manifest, string, string) {
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	sig := strings.Repeat("ab", 64)
	return &Manifest{
		Version:       "v2.0.0",
		MinCLIVersion: "v1.0.0",
		ProtoVersion:  ProtoVersion,
		FwTreeHash:    "hash-b",
		DaemonVersion: "v2.0.0",
		Drone: DroneArtifacts{
			Firmware: DroneEntry{Asset: "firmware.bin", SHA256: sha, Ed25519Sig: sig},
			Daemon:   DroneEntry{Asset: "pwn4cd", SHA256: sha, Ed25519Sig: sig},
		},
	}, sha, sig
}

func TestSyncDroneFirmware(t *testing.T) {
	body := []byte("firmware image")
	m, sha, sig := firmwareManifest(body)
	path := stubArtifact(t, body)
	f := &fakeDrone{
		addr:     "192.0.2.10:4444",
		statuses: []*drone.StatusData{{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"}},
	}
	var out bytes.Buffer

	err := syncDrone(context.Background(), f, "https://example.test/download/v2/", m,
		"v1.0.0", true, strings.NewReader(""), &out)
	if err != nil {
		t.Fatalf("SyncDrone: %v", err)
	}
	if f.upgradeCalls != 1 || f.waitCalls != 1 {
		t.Fatalf("upgrade=%d wait=%d", f.upgradeCalls, f.waitCalls)
	}
	if f.upgradeTarget != "firmware" {
		t.Fatalf("target = %q", f.upgradeTarget)
	}
	if f.upgradeURL != "http://192.0.2.5:9999/token" {
		t.Fatalf("url = %q", f.upgradeURL)
	}
	if f.upgradeSHA != sha || f.upgradeSig != sig {
		t.Fatalf("sha=%q sig=%q", f.upgradeSHA, f.upgradeSig)
	}
	if f.upgradeSize != int64(len(body)) {
		t.Fatalf("size = %d, want %d", f.upgradeSize, len(body))
	}
	if !strings.Contains(out.String(), "Router is rebooting") {
		t.Fatalf("output = %q", out.String())
	}
	if _, err := os.Stat(*path); !os.IsNotExist(err) {
		t.Fatalf("artifact was not removed: %v", err)
	}
}

func TestSyncDroneDaemon(t *testing.T) {
	body := []byte("daemon binary")
	m, _, _ := firmwareManifest(body)
	m.Version = "v1.1.0"
	m.DaemonVersion = "v1.1.0"
	m.FwTreeHash = "hash-a"
	stubArtifact(t, body)
	f := &fakeDrone{
		addr: "192.0.2.10:4444",
		statuses: []*drone.StatusData{
			{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"},
			{FwTreeHash: "hash-a", FirmwareVersion: "v1.1.0"},
		},
	}
	var out bytes.Buffer

	err := syncDrone(context.Background(), f, "https://example.test/download/v1", m,
		"v1.0.0", true, strings.NewReader(""), &out)
	if err != nil {
		t.Fatalf("SyncDrone: %v", err)
	}
	if f.upgradeTarget != "daemon" {
		t.Fatalf("target = %q", f.upgradeTarget)
	}
	if !strings.Contains(out.String(), "Daemon updated to v1.1.0") {
		t.Fatalf("output = %q", out.String())
	}
}

func TestSyncDroneDeclined(t *testing.T) {
	body := []byte("firmware image")
	m, _, _ := firmwareManifest(body)
	oldFetch := fetchArtifact
	t.Cleanup(func() { fetchArtifact = oldFetch })
	fetched := false
	fetchArtifact = func(context.Context, string, string) (string, error) {
		fetched = true
		return "", errors.New("should not fetch")
	}
	f := &fakeDrone{
		addr:     "192.0.2.10:4444",
		statuses: []*drone.StatusData{{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"}},
	}
	var out bytes.Buffer

	if err := syncDrone(context.Background(), f, "https://example.test/download/v2", m,
		"v1.0.0", false, strings.NewReader("n\n"), &out); err != nil {
		t.Fatalf("SyncDrone: %v", err)
	}
	if fetched {
		t.Fatal("declined update still fetched the artifact")
	}
	if f.upgradeCalls != 0 {
		t.Fatal("declined update still called Upgrade")
	}
}

func TestSyncDroneInvalidSignature(t *testing.T) {
	body := []byte("firmware image")
	m, _, _ := firmwareManifest(body)
	m.Drone.Firmware.Ed25519Sig = strings.Repeat("zz", 64)
	f := &fakeDrone{
		addr:     "192.0.2.10:4444",
		statuses: []*drone.StatusData{{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"}},
	}
	var out bytes.Buffer

	err := syncDrone(context.Background(), f, "https://example.test/download/v2", m,
		"v1.0.0", true, strings.NewReader(""), &out)
	if err == nil {
		t.Fatal("invalid signature was accepted")
	}
	if f.upgradeCalls != 0 {
		t.Fatal("invalid signature still reached Upgrade")
	}
}

func TestValidateDroneEntry(t *testing.T) {
	goodSHA := strings.Repeat("0a", 32)
	goodSig := strings.Repeat("b1", 64)

	cases := []struct {
		name    string
		entry   DroneEntry
		wantErr bool
	}{
		{name: "valid", entry: DroneEntry{Asset: "fw.bin", SHA256: goodSHA, Ed25519Sig: goodSig}},
		{name: "uppercase normalized", entry: DroneEntry{Asset: "fw.bin", SHA256: strings.ToUpper(goodSHA), Ed25519Sig: strings.ToUpper(goodSig)}},
		{name: "empty asset", entry: DroneEntry{SHA256: goodSHA, Ed25519Sig: goodSig}, wantErr: true},
		{name: "short sha", entry: DroneEntry{Asset: "fw.bin", SHA256: "abcd", Ed25519Sig: goodSig}, wantErr: true},
		{name: "non-hex sha", entry: DroneEntry{Asset: "fw.bin", SHA256: strings.Repeat("zz", 32), Ed25519Sig: goodSig}, wantErr: true},
		{name: "short sig", entry: DroneEntry{Asset: "fw.bin", SHA256: goodSHA, Ed25519Sig: "abcd"}, wantErr: true},
		{name: "non-hex sig", entry: DroneEntry{Asset: "fw.bin", SHA256: goodSHA, Ed25519Sig: strings.Repeat("zz", 64)}, wantErr: true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sha, sig, err := validateDroneEntry(c.entry)
			if c.wantErr {
				if err == nil {
					t.Fatalf("accepted entry sha=%q sig=%q", sha, sig)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateDroneEntry: %v", err)
			}
			if sha != strings.ToLower(c.entry.SHA256) || sig != strings.ToLower(c.entry.Ed25519Sig) {
				t.Fatalf("sha=%q sig=%q", sha, sig)
			}
		})
	}
}

func TestDroneAssetURL(t *testing.T) {
	got, err := droneAssetURL("https://example.test/download/v2/", "/fw.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://example.test/download/v2/fw.bin" {
		t.Fatalf("url = %q", got)
	}
	if _, err := droneAssetURL("", "fw.bin"); err == nil {
		t.Fatal("empty base URL was accepted")
	}
	if _, err := droneAssetURL("https://example.test", "  "); err == nil {
		t.Fatal("empty asset was accepted")
	}
}

func TestPlanDrone(t *testing.T) {
	cases := []struct {
		name    string
		m       *Manifest
		st      *drone.StatusData
		cli     string
		want    string
		wantErr error
	}{
		{
			name: "proto too new",
			m: &Manifest{
				Version:       "v2.0.0",
				MinCLIVersion: "v1.0.0",
				ProtoVersion:  3,
				FwTreeHash:    "hash-a",
				DaemonVersion: "v2.0.0",
			},
			st:      &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"},
			cli:     "v1.0.0",
			wantErr: ErrCLITooOld,
		},
		{
			name: "min cli too new",
			m: &Manifest{
				Version:       "v2.0.0",
				MinCLIVersion: "v2.0.0",
				ProtoVersion:  2,
				FwTreeHash:    "hash-a",
				DaemonVersion: "v2.0.0",
			},
			st:      &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"},
			cli:     "v1.4.0",
			wantErr: ErrCLITooOld,
		},
		{
			name: "unknown hash newer daemon",
			m: &Manifest{
				Version:       "v1.1.0",
				MinCLIVersion: "v1.0.0",
				ProtoVersion:  2,
				FwTreeHash:    "hash-a",
				DaemonVersion: "v1.1.0",
			},
			st:   &drone.StatusData{FwTreeHash: "unknown", FirmwareVersion: "v1.0.0"},
			cli:  "v1.0.0",
			want: "daemon",
		},
		{
			name: "unknown hash same daemon",
			m: &Manifest{
				Version:       "v1.0.0",
				MinCLIVersion: "v1.0.0",
				ProtoVersion:  2,
				FwTreeHash:    "hash-a",
				DaemonVersion: "v1.0.0",
			},
			st:   &drone.StatusData{FwTreeHash: "unknown", FirmwareVersion: "v1.0.0"},
			cli:  "v1.0.0",
			want: "none",
		},
		{
			name: "hash match newer daemon",
			m: &Manifest{
				Version:       "v1.1.0",
				MinCLIVersion: "v1.0.0",
				ProtoVersion:  2,
				FwTreeHash:    "hash-a",
				DaemonVersion: "v1.1.0",
			},
			st:   &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"},
			cli:  "v1.0.0",
			want: "daemon",
		},
		{
			name: "hash match same daemon",
			m: &Manifest{
				Version:       "v1.0.0",
				MinCLIVersion: "v1.0.0",
				ProtoVersion:  2,
				FwTreeHash:    "hash-a",
				DaemonVersion: "v1.0.0",
			},
			st:   &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"},
			cli:  "v1.0.0",
			want: "none",
		},
		{
			name: "hash mismatch newer firmware",
			m: &Manifest{
				Version:       "v2.0.0",
				MinCLIVersion: "v1.0.0",
				ProtoVersion:  2,
				FwTreeHash:    "hash-b",
				DaemonVersion: "v1.0.0",
			},
			st:   &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"},
			cli:  "v1.0.0",
			want: "firmware",
		},
		{
			name: "hash mismatch downgrade",
			m: &Manifest{
				Version:       "v1.0.0",
				MinCLIVersion: "v1.0.0",
				ProtoVersion:  2,
				FwTreeHash:    "hash-b",
				DaemonVersion: "v1.0.0",
			},
			st:   &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.1.0"},
			cli:  "v1.0.0",
			want: "none",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plan, err := PlanDrone(c.m, c.st, ProtoVersion, c.cli)
			if c.wantErr != nil {
				if !errors.Is(err, c.wantErr) {
					t.Fatalf("err = %v, want %v", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("PlanDrone: %v", err)
			}
			if plan.Target != c.want {
				t.Fatalf("target = %q, want %q (plan %+v)", plan.Target, c.want, plan)
			}
		})
	}
}

func TestPlanDroneFirmwareFields(t *testing.T) {
	m := &Manifest{
		Version:       "v2.0.0",
		MinCLIVersion: "v1.0.0",
		ProtoVersion:  2,
		FwTreeHash:    "hash-b",
		DaemonVersion: "v1.0.0",
	}
	st := &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.0.0"}

	plan, err := PlanDrone(m, st, ProtoVersion, "v1.0.0")
	if err != nil {
		t.Fatalf("PlanDrone: %v", err)
	}
	if plan.From != "hash-a" || plan.To != "hash-b" {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestPlanDroneDowngradeReason(t *testing.T) {
	m := &Manifest{
		Version:       "v1.0.0",
		MinCLIVersion: "v1.0.0",
		ProtoVersion:  2,
		FwTreeHash:    "hash-b",
		DaemonVersion: "v1.0.0",
	}
	st := &drone.StatusData{FwTreeHash: "hash-a", FirmwareVersion: "v1.1.0"}

	plan, err := PlanDrone(m, st, ProtoVersion, "v1.0.0")
	if err != nil {
		t.Fatalf("PlanDrone: %v", err)
	}
	if plan.Reason != "refusing firmware downgrade" {
		t.Fatalf("reason = %q", plan.Reason)
	}
}

func TestProtoVersionMatchesDaemon(t *testing.T) {
	raw, err := os.ReadFile("../../daemon/pwn4cd.h")
	if err != nil {
		t.Fatalf("read daemon header: %v", err)
	}
	match := regexp.MustCompile(`#define\s+PROTO_VERSION\s+(\d+)`).FindSubmatch(raw)
	if match == nil {
		t.Fatal("PROTO_VERSION not found in daemon/pwn4cd.h")
	}
	want, err := strconv.Atoi(string(match[1]))
	if err != nil {
		t.Fatalf("parse PROTO_VERSION: %v", err)
	}
	if ProtoVersion != want {
		t.Fatalf("ProtoVersion = %d, daemon PROTO_VERSION = %d", ProtoVersion, want)
	}
}
