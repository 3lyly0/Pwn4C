package updater

import (
	"errors"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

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
