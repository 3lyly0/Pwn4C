package updater

import (
	"errors"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

const ProtoVersion = 2

var ErrCLITooOld = errors.New("CLI too old: update the pwn4c CLI first")

type Plan struct {
	Target string
	From   string
	To     string
	Reason string
}

func PlanDrone(m *Manifest, st *drone.StatusData, cliProto int, currentCLI string) (Plan, error) {
	if m == nil || st == nil {
		return Plan{Target: "none"}, nil
	}
	if m.ProtoVersion > cliProto || Compare(m.MinCLIVersion, currentCLI) > 0 {
		return Plan{}, ErrCLITooOld
	}

	droneHash := st.FwTreeHash
	droneVersion := st.FirmwareVersion

	if droneHash == "" || droneHash == "unknown" {
		if Compare(m.DaemonVersion, droneVersion) > 0 {
			return Plan{
				Target: "daemon",
				From:   droneVersion,
				To:     m.DaemonVersion,
				Reason: "daemon update available (firmware state unknown)",
			}, nil
		}
		return Plan{Target: "none"}, nil
	}

	if m.FwTreeHash == droneHash {
		if Compare(m.DaemonVersion, droneVersion) > 0 {
			return Plan{
				Target: "daemon",
				From:   droneVersion,
				To:     m.DaemonVersion,
				Reason: "firmware up-to-date, daemon update available",
			}, nil
		}
		return Plan{Target: "none"}, nil
	}

	if Compare(m.Version, droneVersion) <= 0 {
		return Plan{Target: "none", Reason: "refusing firmware downgrade"}, nil
	}
	return Plan{
		Target: "firmware",
		From:   droneHash,
		To:     m.FwTreeHash,
		Reason: "firmware changes detected",
	}, nil
}
