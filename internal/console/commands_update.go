package console

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
	"github.com/3lyly0/Pwn4C/internal/updater"
)

func (s *shellState) doUpdate(arg string) {
	yes := false
	cliOnly := false
	droneOnly := false
	for _, field := range strings.Fields(arg) {
		switch strings.ToLower(field) {
		case "--yes", "-y":
			yes = true
		case "--cli-only":
			cliOnly = true
		case "--drone", "--drone-only":
			droneOnly = true
		default:
			s.printf("[!] Unknown update option %q\n", field)
			return
		}
	}

	checkCtx, checkCancel := context.WithTimeout(context.Background(), 10*time.Second)
	rel := updater.Check(checkCtx, updater.CheckOpts{Force: true, Current: drone.ClientVersion})
	checkCancel()
	if rel == nil {
		s.printf("Could not check for updates (offline or unavailable).\n")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var out = s.out
	if out == nil {
		out = os.Stdout
	}

	if !cliOnly {
		if s.session == nil {
			s.printf("[!] No drone session.\n")
			return
		}
		ensureCtx, ensureCancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := s.session.Ensure(ensureCtx)
		ensureCancel()
		if err != nil {
			s.printf("[!] control session down: %v\n", err)
			return
		}
		client := s.rpc()
		if client == nil {
			s.printf("[!] No drone session.\n")
			return
		}
		if err := updater.SyncDrone(ctx, client, rel.AssetBaseURL, rel.Manifest,
			drone.ClientVersion, yes, s.in, out); err != nil {
			s.printf("[!] %v\n", err)
			return
		}
		if droneOnly {
			return
		}
	}

	if err := updater.CLIUpdate(ctx, rel.AssetBaseURL, rel.Manifest, drone.ClientVersion,
		yes, "", s.in, out); err != nil {
		s.printf("[!] %v\n", err)
	}
}
