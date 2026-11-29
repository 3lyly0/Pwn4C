package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

type droneControl interface {
	Addr() string
	GetStatus(context.Context) (*drone.StatusData, error)
	Upgrade(context.Context, string, int64, string, string, string) (drone.AcceptedOp, error)
	WaitUpgrade(context.Context, int32, func(drone.UpgradeProgress)) error
}

var (
	fetchArtifact = FetchArtifact
	serveOnce     = ServeOnce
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

func SyncDrone(ctx context.Context, client *drone.ControlClient, baseURL string, m *Manifest,
	cliVersion string, yes bool, in io.Reader, out io.Writer) error {
	return syncDrone(ctx, client, baseURL, m, cliVersion, yes, in, out)
}

func syncDrone(ctx context.Context, client droneControl, baseURL string, m *Manifest,
	cliVersion string, yes bool, in io.Reader, out io.Writer) error {
	if client == nil {
		return errors.New("nil control client")
	}
	if m == nil {
		return errors.New("nil manifest")
	}
	if in == nil {
		in = strings.NewReader("")
	}
	if out == nil {
		out = io.Discard
	}

	st, err := client.GetStatus(ctx)
	if err != nil {
		return fmt.Errorf("could not reach drone: %w", err)
	}

	plan, err := PlanDrone(m, st, ProtoVersion, cliVersion)
	if err != nil {
		return err
	}
	if plan.Target == "none" {
		if plan.Reason != "" {
			fmt.Fprintf(out, "Drone is up to date: %s\n", plan.Reason)
		} else {
			fmt.Fprintln(out, "Drone is up to date.")
		}
		return nil
	}

	switch plan.Target {
	case "daemon":
		fmt.Fprintf(out,
			"Drone daemon update available: %s -> %s (hot-swap, no reboot). Apply now? [y/N]: ",
			plan.From, plan.To)
	case "firmware":
		fmt.Fprintln(out,
			"Drone firmware update available (system changes detected, router will reboot).")
		fmt.Fprint(out, "Apply now? [y/N]: ")
	default:
		return fmt.Errorf("unknown update target %q", plan.Target)
	}
	if !yes {
		var ans string
		if _, err := fmt.Fscan(in, &ans); err != nil {
			return nil
		}
		if strings.ToLower(strings.TrimSpace(ans)) != "y" {
			return nil
		}
	}

	var entry DroneEntry
	switch plan.Target {
	case "daemon":
		entry = m.Drone.Daemon
	case "firmware":
		entry = m.Drone.Firmware
	}
	sha, sig, err := validateDroneEntry(entry)
	if err != nil {
		return err
	}
	assetURL, err := droneAssetURL(baseURL, entry.Asset)
	if err != nil {
		return err
	}

	artifactPath, err := fetchArtifact(ctx, assetURL, sha)
	if err != nil {
		return fmt.Errorf("fetch failed: %w", err)
	}
	defer os.Remove(artifactPath)

	info, err := os.Stat(artifactPath)
	if err != nil {
		return err
	}

	host, _, err := net.SplitHostPort(client.Addr())
	if err != nil {
		return fmt.Errorf("drone address %q: %w", client.Addr(), err)
	}
	if host == "" {
		return errors.New("drone address is empty")
	}
	serveURL, shutdown, err := serveOnce(artifactPath, net.JoinHostPort(host, "80"))
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	defer shutdown()

	op, err := client.Upgrade(ctx, serveURL, info.Size(), sha, sig, plan.Target)
	if err != nil {
		return err
	}

	lastPct := int32(-1)
	onProgress := func(p drone.UpgradeProgress) {
		if p.ProgressPct != lastPct {
			lastPct = p.ProgressPct
			fmt.Fprintf(out, "\r[%d%%] %s", p.ProgressPct, p.State)
		}
	}
	if err := client.WaitUpgrade(ctx, op.OpID, onProgress); err != nil {
		fmt.Fprintln(out)
		return err
	}
	fmt.Fprintln(out)

	if plan.Target == "firmware" {
		fmt.Fprintln(out, "Router is rebooting. Reconnect in ~90s.")
		return nil
	}

	st2, err := client.GetStatus(ctx)
	if err != nil || st2 == nil {
		fmt.Fprintln(out, "Daemon hot-swapped; reconnect to verify the new version.")
		return nil
	}
	fmt.Fprintf(out, "Daemon updated to %s\n", st2.FirmwareVersion)
	return nil
}

func validateDroneEntry(entry DroneEntry) (string, string, error) {
	if strings.TrimSpace(entry.Asset) == "" {
		return "", "", errors.New("manifest drone asset is empty")
	}
	sha := strings.ToLower(strings.TrimSpace(entry.SHA256))
	if !isHexLen(sha, 64) {
		return "", "", errors.New("invalid drone sha256 in manifest (want 64 hex chars)")
	}
	sig := strings.ToLower(strings.TrimSpace(entry.Ed25519Sig))
	if !isHexLen(sig, 128) {
		return "", "", errors.New("invalid drone ed25519_sig in manifest (want 128 hex chars)")
	}
	return sha, sig, nil
}

func droneAssetURL(baseURL, asset string) (string, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return "", errors.New("empty release asset base URL")
	}
	asset = strings.TrimLeft(strings.TrimSpace(asset), "/")
	if asset == "" {
		return "", errors.New("empty drone asset name")
	}
	return strings.TrimRight(baseURL, "/") + "/" + asset, nil
}

func isHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
