package cmd

import (
	"fmt"

	"github.com/3lyly0/Pwn4C/internal/updater"
	"github.com/spf13/cobra"
)

var (
	updateCLIOnly   bool
	updateDroneOnly bool
	updateYes       bool
	updateDroneFlag bool
	updateTarget    string
)

var updateCmd = &cobra.Command{
	Use:   "update [drone-ip]",
	Short: "Check for and install updates",
	Long: `Checks the latest Pwn4C release, verifies its signed manifest, and offers to
replace this CLI binary after checking its SHA-256. With --drone, --drone-only,
or a target address, the drone is also synced: its firmware and daemon are
planned against the signed manifest, the artifact is fetched and verified, and
the drone is told to upgrade.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		out := cmd.OutOrStdout()
		rel := updater.Check(ctx, updater.CheckOpts{Force: true, Current: Version})
		if rel == nil {
			fmt.Fprintln(out, "Could not check for updates (offline or unavailable).")
			return nil
		}

		target := updateTarget
		if len(args) == 1 {
			target = args[0]
		}
		announceCLI := func() bool {
			if updater.Compare(rel.Manifest.Version, Version) > 0 {
				return false
			}
			fmt.Fprintf(out, "CLI is up to date (%s).\n", Version)
			return true
		}

		if updateCLIOnly {
			if announceCLI() {
				return nil
			}
			return updater.CLIUpdate(ctx, rel.AssetBaseURL, rel.Manifest, Version, updateYes, "", cmd.InOrStdin(), out)
		}

		droneRequested := updateDroneOnly || updateDroneFlag || target != ""
		if droneRequested {
			addr := resolveTargetOrExit(target)
			client := connectOrExit(addr)
			defer client.Close()
			if err := updater.SyncDrone(ctx, client, rel.AssetBaseURL, rel.Manifest, Version, updateYes, cmd.InOrStdin(), out); err != nil {
				return err
			}
			if updateDroneOnly {
				return nil
			}
			if updateDroneFlag {
				if !announceCLI() {
					fmt.Fprintf(out, "CLI update available: %s (run: pwn4c update --cli-only).\n", rel.Manifest.Version)
				}
				return nil
			}
		}

		if announceCLI() {
			return nil
		}
		return updater.CLIUpdate(ctx, rel.AssetBaseURL, rel.Manifest, Version, updateYes, "", cmd.InOrStdin(), out)
	},
}

func init() {
	updateCmd.Flags().BoolVar(&updateCLIOnly, "cli-only", false, "Only update the CLI")
	updateCmd.Flags().BoolVar(&updateDroneOnly, "drone-only", false, "Only update the drone")
	updateCmd.Flags().BoolVar(&updateYes, "yes", false, "Skip confirmation prompts")
	updateCmd.Flags().BoolVar(&updateDroneFlag, "drone", false, "Alias for --drone-only")
	updateCmd.Flags().StringVar(&updateTarget, "target", "", "Drone IP to sync (defaults to auto-discovery)")
	rootCmd.AddCommand(updateCmd)
}
