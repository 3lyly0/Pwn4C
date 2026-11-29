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
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Check for and install updates",
	Long: `Checks the latest Pwn4C release, verifies its signed manifest, and offers to
replace this CLI binary after checking its SHA-256.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		out := cmd.OutOrStdout()
		rel := updater.Check(ctx, updater.CheckOpts{Force: true, Current: Version})
		if rel == nil {
			fmt.Fprintln(out, "Could not check for updates (offline or unavailable).")
			return nil
		}
		if updateDroneOnly || updateDroneFlag {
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
	rootCmd.AddCommand(updateCmd)
}
