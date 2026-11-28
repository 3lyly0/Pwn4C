package cmd

import (
	"bufio"
	"context"
	"fmt"
	"os"

	"github.com/3lyly0/Pwn4C/internal/config"
	"github.com/3lyly0/Pwn4C/internal/console"
	"github.com/spf13/cobra"
)

var (
	shellTarget string
)

var shellCmd = &cobra.Command{
	Use:     "shell [target_ip]",
	Aliases: []string{"console"},
	Short:   "Interactive menu for everything the drone can do, in one session",
	Long: `Opens a single control session and drives the whole drone from a numbered
menu — survey networks, pick one, join it, listen to it, deauth it, harvest its
handshake — without juggling separate commands and reconnects.

Inside the menu, actions that need a network operate on the selected one
(use 'networks' then 'use <#>').`,
	Args: cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		target := shellTarget
		if len(args) > 0 {
			target = args[0]
		}
		target = resolveTargetOrExit(target)
		client := connectOrExit(target)

		status, err := client.GetStatus(context.Background())
		if err == nil {
			fmt.Printf("[+] Session opened: %s @ %s (firmware %s)\n",
				status.DroneID, target, status.FirmwareVersion)
		}

		var prof *config.Profile
		if p, ok, err := loadedProfile(); err != nil {
			fmt.Printf("[!] %v\n", err)
			os.Exit(1)
		} else if ok {
			prof = &p
		}

		console.Run(client, target, bufio.NewReader(os.Stdin), shellOps(), prof)
	},
}

func init() {
	shellCmd.Flags().StringVarP(&shellTarget, "target", "t", "", "Target drone IP (defaults to auto-discovery)")
	rootCmd.AddCommand(shellCmd)
}
