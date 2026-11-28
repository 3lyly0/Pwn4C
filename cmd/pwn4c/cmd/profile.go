package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/3lyly0/Pwn4C/internal/config"
	"github.com/spf13/cobra"
)

var (
	profileName     string
	profileBSSID    string
	profileChannels string
	profileBand     string
	profileDwell    int
	profileOut      string
	profilePersist  bool
	profileTTL      int
	profileDroneID  string
	profileNotes    string
)

var profileCmd = &cobra.Command{
	Use:   "profile",
	Short: "Save, load, list, or delete named target profiles",
	Long: `A profile remembers which AP to attack and how: BSSID, channels, band,
dwell time, output directory, persist flag, TTL, and the drone ID.

Profiles live in ~/.config/pwn4c/profiles (or $PWN4C_CONFIG_DIR/profiles) as
plain JSON. Pass --profile <name> to harvest, monitor, hop, or shell to fill in
flags you did not set on the command line.`,
}

var profileListCmd = &cobra.Command{
	Use:   "list",
	Short: "Print one profile name per line",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		profiles, err := config.List()
		if err != nil {
			fmt.Printf("[!] %v\n", err)
			os.Exit(1)
		}
		for _, p := range profiles {
			fmt.Println(p.Name)
		}
	},
}

var profileSaveCmd = &cobra.Command{
	Use:   "save <name>",
	Short: "Save a target profile",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		channels, err := parseProfileChannels(profileChannels)
		if err != nil {
			fmt.Printf("[!] %v\n", err)
			os.Exit(1)
		}
		p := config.Profile{
			Name:      args[0],
			DroneID:   profileDroneID,
			BSSID:     profileBSSID,
			Channels:  channels,
			Band:      profileBand,
			DwellMs:   profileDwell,
			OutputDir: profileOut,
			Persist:   profilePersist,
			TTLSec:    profileTTL,
			Notes:     profileNotes,
		}
		if err := config.Save(p); err != nil {
			fmt.Printf("[!] %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("saved %s\n", p.Name)
	},
}

var profileLoadCmd = &cobra.Command{
	Use:   "load <name>",
	Short: "Print a profile as JSON",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		p, err := config.Load(args[0])
		if err != nil {
			fmt.Printf("[!] %v\n", err)
			os.Exit(1)
		}
		data, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			fmt.Printf("[!] %v\n", err)
			os.Exit(1)
		}
		os.Stdout.Write(append(data, '\n'))
	},
}

var profileDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a target profile",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if err := config.Delete(args[0]); err != nil {
			fmt.Printf("[!] %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("deleted %s\n", args[0])
	},
}

// parseProfileChannels accepts an empty list (meaning "no channel preference")
// and otherwise reuses the hop command's range check.
func parseProfileChannels(list string) ([]int, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	return parseChannelList(list)
}

// loadedProfile resolves the persistent --profile flag. The bool is false when
// no profile was requested.
func loadedProfile() (config.Profile, bool, error) {
	if strings.TrimSpace(profileName) == "" {
		return config.Profile{}, false, nil
	}
	p, err := config.Load(profileName)
	if err != nil {
		return config.Profile{}, false, err
	}
	return p, true, nil
}

// applyHarvestProfile fills only flags the operator did not set explicitly.
func applyHarvestProfile(cmd *cobra.Command, p config.Profile) error {
	if !cmd.Flags().Changed("bssid") && p.BSSID != "" {
		harvestBSSID = p.BSSID
	}
	if !cmd.Flags().Changed("channel") && len(p.Channels) > 0 {
		harvestChannel = p.Channels[0]
	}
	if !cmd.Flags().Changed("out") && p.OutputDir != "" {
		harvestOutput = filepath.Join(p.OutputDir, "hs.hc22000")
	}
	return nil
}

// applyMonitorProfile fills only flags the operator did not set explicitly.
func applyMonitorProfile(cmd *cobra.Command, p config.Profile) error {
	if !cmd.Flags().Changed("channel") && len(p.Channels) > 0 {
		monitorChannel = p.Channels[0]
	}
	if !cmd.Flags().Changed("persist") && p.Persist {
		monitorPersist = true
	}
	if !cmd.Flags().Changed("seconds") && p.TTLSec != 0 {
		monitorSeconds = p.TTLSec
	}
	if !cmd.Flags().Changed("output") && p.OutputDir != "" {
		monitorOutput = filepath.Join(p.OutputDir, "capture.pcap")
	}
	if !cmd.Flags().Changed("channels") && len(p.Channels) > 0 {
		monitorHopChannels = joinChannels(p.Channels)
	}
	if !cmd.Flags().Changed("dwell") && p.DwellMs != 0 {
		monitorHopDwell = p.DwellMs
	}
	return nil
}

// applyHopProfile fills only flags the operator did not set explicitly.
func applyHopProfile(cmd *cobra.Command, p config.Profile) error {
	if !cmd.Flags().Changed("channels") && len(p.Channels) > 0 {
		hopChannels = joinChannels(p.Channels)
	}
	if !cmd.Flags().Changed("dwell") && p.DwellMs != 0 {
		hopDwellMs = p.DwellMs
	}
	return nil
}

func joinChannels(channels []int) string {
	parts := make([]string, len(channels))
	for i, ch := range channels {
		parts[i] = strconv.Itoa(ch)
	}
	return strings.Join(parts, ",")
}

func init() {
	profileSaveCmd.Flags().StringVar(&profileBSSID, "bssid", "", "Target AP BSSID")
	profileSaveCmd.Flags().StringVar(&profileChannels, "channels", "", "Comma-separated channel list (e.g. 1,6,11)")
	profileSaveCmd.Flags().StringVar(&profileBand, "band", "", "Band (only 2.4 is supported)")
	profileSaveCmd.Flags().IntVar(&profileDwell, "dwell", 0, "Channel dwell time in milliseconds")
	profileSaveCmd.Flags().StringVar(&profileOut, "out", "", "Output directory for captures")
	profileSaveCmd.Flags().BoolVar(&profilePersist, "persist", false, "Keep capturing after the control connection drops")
	profileSaveCmd.Flags().IntVar(&profileTTL, "ttl", 0, "Monitor TTL in seconds")
	profileSaveCmd.Flags().StringVar(&profileDroneID, "drone-id", "", "Narrow discovery to this drone ID")
	profileSaveCmd.Flags().StringVar(&profileNotes, "notes", "", "Free-form note")

	profileCmd.AddCommand(profileListCmd, profileSaveCmd, profileLoadCmd, profileDeleteCmd)
	rootCmd.AddCommand(profileCmd)
}
