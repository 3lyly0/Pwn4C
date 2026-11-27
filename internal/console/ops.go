package console

import (
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

// FloodJob is the shell's view of one flood. console_bridge.go copies it
// into the unexported floodOptions value runFlood already takes.
type FloodJob struct {
	Label    string
	Channel  int
	Total    int
	Duration time.Duration
	Interval time.Duration
	Rate     float64
	Build    func(i int) (string, error)
}

// TwinJob is the shell's view of one evil-twin session. NoMonitor stays
// false for the menu; the CLI's --no-monitor path does not go through here.
type TwinJob struct {
	SSID       string
	BSSID      string
	Channel    int
	Passphrase string
	Hidden     bool
	Kick       bool
	KickCount  int
	Duration   time.Duration
	NoMonitor  bool
}

// Ops holds the package-cmd helpers the menu already calls. The menu does
// not import cmd, and those helpers stay unexported.
type Ops struct {
	PrintNetworkTable  func(nets []drone.WirelessNetwork)
	IsBroadcastMAC     func(mac string) bool
	IsGroupMAC         func(mac string) bool
	ReadInjectFrames   func(client *drone.ControlClient) (uint64, bool)
	WaitForTxDrain     func(client *drone.ControlClient, maxWait time.Duration) error
	ReportTxDelta      func(client *drone.ControlClient, before uint64, beforeOK bool, expected int)
	WaitForInterrupt   func()
	RunHarvestDeauth   func(client *drone.ControlClient, bssid, clientMAC string, channel, count int)
	CollectHandshakes  func(client *drone.ControlClient, channel int, bssid string, timeout int, all bool) []drone.Handshake
	PrintHarvestHints  func()
	WriteHarvest       func(units []drone.Handshake, path string) error
	CollectClients     func(client *drone.ControlClient, channel, seconds int) []drone.Client
	FilterClients      func(stations []drone.Client) []drone.Client
	PrintClientTable   func(stations []drone.Client, channel int)
	RunFlood           func(client *drone.ControlClient, job FloodJob) (sent int, failed int, err error)
	RunEvilTwin        func(client *drone.ControlClient, job TwinJob) ([]drone.Handshake, error)
	PrintEvilTwinHints func(wpa bool)
	ParseChannelList   func(list string) ([]int, error)
}
