package cmd

import (
	"github.com/3lyly0/Pwn4C/internal/console"
	"github.com/3lyly0/Pwn4C/internal/drone"
)

func shellOps() console.Ops {
	return console.Ops{
		PrintNetworkTable:  printNetworkTable,
		IsBroadcastMAC:     isBroadcastMAC,
		IsGroupMAC:         isGroupMAC,
		ReadInjectFrames:   readInjectFrames,
		WaitForTxDrain:     waitForTxDrain,
		ReportTxDelta:      reportTxDelta,
		WaitForInterrupt:   waitForInterrupt,
		RunHarvestDeauth:   runHarvestDeauth,
		CollectHandshakes:  collectHandshakes,
		PrintHarvestHints:  printHarvestHints,
		WriteHarvest:       writeHarvest,
		CollectClients:     collectClients,
		FilterClients:      filterClients,
		PrintClientTable:   printClientTable,
		PrintEvilTwinHints: printEvilTwinHints,
		ParseChannelList:   parseChannelList,
		RunFlood: func(client *drone.ControlClient, job console.FloodJob) (int, int, error) {
			return runFlood(client, floodOptions{
				label:    job.Label,
				channel:  job.Channel,
				total:    job.Total,
				duration: job.Duration,
				interval: job.Interval,
				rate:     job.Rate,
				build:    job.Build,
			})
		},
		RunEvilTwin: func(client *drone.ControlClient, job console.TwinJob) ([]drone.Handshake, error) {
			return runEvilTwinSession(client, evilTwinOptions{
				ssid:       job.SSID,
				bssid:      job.BSSID,
				channel:    job.Channel,
				passphrase: job.Passphrase,
				hidden:     job.Hidden,
				kick:       job.Kick,
				kickCount:  job.KickCount,
				duration:   job.Duration,
				noMonitor:  job.NoMonitor,
			})
		},
	}
}
