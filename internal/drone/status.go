package drone

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// StatusData represents telemetry payload in GET_STATUS
type StatusData struct {
	State           string `json:"state"`
	Channel         int    `json:"channel"`
	APChannel       int    `json:"ap_channel"`
	STAChannel      int    `json:"sta_channel"`
	APIface         string `json:"ap_iface"`
	STAIface        string `json:"sta_iface"`
	MAC             string `json:"mac"`
	TXPowerDbm      int    `json:"tx_power_dbm"`
	MonitorActive   bool   `json:"monitor_active"`
	MonitorPersist  bool   `json:"monitor_persist"`
	MonitorTTLSec   int    `json:"monitor_ttl_sec"`
	TxQueueDepth    int    `json:"tx_queue_depth"`
	TxQueueMax      int    `json:"tx_queue_max"`
	UptimeSeconds   int    `json:"uptime_seconds"`
	CPUTempCelsius  int    `json:"cpu_temp_celsius"`
	FreeRAMBytes    int64  `json:"free_ram_bytes"`
	FirmwareVersion string `json:"firmware_version"`
	FwTreeHash      string `json:"fw_tree_hash"`
	DroneID         string `json:"drone_id"`
	RxFrames        uint64 `json:"rx_frames"`
	// TxFrames is the legacy name for the stream sequence: frames captured and
	// streamed to the host, not injected frames. Kept for older firmware.
	TxFrames uint64 `json:"tx_frames"`
	// InjectFrames is the cumulative count of frames the driver accepted for
	// injection. Nil on firmware older than v1.3.3, which did not report it.
	InjectFrames    *uint64 `json:"inject_frames"`
	InjectRequested uint64  `json:"inject_requested"`
	InjectDropped   uint64  `json:"inject_dropped"`
	RingOverruns    uint64  `json:"ring_overruns"`
	InjectFailures  uint64  `json:"inject_failures"`
	KernelDrops     uint32  `json:"kernel_drops"`
	IfaceRecoveries uint64  `json:"iface_recoveries"`
}

// DiagnosticsData represents system health in GET_DIAGNOSTICS
type DiagnosticsData struct {
	KernelVersion  string `json:"kernel_version"`
	UptimeSeconds  int    `json:"uptime_seconds"`
	LoadAverageRaw string `json:"load_average_raw"`
	Memory         struct {
		FreeBytes int64 `json:"free_bytes"`
	} `json:"memory"`
	Wireless struct {
		Interface string `json:"interface"`
		Driver    string `json:"driver"`
		Channel   int    `json:"channel"`
	} `json:"wireless"`
}

// GetStatus queries current drone telemetry
func (c *ControlClient) GetStatus(ctx context.Context) (*StatusData, error) {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_GetStatus{GetStatus: &protocolv1.GetStatusParams{}},
	})
	if err != nil {
		return nil, err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return nil, fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return nil, fmt.Errorf("status error")
	}

	var status StatusData
	if err := json.Unmarshal(resp.Data, &status); err != nil {
		return nil, fmt.Errorf("unmarshal status data: %w", err)
	}
	return &status, nil
}

// GetDiagnostics queries kernel & hardware diagnostics
func (c *ControlClient) GetDiagnostics(ctx context.Context) (*DiagnosticsData, error) {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_GetDiagnostics{GetDiagnostics: &protocolv1.GetDiagnosticsParams{}},
	})
	if err != nil {
		return nil, err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return nil, fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return nil, fmt.Errorf("diagnostics error")
	}

	var diag DiagnosticsData
	if err := json.Unmarshal(resp.Data, &diag); err != nil {
		return nil, fmt.Errorf("unmarshal diagnostics data: %w", err)
	}
	return &diag, nil
}

// Reboot triggers a hardware reboot of the drone
func (c *ControlClient) Reboot(ctx context.Context) error {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_Reboot{Reboot: &protocolv1.RebootParams{}},
	})
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to reboot drone")
	}
	return nil
}
