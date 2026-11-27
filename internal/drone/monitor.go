package drone

import (
	"fmt"
	"strings"
)

// StartMonitor commands the drone to begin 802.11 monitor mode on channel.
func (c *ControlClient) StartMonitor(channel int) error {
	return c.StartMonitorOpts(channel, false, 0)
}

// StartMonitorOpts starts monitor mode with an optional lifetime. When persist
// is true the radio keeps capturing after this client disconnects; ttlSec > 0
// guarantees the daemon restores the radio even if nobody reconnects.
func (c *ControlClient) StartMonitorOpts(channel int, persist bool, ttlSec int) error {
	params := map[string]interface{}{
		"channel": channel,
	}
	if persist {
		params["persist"] = true
	}
	if ttlSec > 0 {
		params["ttl_sec"] = ttlSec
	}
	resp, err := c.SendCommand("START_MONITOR", params)
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to start monitor")
	}
	return nil
}

// StopMonitor commands the drone to stop monitor mode
func (c *ControlClient) StopMonitor() error {
	resp, err := c.SendCommand("STOP_MONITOR", nil)
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to stop monitor")
	}
	return nil
}

// SetFilter configures classic BPF frame filtering (mgmt_only and/or BSSID)
func (c *ControlClient) SetFilter(mgmtOnly bool, bssid string) error {
	params := map[string]interface{}{
		"mgmt_only": mgmtOnly,
	}
	if bssid != "" {
		params["bssid"] = bssid
	}
	resp, err := c.SendCommand("SET_FILTER", params)
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to set filter")
	}
	return nil
}
