package drone

import (
	"context"
	"fmt"
	"strings"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// StartMonitor commands the drone to begin 802.11 monitor mode on channel.
func (c *ControlClient) StartMonitor(ctx context.Context, channel int) error {
	return c.StartMonitorOpts(ctx, channel, false, 0)
}

// StartMonitorOpts starts monitor mode with an optional lifetime. When persist
// is true the radio keeps capturing after this client disconnects; ttlSec > 0
// guarantees the daemon restores the radio even if nobody reconnects.
func (c *ControlClient) StartMonitorOpts(ctx context.Context, channel int, persist bool, ttlSec int) error {
	ch := int32(channel)
	params := &protocolv1.StartMonitorParams{Channel: &ch}
	if persist {
		t := true
		params.Persist = &t
	}
	if ttlSec > 0 {
		ttl := int32(ttlSec)
		params.TtlSec = &ttl
	}
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_StartMonitor{StartMonitor: params},
	})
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
func (c *ControlClient) StopMonitor(ctx context.Context) error {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_StopMonitor{StopMonitor: &protocolv1.StopMonitorParams{}},
	})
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
func (c *ControlClient) SetFilter(ctx context.Context, mgmtOnly bool, bssid string) error {
	params := &protocolv1.SetFilterParams{MgmtOnly: &mgmtOnly}
	if bssid != "" {
		b := bssid
		params.Bssid = &b
	}
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_SetFilter{SetFilter: params},
	})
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
