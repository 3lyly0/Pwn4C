package drone

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// TxPowerResult reports what the PA actually accepted. MT7628 clamps high
// requests, so ActualDbm can be lower than RequestedDbm.
type TxPowerResult struct {
	ActualDbm    int  `json:"power_dbm"`
	RequestedDbm int  `json:"requested_dbm"`
	Clamped      bool `json:"clamped"`
	Persisted    bool `json:"persisted"`
}

// MACResult reports the address read back from the driver after SET_MAC.
type MACResult struct {
	MAC          string `json:"mac"`
	RequestedMAC string `json:"requested_mac"`
	Applied      bool   `json:"applied"`
	Persisted    bool   `json:"persisted"`
}

// SetChannel switches current monitor channel
func (c *ControlClient) SetChannel(ctx context.Context, channel int) error {
	ch := int32(channel)
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_SetChannel{SetChannel: &protocolv1.SetChannelParams{Channel: &ch}},
	})
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to set channel")
	}
	return nil
}

// SetTxPower adjusts radio transmission power in dBm, discarding details.
func (c *ControlClient) SetTxPower(ctx context.Context, powerDbm int) error {
	_, err := c.SetTxPowerDetailed(ctx, powerDbm)
	return err
}

// SetTxPowerDetailed adjusts TX power and reports the value the hardware
// actually applied. The old API returned success for a requested 20 dBm even
// when the MT7628 PA clamped at 14 dBm.
func (c *ControlClient) SetTxPowerDetailed(ctx context.Context, powerDbm int) (*TxPowerResult, error) {
	p := int32(powerDbm)
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_SetTxPower{SetTxPower: &protocolv1.SetTxPowerParams{PowerDbm: &p}},
	})
	if err != nil {
		return nil, err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return nil, fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return nil, fmt.Errorf("failed to set tx power")
	}

	var data TxPowerResult
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, fmt.Errorf("unmarshal tx power result: %w", err)
	}
	if data.ActualDbm == 0 {
		data.ActualDbm = powerDbm
	}
	if data.RequestedDbm == 0 {
		data.RequestedDbm = powerDbm
	}
	data.Clamped = data.ActualDbm != data.RequestedDbm
	return &data, nil
}

// RestoreNormal exits monitor mode and restores standard managed Wi-Fi
func (c *ControlClient) RestoreNormal(ctx context.Context) error {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_RestoreNormal{RestoreNormal: &protocolv1.RestoreNormalParams{}},
	})
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to restore normal mode")
	}
	return nil
}

// SetMAC updates the monitor MAC address (or randomizes if empty).
func (c *ControlClient) SetMAC(ctx context.Context, mac string) (string, error) {
	res, err := c.SetMACDetailed(ctx, mac)
	if err != nil {
		return "", err
	}
	return res.MAC, nil
}

// SetMACDetailed updates the MAC and reports what the driver kept plus
// whether the change was persisted to UCI.
func (c *ControlClient) SetMACDetailed(ctx context.Context, mac string) (*MACResult, error) {
	params := &protocolv1.SetMacParams{}
	if mac != "" {
		m := mac
		params.Mac = &m
	}
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_SetMac{SetMac: params},
	})
	if err != nil {
		return nil, err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return nil, fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return nil, fmt.Errorf("failed to set MAC")
	}

	var data MACResult
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, fmt.Errorf("unmarshal set_mac result: %w", err)
	}
	return &data, nil
}

// StartHop commands the drone to autonomously hop across channels with dwellMs
func (c *ControlClient) StartHop(ctx context.Context, channels []int, dwellMs int) error {
	list := make([]int32, len(channels))
	for i, ch := range channels {
		list[i] = int32(ch)
	}
	dwell := int32(dwellMs)
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_HopStart{HopStart: &protocolv1.HopStartParams{
			Channels: list,
			DwellMs:  &dwell,
		}},
	})
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to start channel hopping")
	}
	return nil
}

// StopHop commands the drone to stop autonomous channel hopping
func (c *ControlClient) StopHop(ctx context.Context) error {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_HopStop{HopStop: &protocolv1.HopStopParams{}},
	})
	if err != nil {
		return err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return fmt.Errorf("failed to stop channel hopping")
	}
	return nil
}
