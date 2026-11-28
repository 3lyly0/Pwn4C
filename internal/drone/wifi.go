package drone

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// WirelessNetwork is one AP entry in a WIFI_SCAN survey response. Hidden
// networks carry an empty SSID with Hidden=true; SSIDLength reports the
// advertised IE length when the AP broadcasts it (many hidden APs do).
type WirelessNetwork struct {
	SSID       string `json:"ssid"`
	BSSID      string `json:"bssid"`
	Channel    int    `json:"channel"`
	SignalDbm  int    `json:"signal_dbm"`
	Hidden     bool   `json:"hidden"`
	SSIDLength int    `json:"ssid_len,omitempty"`
	WPS        bool   `json:"wps,omitempty"`
	WPSState   int    `json:"wps_state,omitempty"`
	WPSDPID    int    `json:"wps_dp_id,omitempty"`
	WPSConfig  int    `json:"wps_config_methods,omitempty"`
	WPSLocked  bool   `json:"wps_locked,omitempty"`
}

type scanResult struct {
	Count    int               `json:"count"`
	DwellMs  int               `json:"dwell_ms"`
	Networks []WirelessNetwork `json:"networks"`
}

// WifiLinkStatus is the WIFI_STATUS payload: the drone's upstream station
// link. Connected means the WPA 4-way handshake completed (or, on older
// daemons, that an address was leased); IP is reported separately so a
// caller can distinguish "joined, waiting for DHCP" from "not joined".
type WifiLinkStatus struct {
	Connected  bool   `json:"connected"`
	Associated bool   `json:"associated"`
	SSID       string `json:"ssid"`
	BSSID      string `json:"bssid"`
	IP         string `json:"ip"`
	Channel    int    `json:"channel"`
	Mode       string `json:"mode"`
	Iface      string `json:"iface"`
	State      string `json:"state"`
	Error      string `json:"error"`
	// ErrorDetail is the supplicant's TEMP-DISABLED reason: WRONG_KEY means
	// the AP rejected the key, CONN_FAILED is an association/timeout problem.
	ErrorDetail string `json:"error_detail"`
	WPAState    string `json:"wpa_state"`
	// Sharing is true when the drone NATs 192.168.4.0/24 behind the station
	// link. Always false on firmware older than v1.4.0.
	Sharing bool `json:"sharing"`
}

// okOrError maps a failed BaseResponse onto a Go error.
func okOrError(resp *BaseResponse, what string) error {
	if strings.ToLower(resp.Status) == "ok" {
		return nil
	}
	if resp.Error != nil {
		return fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
	}
	return fmt.Errorf("%s failed", what)
}

// ScanNetworks surveys nearby access points from the drone's monitor radio.
// dwellMs controls how long the sweep runs per call (daemon clamps it to
// 1s..15s). Networks come back sorted by signal strength, strongest first.
func (c *ControlClient) ScanNetworks(ctx context.Context, dwellMs int) ([]WirelessNetwork, error) {
	dwell := int32(dwellMs)
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_WifiScan{WifiScan: &protocolv1.WifiScanParams{DwellMs: &dwell}},
	})
	if err != nil {
		return nil, err
	}
	if err := okOrError(resp, "WIFI_SCAN"); err != nil {
		return nil, err
	}

	var res scanResult
	if err := json.Unmarshal(resp.Data, &res); err != nil {
		return nil, fmt.Errorf("unmarshal scan result: %w", err)
	}
	return res.Networks, nil
}

// WifiConnect joins the drone to an upstream network. An empty password
// selects an open network; bssid optionally pins a specific AP; encryption
// overrides the default psk2 (allowed: psk2, psk, psk-mixed, sae, sae-mixed).
// share NATs the drone's LAN behind the station link so a host plugged into a
// LAN port reaches the internet. The call returns when the daemon has accepted
// the profile change; WaitWifiConnect reports completion.
func (c *ControlClient) WifiConnect(ctx context.Context, ssid, password, bssid, encryption string, share bool) (AcceptedOp, error) {
	return c.WifiConnectWithMAC(ctx, ssid, password, bssid, encryption, "", share)
}

// WifiConnectWithMAC is WifiConnect with an optional station MAC. The address
// is written to the pwn4c_sta UCI profile so netifd applies it when the
// netdev is created (an ioctl would race with vif creation).
func (c *ControlClient) WifiConnectWithMAC(ctx context.Context, ssid, password, bssid, encryption, mac string, share bool) (AcceptedOp, error) {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_WifiConnect{WifiConnect: wifiConnectParams(ssid, password, bssid, encryption, mac, share)},
	})
	if err != nil {
		return AcceptedOp{}, err
	}
	return acceptedOp(resp, "WIFI_CONNECT")
}

// AcceptedOp is the immediate reply to WIFI_CONNECT or UPGRADE. The operation
// keeps running on the daemon after this reply.
type AcceptedOp struct {
	Accepted   bool   `json:"accepted"`
	Op         string `json:"op"`
	OpID       int32  `json:"op_id"`
	Connecting bool   `json:"connecting"`
	SSID       string `json:"ssid"`
	Share      bool   `json:"share"`
	Mock       bool   `json:"mock"`
	Message    string `json:"message"`
	Rebooting  bool   `json:"rebooting"`
}

type WifiConnectProgress struct {
	ErrorCode   string `json:"error_code"`
	Message     string `json:"message"`
	Mock        bool   `json:"mock"`
	OK          bool   `json:"ok"`
	OpID        int32  `json:"op_id"`
	ProgressPct int32  `json:"progress_pct"`
	Share       bool   `json:"share"`
	SSID        string `json:"ssid"`
	State       string `json:"state"`
	Terminal    bool   `json:"terminal"`
}

func acceptedOp(resp *BaseResponse, what string) (AcceptedOp, error) {
	if err := okOrError(resp, what); err != nil {
		return AcceptedOp{}, err
	}
	var op AcceptedOp
	if err := json.Unmarshal(resp.Data, &op); err != nil {
		return AcceptedOp{}, fmt.Errorf("%s: %w", what, err)
	}
	if !op.Accepted || op.OpID == 0 {
		return AcceptedOp{}, fmt.Errorf("%s: daemon did not accept the operation", what)
	}
	return op, nil
}

func (c *ControlClient) WaitWifiConnect(ctx context.Context, opID int32, onProgress func(WifiConnectProgress)) error {
	return c.waitTerminal(ctx, "WIFI_CONNECT_PROGRESS", func(raw json.RawMessage) (bool, error) {
		var p WifiConnectProgress
		if err := json.Unmarshal(raw, &p); err != nil {
			return false, fmt.Errorf("WIFI_CONNECT_PROGRESS: %w", err)
		}
		if p.OpID != opID {
			return false, nil
		}
		if onProgress != nil {
			onProgress(p)
		}
		if !p.Terminal {
			return false, nil
		}
		if p.OK {
			return true, nil
		}
		if p.ErrorCode != "" {
			return true, fmt.Errorf("%s: %s", p.ErrorCode, p.Message)
		}
		return true, fmt.Errorf("WIFI_CONNECT_PROGRESS: %s", p.State)
	})
}

// wifiConnectParams builds the WIFI_CONNECT payload. Split out so the wire
// format can be asserted without a live drone.
func wifiConnectParams(ssid, password, bssid, encryption, mac string, share bool) *protocolv1.WifiConnectParams {
	params := &protocolv1.WifiConnectParams{
		Ssid:  &ssid,
		Share: &share,
	}
	if password != "" {
		params.Psk = &password
	}
	if bssid != "" {
		params.Bssid = &bssid
	}
	if encryption != "" {
		params.Encryption = &encryption
	}
	if mac != "" {
		params.Mac = &mac
	}
	return params
}

// WifiStatus reports the drone's upstream station link state.
func (c *ControlClient) WifiStatus(ctx context.Context) (*WifiLinkStatus, error) {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_WifiStatus{WifiStatus: &protocolv1.WifiStatusParams{}},
	})
	if err != nil {
		return nil, err
	}
	if err := okOrError(resp, "WIFI_STATUS"); err != nil {
		return nil, err
	}

	var st WifiLinkStatus
	if err := json.Unmarshal(resp.Data, &st); err != nil {
		return nil, fmt.Errorf("unmarshal wifi status: %w", err)
	}
	return &st, nil
}

// WifiDisconnect removes the station profile and returns the radio to the
// boot-safe DOWN state.
func (c *ControlClient) WifiDisconnect(ctx context.Context) error {
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_WifiDisconnect{WifiDisconnect: &protocolv1.WifiDisconnectParams{}},
	})
	if err != nil {
		return err
	}
	return okOrError(resp, "WIFI_DISCONNECT")
}
