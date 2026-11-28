package protocolv1

import (
	"bytes"
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// CommandOf returns the NDJSON command string for the selected oneof arm and
// the params message to encode under "params".
func CommandOf(req *Request) (string, proto.Message, error) {
	if req == nil {
		return "", nil, fmt.Errorf("nil request")
	}
	switch p := req.Params.(type) {
	case *Request_GetChallenge:
		return arm("GET_CHALLENGE", p.GetChallenge)
	case *Request_Auth:
		return arm("AUTH", p.Auth)
	case *Request_GetStatus:
		return arm("GET_STATUS", p.GetStatus)
	case *Request_StartMonitor:
		return arm("START_MONITOR", p.StartMonitor)
	case *Request_StopMonitor:
		return arm("STOP_MONITOR", p.StopMonitor)
	case *Request_RestoreNormal:
		return arm("RESTORE_NORMAL", p.RestoreNormal)
	case *Request_SetChannel:
		return arm("SET_CHANNEL", p.SetChannel)
	case *Request_SetFilter:
		return arm("SET_FILTER", p.SetFilter)
	case *Request_HopStart:
		return arm("HOP_START", p.HopStart)
	case *Request_HopStop:
		return arm("HOP_STOP", p.HopStop)
	case *Request_SendInjection:
		return arm("SEND_INJECTION", p.SendInjection)
	case *Request_SetTxPower:
		return arm("SET_TX_POWER", p.SetTxPower)
	case *Request_SetMac:
		return arm("SET_MAC", p.SetMac)
	case *Request_Reboot:
		return arm("REBOOT", p.Reboot)
	case *Request_GetDiagnostics:
		return arm("GET_DIAGNOSTICS", p.GetDiagnostics)
	case *Request_GetHandshakes:
		return arm("GET_HANDSHAKES", p.GetHandshakes)
	case *Request_GetClients:
		return arm("GET_CLIENTS", p.GetClients)
	case *Request_StartRogueAp:
		return arm("START_ROGUE_AP", p.StartRogueAp)
	case *Request_StopRogueAp:
		return arm("STOP_ROGUE_AP", p.StopRogueAp)
	case *Request_GetRogueAp:
		return arm("GET_ROGUE_AP", p.GetRogueAp)
	case *Request_WifiScan:
		return arm("WIFI_SCAN", p.WifiScan)
	case *Request_WifiConnect:
		return arm("WIFI_CONNECT", p.WifiConnect)
	case *Request_WifiStatus:
		return arm("WIFI_STATUS", p.WifiStatus)
	case *Request_WifiDisconnect:
		return arm("WIFI_DISCONNECT", p.WifiDisconnect)
	case *Request_Upgrade:
		return arm("UPGRADE", p.Upgrade)
	case *Request_GetCriticalFrames:
		return arm("GET_CRITICAL_FRAMES", p.GetCriticalFrames)
	case *Request_AckCriticalFrames:
		return arm("ACK_CRITICAL_FRAMES", p.AckCriticalFrames)
	default:
		return "", nil, fmt.Errorf("request has no command")
	}
}

func arm(command string, params proto.Message) (string, proto.Message, error) {
	if params == nil {
		return "", nil, fmt.Errorf("%s params message is nil", command)
	}
	return command, params, nil
}

// CommandName returns the command string for the selected params arm.
func CommandName(req *Request) (string, error) {
	name, _, err := CommandOf(req)
	return name, err
}

// RequestFor builds a Request with the named command and the JSON params
// decoded into the matching params message. An unknown command name, or one
// that has no params arm, returns an empty Request (FROBNICATE).
func RequestFor(command string, paramsJSON []byte, id string) (*Request, error) {
	req := &Request{Id: id}
	if command == "FROBNICATE" || command == "" {
		return req, nil
	}
	msg, err := newParams(command)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(paramsJSON)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("{}")) && !bytes.Equal(trimmed, []byte("null")) {
		if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(trimmed, msg); err != nil {
			return nil, err
		}
	}
	if err := setParams(req, command, msg); err != nil {
		return nil, err
	}
	return req, nil
}

func newParams(command string) (proto.Message, error) {
	switch command {
	case "GET_CHALLENGE":
		return &GetChallengeParams{}, nil
	case "AUTH":
		return &AuthParams{}, nil
	case "GET_STATUS":
		return &GetStatusParams{}, nil
	case "START_MONITOR":
		return &StartMonitorParams{}, nil
	case "STOP_MONITOR":
		return &StopMonitorParams{}, nil
	case "RESTORE_NORMAL":
		return &RestoreNormalParams{}, nil
	case "SET_CHANNEL":
		return &SetChannelParams{}, nil
	case "SET_FILTER":
		return &SetFilterParams{}, nil
	case "HOP_START":
		return &HopStartParams{}, nil
	case "HOP_STOP":
		return &HopStopParams{}, nil
	case "SEND_INJECTION":
		return &SendInjectionParams{}, nil
	case "SET_TX_POWER":
		return &SetTxPowerParams{}, nil
	case "SET_MAC":
		return &SetMacParams{}, nil
	case "REBOOT":
		return &RebootParams{}, nil
	case "GET_DIAGNOSTICS":
		return &GetDiagnosticsParams{}, nil
	case "GET_HANDSHAKES":
		return &GetHandshakesParams{}, nil
	case "GET_CLIENTS":
		return &GetClientsParams{}, nil
	case "START_ROGUE_AP":
		return &StartRogueApParams{}, nil
	case "STOP_ROGUE_AP":
		return &StopRogueApParams{}, nil
	case "GET_ROGUE_AP":
		return &GetRogueApParams{}, nil
	case "WIFI_SCAN":
		return &WifiScanParams{}, nil
	case "WIFI_CONNECT":
		return &WifiConnectParams{}, nil
	case "WIFI_STATUS":
		return &WifiStatusParams{}, nil
	case "WIFI_DISCONNECT":
		return &WifiDisconnectParams{}, nil
	case "UPGRADE":
		return &UpgradeParams{}, nil
	case "GET_CRITICAL_FRAMES":
		return &GetCriticalFramesParams{}, nil
	case "ACK_CRITICAL_FRAMES":
		return &AckCriticalFramesParams{}, nil
	default:
		return nil, fmt.Errorf("unknown command %s", command)
	}
}

func setParams(req *Request, command string, msg proto.Message) error {
	switch command {
	case "GET_CHALLENGE":
		req.Params = &Request_GetChallenge{GetChallenge: msg.(*GetChallengeParams)}
	case "AUTH":
		req.Params = &Request_Auth{Auth: msg.(*AuthParams)}
	case "GET_STATUS":
		req.Params = &Request_GetStatus{GetStatus: msg.(*GetStatusParams)}
	case "START_MONITOR":
		req.Params = &Request_StartMonitor{StartMonitor: msg.(*StartMonitorParams)}
	case "STOP_MONITOR":
		req.Params = &Request_StopMonitor{StopMonitor: msg.(*StopMonitorParams)}
	case "RESTORE_NORMAL":
		req.Params = &Request_RestoreNormal{RestoreNormal: msg.(*RestoreNormalParams)}
	case "SET_CHANNEL":
		req.Params = &Request_SetChannel{SetChannel: msg.(*SetChannelParams)}
	case "SET_FILTER":
		req.Params = &Request_SetFilter{SetFilter: msg.(*SetFilterParams)}
	case "HOP_START":
		req.Params = &Request_HopStart{HopStart: msg.(*HopStartParams)}
	case "HOP_STOP":
		req.Params = &Request_HopStop{HopStop: msg.(*HopStopParams)}
	case "SEND_INJECTION":
		req.Params = &Request_SendInjection{SendInjection: msg.(*SendInjectionParams)}
	case "SET_TX_POWER":
		req.Params = &Request_SetTxPower{SetTxPower: msg.(*SetTxPowerParams)}
	case "SET_MAC":
		req.Params = &Request_SetMac{SetMac: msg.(*SetMacParams)}
	case "REBOOT":
		req.Params = &Request_Reboot{Reboot: msg.(*RebootParams)}
	case "GET_DIAGNOSTICS":
		req.Params = &Request_GetDiagnostics{GetDiagnostics: msg.(*GetDiagnosticsParams)}
	case "GET_HANDSHAKES":
		req.Params = &Request_GetHandshakes{GetHandshakes: msg.(*GetHandshakesParams)}
	case "GET_CLIENTS":
		req.Params = &Request_GetClients{GetClients: msg.(*GetClientsParams)}
	case "START_ROGUE_AP":
		req.Params = &Request_StartRogueAp{StartRogueAp: msg.(*StartRogueApParams)}
	case "STOP_ROGUE_AP":
		req.Params = &Request_StopRogueAp{StopRogueAp: msg.(*StopRogueApParams)}
	case "GET_ROGUE_AP":
		req.Params = &Request_GetRogueAp{GetRogueAp: msg.(*GetRogueApParams)}
	case "WIFI_SCAN":
		req.Params = &Request_WifiScan{WifiScan: msg.(*WifiScanParams)}
	case "WIFI_CONNECT":
		req.Params = &Request_WifiConnect{WifiConnect: msg.(*WifiConnectParams)}
	case "WIFI_STATUS":
		req.Params = &Request_WifiStatus{WifiStatus: msg.(*WifiStatusParams)}
	case "WIFI_DISCONNECT":
		req.Params = &Request_WifiDisconnect{WifiDisconnect: msg.(*WifiDisconnectParams)}
	case "UPGRADE":
		req.Params = &Request_Upgrade{Upgrade: msg.(*UpgradeParams)}
	case "GET_CRITICAL_FRAMES":
		req.Params = &Request_GetCriticalFrames{GetCriticalFrames: msg.(*GetCriticalFramesParams)}
	case "ACK_CRITICAL_FRAMES":
		req.Params = &Request_AckCriticalFrames{AckCriticalFrames: msg.(*AckCriticalFramesParams)}
	default:
		return fmt.Errorf("unknown command %s", command)
	}
	return nil
}
