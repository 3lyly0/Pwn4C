package protocolv1

import (
	"fmt"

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
