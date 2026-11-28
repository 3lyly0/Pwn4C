package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const MaxFrame = 16384

var dataJSON = protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}

func WriteFrame(w io.Writer, msg proto.Message) error {
	frame, ok := msg.(*protocolv1.Frame)
	if !ok || frame == nil || frame.Body == nil {
		return fmt.Errorf("wire write requires a Frame with a body")
	}
	payload, err := proto.Marshal(frame)
	if err != nil {
		return err
	}
	if len(payload) == 0 || len(payload) > MaxFrame {
		return fmt.Errorf("frame length %d", len(payload))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func ReadFrame(r io.Reader) (*protocolv1.Frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return nil, fmt.Errorf("frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	frame := &protocolv1.Frame{}
	if err := proto.Unmarshal(buf, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func DataJSON(msg proto.Message) (json.RawMessage, error) {
	if msg == nil {
		return json.RawMessage([]byte("{}")), nil
	}
	raw, err := dataJSON.Marshal(msg)
	if err != nil {
		return nil, err
	}
	// protojson quotes 64-bit integers because proto3 JSON requires it. The
	// drone structs decode these fields as Go integers, so unquote them.
	fixed, err := normalizeInt64(msg.ProtoReflect().Descriptor(), raw)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(fixed), nil
}

func normalizeInt64(md protoreflect.MessageDescriptor, raw json.RawMessage) (json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true
	fields := md.Fields()
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		key := string(f.Name())
		v, ok := obj[key]
		if !ok {
			continue
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		kb, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		nv, err := normalizeField(f, v)
		if err != nil {
			return nil, err
		}
		buf.Write(nv)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func normalizeField(f protoreflect.FieldDescriptor, raw json.RawMessage) (json.RawMessage, error) {
	if f.IsList() {
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		buf.WriteByte('[')
		for i, v := range arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			nv, err := normalizeValue(f, v)
			if err != nil {
				return nil, err
			}
			buf.Write(nv)
		}
		buf.WriteByte(']')
		return buf.Bytes(), nil
	}
	return normalizeValue(f, raw)
}

func normalizeValue(f protoreflect.FieldDescriptor, raw json.RawMessage) (json.RawMessage, error) {
	if string(bytes.TrimSpace(raw)) == "null" {
		return raw, nil
	}
	switch f.Kind() {
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return raw, nil
		}
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			if _, uerr := strconv.ParseUint(s, 10, 64); uerr != nil {
				return raw, nil
			}
		}
		return json.RawMessage(s), nil
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return normalizeInt64(f.Message(), raw)
	default:
		return raw, nil
	}
}

func StatusString(s protocolv1.Status) string {
	if s == protocolv1.Status_STATUS_OK {
		return "ok"
	}
	return "error"
}

func ResponseData(resp *protocolv1.Response) proto.Message {
	if resp == nil {
		return nil
	}
	switch d := resp.Data.(type) {
	case *protocolv1.Response_Challenge:
		return d.Challenge
	case *protocolv1.Response_Auth:
		return d.Auth
	case *protocolv1.Response_StatusData:
		return d.StatusData
	case *protocolv1.Response_StartMonitor:
		return d.StartMonitor
	case *protocolv1.Response_StopMonitor:
		return d.StopMonitor
	case *protocolv1.Response_RestoreNormal:
		return d.RestoreNormal
	case *protocolv1.Response_SetChannel:
		return d.SetChannel
	case *protocolv1.Response_SetFilter:
		return d.SetFilter
	case *protocolv1.Response_HopStart:
		return d.HopStart
	case *protocolv1.Response_HopStop:
		return d.HopStop
	case *protocolv1.Response_Injection:
		return d.Injection
	case *protocolv1.Response_TxPower:
		return d.TxPower
	case *protocolv1.Response_Mac:
		return d.Mac
	case *protocolv1.Response_Reboot:
		return d.Reboot
	case *protocolv1.Response_Diagnostics:
		return d.Diagnostics
	case *protocolv1.Response_Handshakes:
		return d.Handshakes
	case *protocolv1.Response_Clients:
		return d.Clients
	case *protocolv1.Response_RogueAp:
		return d.RogueAp
	case *protocolv1.Response_WifiScan:
		return d.WifiScan
	case *protocolv1.Response_WifiConnect:
		return d.WifiConnect
	case *protocolv1.Response_WifiStatus:
		return d.WifiStatus
	case *protocolv1.Response_WifiDisconnect:
		return d.WifiDisconnect
	case *protocolv1.Response_Upgrade:
		return d.Upgrade
	case *protocolv1.Response_CriticalFrames:
		return d.CriticalFrames
	case *protocolv1.Response_AckCriticalFrames:
		return d.AckCriticalFrames
	default:
		return nil
	}
}

func EventData(ev *protocolv1.Event) proto.Message {
	if ev == nil {
		return nil
	}
	switch d := ev.Data.(type) {
	case *protocolv1.Event_BufferOverflow:
		return d.BufferOverflow
	case *protocolv1.Event_WifiConnectProgress:
		return d.WifiConnectProgress
	case *protocolv1.Event_UpgradeProgress:
		return d.UpgradeProgress
	case *protocolv1.Event_CriticalFrame:
		return d.CriticalFrame
	default:
		return nil
	}
}
