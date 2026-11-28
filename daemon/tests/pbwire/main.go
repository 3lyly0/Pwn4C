package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"github.com/3lyly0/Pwn4C/internal/protocol/wire"
	"google.golang.org/protobuf/encoding/protojson"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: pbwire encode-request|decode")
		os.Exit(2)
	}
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	switch os.Args[1] {
	case "encode-request":
		err = encodeRequest(in)
	case "decode":
		err = decode(in)
	default:
		err = fmt.Errorf("unknown mode %s", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func encodeRequest(in []byte) error {
	var env struct {
		ID      string          `json:"id"`
		Command string          `json:"command"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(in, &env); err != nil {
		return err
	}
	req, err := protocolv1.RequestFor(env.Command, env.Params, env.ID)
	if err != nil {
		return err
	}
	frame := &protocolv1.Frame{Body: &protocolv1.Frame_Request{Request: req}}
	return wire.WriteFrame(os.Stdout, frame)
}

func decode(in []byte) error {
	frame, err := wire.ReadFrame(bytes.NewReader(in))
	if err != nil {
		return err
	}
	var out []byte
	switch b := frame.Body.(type) {
	case *protocolv1.Frame_Request:
		out, err = requestJSON(b.Request)
	case *protocolv1.Frame_Response:
		out, err = responseJSON(b.Response)
	case *protocolv1.Frame_Event:
		out, err = eventJSON(b.Event)
	default:
		return fmt.Errorf("empty frame")
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out)
	return err
}

func requestJSON(req *protocolv1.Request) ([]byte, error) {
	if req.GetParams() == nil {
		return json.Marshal(map[string]any{
			"id": req.GetId(), "command": "", "params": map[string]any{},
		})
	}
	name, params, err := protocolv1.CommandOf(req)
	if err != nil {
		return nil, err
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(params)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": req.GetId(), "command": name, "params": json.RawMessage(raw),
	})
}

func responseJSON(resp *protocolv1.Response) ([]byte, error) {
	status := wire.StatusString(resp.GetStatus())
	if resp.GetStatus() == protocolv1.Status_STATUS_ERROR {
		return json.Marshal(map[string]any{
			"id": resp.GetId(), "status": "error",
			"error": map[string]string{
				"code": resp.GetError().GetCode(), "message": resp.GetError().GetMessage(),
			},
		})
	}
	raw, err := wire.DataJSON(wire.ResponseData(resp))
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		ID     string          `json:"id"`
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}{ID: resp.GetId(), Status: status, Data: raw})
}

func eventJSON(ev *protocolv1.Event) ([]byte, error) {
	raw, err := wire.DataJSON(wire.EventData(ev))
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		ID    any             `json:"id"`
		Event string          `json:"event"`
		Data  json.RawMessage `json:"data"`
	}{ID: nil, Event: ev.GetEvent(), Data: raw})
}
