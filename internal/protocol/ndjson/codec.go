package ndjson

import (
	"bytes"
	"encoding/json"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

var paramsJSON = protojson.MarshalOptions{
	UseProtoNames:   true,
	EmitUnpopulated: false,
}

// MarshalParams encodes one params message the way the daemon's json_get_*
// parsers read it: proto field names, zero values only when the caller set
// the optional pointer, no HTML escaping.
func MarshalParams(msg proto.Message) ([]byte, error) {
	if msg == nil {
		return []byte("{}"), nil
	}
	raw, err := paramsJSON.Marshal(msg)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalRequest builds one control line without the trailing newline.
// A params object of {} is omitted.
func MarshalRequest(id, command string, params proto.Message) ([]byte, error) {
	env := struct {
		ID      string          `json:"id"`
		Command string          `json:"command"`
		Params  json.RawMessage `json:"params,omitempty"`
	}{ID: id, Command: command}
	raw, err := MarshalParams(params)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(bytes.TrimSpace(raw), []byte("{}")) {
		env.Params = raw
	}
	return json.Marshal(env)
}
