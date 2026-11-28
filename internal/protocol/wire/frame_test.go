package wire

import (
	"bytes"
	"encoding/binary"
	"testing"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
	"google.golang.org/protobuf/proto"
)

func TestMaxFrameMatchesDaemon(t *testing.T) {
	if MaxFrame != 16384 {
		t.Fatal(MaxFrame)
	}
}

func TestRoundTripRequest(t *testing.T) {
	req, err := protocolv1.RequestFor("GET_STATUS", []byte("{}"), "cmd-7")
	if err != nil {
		t.Fatal(err)
	}
	frame := &protocolv1.Frame{Body: &protocolv1.Frame_Request{Request: req}}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, frame); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	n := binary.BigEndian.Uint32(raw[:4])
	if int(n) != len(raw)-4 || n == 0 || n > MaxFrame {
		t.Fatalf("length %d", n)
	}
	got, err := ReadFrame(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.GetRequest().GetId() != "cmd-7" {
		t.Fatal(got.GetRequest().GetId())
	}
	name, err := protocolv1.CommandName(got.GetRequest())
	if err != nil || name != "GET_STATUS" {
		t.Fatalf("command %s %v", name, err)
	}
}

func TestRejectOversize(t *testing.T) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrame+1)
	if _, err := ReadFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("accepted oversize")
	}
	binary.BigEndian.PutUint32(hdr[:], 0)
	if _, err := ReadFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("accepted empty")
	}
}

func TestFrobnicateIsAnEmptyRequest(t *testing.T) {
	req, err := protocolv1.RequestFor("FROBNICATE", nil, "cmd-10")
	if err != nil {
		t.Fatal(err)
	}
	if req.Params != nil || req.Id != "cmd-10" {
		t.Fatalf("%+v", req)
	}
}

func TestDataJSONUsesProtoNames(t *testing.T) {
	raw, err := DataJSON(&protocolv1.StatusData{State: "idle", TxQueueMax: 256})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"state":"idle"`)) || !bytes.Contains(raw, []byte(`"tx_queue_max":256`)) {
		t.Fatalf("%s", raw)
	}
	if !bytes.Contains(raw, []byte(`"ring_overruns":0`)) {
		t.Fatalf("zero field omitted: %s", raw)
	}
}

func TestWriteFrameRejectsABareRequest(t *testing.T) {
	err := WriteFrame(&bytes.Buffer{}, &protocolv1.Request{Id: "x"})
	if err == nil {
		t.Fatal("bare Request was written")
	}
	_ = proto.Message(nil)
}
