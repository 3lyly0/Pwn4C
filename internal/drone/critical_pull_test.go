package drone

import (
	"bufio"
	"context"
	"net"
	"testing"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

func TestCriticalCursorAcksContiguousAndSkipsOld(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotAck := make(chan uint32, 2)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Page: seq 1 and 3. Seq 2 is the hole, so the cursor acks through 1 only.
		id, _ := readReq(t, c)
		writeFrame(t, c, critPage(id, 1, 3))
		id, req := readReq(t, c)
		if req.GetAckCriticalFrames() != nil {
			gotAck <- req.GetAckCriticalFrames().GetThroughSeq()
		}
		writeFrame(t, c, critAck(id, 1, 1))
		// Seq 2 fills the hole. Seq 3 is already stored, so the ack runs through 3.
		id, _ = readReq(t, c)
		writeFrame(t, c, critPage(id, 2))
		id, req = readReq(t, c)
		if req.GetAckCriticalFrames() != nil {
			gotAck <- req.GetAckCriticalFrames().GetThroughSeq()
		}
		writeFrame(t, c, critAck(id, 3, 0))
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	var cur CriticalCursor
	fresh, err := cur.Pull(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if cur.LastAcked != 1 || len(fresh) != 2 || fresh[0].Seq != 1 || fresh[1].Seq != 3 {
		t.Fatalf("first pull acked=%d fresh=%+v", cur.LastAcked, fresh)
	}
	fresh, err = cur.Pull(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if cur.LastAcked != 3 || len(fresh) != 1 || fresh[0].Seq != 2 {
		t.Fatalf("second pull acked=%d fresh=%+v", cur.LastAcked, fresh)
	}
	if seq := <-gotAck; seq != 1 {
		t.Fatalf("first ack = %d", seq)
	}
	if seq := <-gotAck; seq != 3 {
		t.Fatalf("second ack = %d", seq)
	}
}

func critPage(id string, seqs ...uint32) *protocolv1.Frame {
	frames := make([]*protocolv1.CriticalFrame, len(seqs))
	for i, seq := range seqs {
		frames[i] = &protocolv1.CriticalFrame{Seq: seq, Kind: "eapol", Channel: 6, FrameLen: 4, FrameHex: "aabbccdd"}
	}
	return &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
		Id: id, Status: protocolv1.Status_STATUS_OK,
		Data: &protocolv1.Response_CriticalFrames{CriticalFrames: &protocolv1.CriticalFramesData{
			Pending: uint32(len(seqs)), Returned: uint32(len(seqs)), Frames: frames,
		}},
	}}}
}

func critAck(id string, through, pending uint32) *protocolv1.Frame {
	return &protocolv1.Frame{Body: &protocolv1.Frame_Response{Response: &protocolv1.Response{
		Id: id, Status: protocolv1.Status_STATUS_OK,
		Data: &protocolv1.Response_AckCriticalFrames{AckCriticalFrames: &protocolv1.AckCriticalFramesData{
			AckedThrough: through, Pending: pending,
		}},
	}}}
}

func TestCriticalCursorSkipsAlreadyAcked(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotAck := make(chan uint32, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		id, _ := readReq(t, c)
		writeFrame(t, c, critPage(id, 2, 3))
		id, req := readReq(t, c)
		if req.GetAckCriticalFrames() != nil {
			gotAck <- req.GetAckCriticalFrames().GetThroughSeq()
		}
		writeFrame(t, c, critAck(id, 3, 0))
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &ControlClient{conn: conn, reader: bufio.NewReader(conn)}
	defer client.Close()
	cur := CriticalCursor{LastAcked: 2}
	fresh, err := cur.Pull(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if cur.LastAcked != 3 || len(fresh) != 1 || fresh[0].Seq != 3 {
		t.Fatalf("acked=%d fresh=%+v", cur.LastAcked, fresh)
	}
	select {
	case seq := <-gotAck:
		if seq != 3 {
			t.Fatalf("ack through = %d", seq)
		}
	default:
		t.Fatal("no ack")
	}
}
