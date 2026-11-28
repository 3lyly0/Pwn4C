package drone

import (
	"bufio"
	"context"
	"net"
	"testing"
)

func TestCriticalCursorRecoversFromLostAckGap(t *testing.T) {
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
		// The host last acked 2, but the daemon's ACK reply was lost and it
		// already dropped 3 and 4. The next page starts at 5.
		id, _ := readReq(t, c)
		writeFrame(t, c, critPage(id, 5))
		id, req := readReq(t, c)
		if req.GetAckCriticalFrames() != nil {
			gotAck <- req.GetAckCriticalFrames().GetThroughSeq()
		}
		writeFrame(t, c, critAck(id, 5, 0))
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
	if cur.LastAcked != 5 {
		t.Fatalf("LastAcked = %d, want 5 after gap recovery", cur.LastAcked)
	}
	if len(fresh) != 1 || fresh[0].Seq != 5 {
		t.Fatalf("fresh = %+v, want just seq 5", fresh)
	}
	if seq := <-gotAck; seq != 5 {
		t.Fatalf("ack through = %d, want 5", seq)
	}
}
