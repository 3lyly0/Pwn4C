package drone

import (
	"context"
	"encoding/json"
	"fmt"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// CriticalFrame is one unacked RadioTap frame from GET_CRITICAL_FRAMES.
// Kind is "pmkid" or "eapol". FrameHex is lowercase hex of the captured bytes.
type CriticalFrame struct {
	Seq      uint32 `json:"seq"`
	Kind     string `json:"kind"`
	Channel  int    `json:"channel"`
	FrameLen int    `json:"frame_len"`
	FrameHex string `json:"frame_hex"`
}

// CriticalFramesData is one page of the critical ring. Pending is the
// unacked count, not just this page. Pulling does not free slots.
type CriticalFramesData struct {
	Pending  uint32          `json:"pending"`
	Dropped  uint32          `json:"dropped"`
	Returned uint32          `json:"returned"`
	Frames   []CriticalFrame `json:"frames"`
}

// AckCriticalFramesData is the ACK_CRITICAL_FRAMES reply.
type AckCriticalFramesData struct {
	AckedThrough uint32 `json:"acked_through"`
	Pending      uint32 `json:"pending"`
	Dropped      uint32 `json:"dropped"`
}

func clampCriticalLimit(limit int) int32 {
	if limit < 1 || limit > 4 {
		return 4
	}
	return int32(limit)
}

// GetCriticalFrames pulls up to limit unacked critical frames. The daemon
// keeps them until AckCriticalFrames.
func (c *ControlClient) GetCriticalFrames(ctx context.Context, limit int) (*CriticalFramesData, error) {
	lim := clampCriticalLimit(limit)
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_GetCriticalFrames{
			GetCriticalFrames: &protocolv1.GetCriticalFramesParams{Limit: &lim},
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Status != "ok" {
		if resp.Error != nil {
			return nil, fmt.Errorf("GET_CRITICAL_FRAMES: %s: %s", resp.Error.Code, resp.Error.Message)
		}
		return nil, fmt.Errorf("GET_CRITICAL_FRAMES failed with status %q", resp.Status)
	}
	var out CriticalFramesData
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		return nil, fmt.Errorf("decode GET_CRITICAL_FRAMES: %w", err)
	}
	return &out, nil
}

// AckCriticalFrames frees every stored slot with seq <= throughSeq.
func (c *ControlClient) AckCriticalFrames(ctx context.Context, throughSeq uint32) (*AckCriticalFramesData, error) {
	seq := throughSeq
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_AckCriticalFrames{
			AckCriticalFrames: &protocolv1.AckCriticalFramesParams{ThroughSeq: &seq},
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Status != "ok" {
		if resp.Error != nil {
			return nil, fmt.Errorf("ACK_CRITICAL_FRAMES: %s: %s", resp.Error.Code, resp.Error.Message)
		}
		return nil, fmt.Errorf("ACK_CRITICAL_FRAMES failed with status %q", resp.Status)
	}
	var out AckCriticalFramesData
	if err := json.Unmarshal(resp.Data, &out); err != nil {
		return nil, fmt.Errorf("decode ACK_CRITICAL_FRAMES: %w", err)
	}
	return &out, nil
}
