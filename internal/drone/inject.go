package drone

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// InjectionResult is the SEND_INJECTION payload. Requested counts what the
// caller asked for; Sent is what already left the driver; Pending is still in
// the paced TX ring. A shortfall shows up in Failed instead of being silently
// swallowed by the old 64-slot queue.
type InjectionResult struct {
	Requested  int `json:"frames_requested"`
	Queued     int `json:"frames_queued"`
	Sent       int `json:"frames_sent"`
	Failed     int `json:"frames_failed"`
	Pending    int `json:"frames_pending"`
	QueueDepth int `json:"tx_queue_depth"`
	QueueMax   int `json:"tx_queue_max"`
}

// SendInjection transmits a raw 802.11 frame with radiotap header on the
// active monitor channel. It returns how many frames were transmitted
// immediately, how many are still queued in the drone's paced TX ring, and
// how many were dropped because the ring was full. Queued frames leave the
// air over the next interval_ms milliseconds.
func (c *ControlClient) SendInjection(ctx context.Context, frameHex string, count int, intervalMs int) (sent int, queued int, failed int, err error) {
	res, err := c.InjectFrame(ctx, frameHex, count, intervalMs, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	return res.Sent, res.Queued, res.Failed, nil
}

// InjectFrame is SendInjection with an optional PHY rate override (0 keeps the
// rate already encoded in the radiotap header). The whole burst is accounted
// for: Requested == Sent + Pending + Failed.
func (c *ControlClient) InjectFrame(ctx context.Context, frameHex string, count, intervalMs, rateMbps int) (*InjectionResult, error) {
	frame := frameHex
	n := int32(count)
	interval := int32(intervalMs)
	params := &protocolv1.SendInjectionParams{
		FrameHex:   &frame,
		Count:      &n,
		IntervalMs: &interval,
	}
	if rateMbps > 0 {
		rate := int32(rateMbps)
		params.RateMbps = &rate
	}
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_SendInjection{SendInjection: params},
	})
	if err != nil {
		return nil, err
	}
	if strings.ToLower(resp.Status) != "ok" {
		if resp.Error != nil {
			return nil, fmt.Errorf("%s: %s", resp.Error.Code, resp.Error.Message)
		}
		return nil, fmt.Errorf("failed to inject frame")
	}
	var data InjectionResult
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, fmt.Errorf("unmarshal injection result: %w", err)
	}
	if data.Requested == 0 {
		data.Requested = count
	}
	return &data, nil
}
