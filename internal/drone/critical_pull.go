package drone

import "context"

// CriticalCursor is the host ack watermark for one harvest or monitor job.
// A zero value is valid. The daemon's first sequence is 1.
type CriticalCursor struct {
	LastAcked uint32
	seen      map[uint32]CriticalFrame
}

// Pull reads one page and acks the contiguous run starting at LastAcked+1.
// Frames already acked are ignored. On ack failure the new frames are
// forgotten so the next Pull can return them again.
//
// A lost ACK reply leaves the daemon ahead of the host: the router applied the
// ack but the host never saw the response. When the lowest unacked sequence is
// ahead of LastAcked+1, the cursor jumps to just below it instead of waiting
// forever for a hole that no longer exists (which would fill the 32-slot ring).
func (cur *CriticalCursor) Pull(ctx context.Context, c *ControlClient) ([]CriticalFrame, error) {
	if cur.seen == nil {
		cur.seen = map[uint32]CriticalFrame{}
	}
	page, err := c.GetCriticalFrames(ctx, 4)
	if err != nil {
		return nil, err
	}
	lowest := uint32(0)
	for _, f := range page.Frames {
		if f.Seq == 0 || f.Seq <= cur.LastAcked {
			continue
		}
		if lowest == 0 || f.Seq < lowest {
			lowest = f.Seq
		}
	}
	if lowest > 0 && cur.LastAcked != ^uint32(0) && lowest > cur.LastAcked+1 {
		cur.LastAcked = lowest - 1
		for seq := range cur.seen {
			if seq <= cur.LastAcked {
				delete(cur.seen, seq)
			}
		}
	}
	var fresh []CriticalFrame
	for _, f := range page.Frames {
		if f.Seq == 0 || f.Seq <= cur.LastAcked {
			continue
		}
		if _, ok := cur.seen[f.Seq]; ok {
			continue
		}
		cur.seen[f.Seq] = f
		fresh = append(fresh, f)
	}
	next := cur.LastAcked + 1
	through := cur.LastAcked
	for {
		if _, ok := cur.seen[next]; !ok {
			break
		}
		through = next
		if next == ^uint32(0) {
			break
		}
		next++
	}
	if through >= cur.LastAcked+1 {
		if _, err := c.AckCriticalFrames(ctx, through); err != nil {
			for _, f := range fresh {
				delete(cur.seen, f.Seq)
			}
			return nil, err
		}
		cur.LastAcked = through
		for seq := range cur.seen {
			if seq <= cur.LastAcked {
				delete(cur.seen, seq)
			}
		}
	}
	return fresh, nil
}
