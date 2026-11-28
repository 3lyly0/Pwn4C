package console

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

func (s *shellState) launch(kind Kind, run func(ctx context.Context, log func(string), setProgress func(string)) error) {
	snap, err := s.jobs.Start(kind, run)
	if err != nil {
		s.printf("[!] %v\n", err)
		return
	}
	s.printf("[*] started %s %s. `attach %s` follows it. `kill %s` cancels it.\n",
		snap.ID, snap.Kind, snap.ID, snap.ID)
}

func (s *shellState) startHarvest(channel int, bssid, outPath string, timeout int, kick bool) {
	client := s.client
	ops := s.ops
	s.launch(KindHarvest, func(ctx context.Context, log func(string), setProgress func(string)) error {
		bg := context.Background()
		st, err := client.GetStatus(bg)
		if err != nil {
			return err
		}
		weStarted := false
		if !st.MonitorActive {
			if err := client.StartMonitorOpts(bg, channel, true, timeout); err != nil {
				return err
			}
			weStarted = true
		} else if st.Channel != channel {
			if err := client.SetChannel(bg, channel); err != nil {
				return err
			}
		}
		if weStarted {
			defer func() { _ = client.StopMonitor(context.Background()) }()
		}
		_ = client.SetFilter(bg, false, "")
		if kick && bssid != "" {
			ops.RunHarvestDeauth(client, bssid, "ff:ff:ff:ff:ff:ff", channel, 5)
		}
		var cur localCursor
		seenUnit := map[string]bool{}
		var units []drone.Handshake
		deadline := time.Now().Add(time.Duration(timeout) * time.Second)
		log("handshake bytes come from the TCP critical-frame channel")
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			fresh, err := cur.Pull(bg, client)
			if err != nil {
				return err
			}
			if len(fresh) > 0 {
				log(fmt.Sprintf("critical frames +%d, acked through %d", len(fresh), cur.LastAcked))
			}
			page, err := client.GetAllHandshakes(bg)
			if err != nil {
				return err
			}
			for _, h := range page {
				if bssid != "" && !strings.EqualFold(h.BSSID, bssid) {
					continue
				}
				key := handshakeKey(h)
				if seenUnit[key] {
					continue
				}
				seenUnit[key] = true
				units = append(units, h)
				log(fmt.Sprintf("%s %s ssid=%q", h.BSSID, h.STA, h.SSID))
			}
			setProgress(fmt.Sprintf("acked=%d units=%d", cur.LastAcked, len(units)))
			if len(units) > 0 {
				return ops.WriteHarvest(units, outPath)
			}
			if time.Now().After(deadline) {
				ops.PrintHarvestHints()
				return fmt.Errorf("no handshake captured")
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	})
}

func handshakeKey(h drone.Handshake) string {
	if h.HasPMKID() {
		return strings.ToLower(h.BSSID) + "|" + strings.ToLower(h.STA) + "|pmkid|" + strings.ToLower(h.PMKID)
	}
	return strings.ToLower(h.BSSID) + "|" + strings.ToLower(h.STA) + "|mic|" + strings.ToLower(h.MIC)
}

func (s *shellState) startMonitor(channel int, bssid, outPath string, persist bool, ttlSec int) {
	client := s.client
	s.launch(KindMonitor, func(ctx context.Context, log func(string), setProgress func(string)) error {
		bg := context.Background()
		if err := client.StartMonitorOpts(bg, channel, persist, ttlSec); err != nil {
			return err
		}
		if !persist {
			defer func() { _ = client.StopMonitor(context.Background()) }()
		}
		if bssid != "" {
			_ = client.SetFilter(bg, false, bssid)
		} else {
			_ = client.SetFilter(bg, false, "")
		}
		log(fmt.Sprintf("monitor channel %d persist=%t ttl=%d -> %s", channel, persist, ttlSec, outPath))
		var cur localCursor
		frames := 0
		for {
			if err := ctx.Err(); err != nil {
				if persist {
					log("left the radio in persist monitor")
				}
				return err
			}
			fresh, err := cur.Pull(bg, client)
			if err != nil {
				return err
			}
			frames += len(fresh)
			setProgress(fmt.Sprintf("frames=%d acked=%d", frames, cur.LastAcked))
			select {
			case <-ctx.Done():
				if persist {
					log("left the radio in persist monitor")
				}
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	})
}

func (s *shellState) startHop(channels []int, dwellMs int) {
	client := s.client
	s.launch(KindHopper, func(ctx context.Context, log func(string), setProgress func(string)) error {
		bg := context.Background()
		st, err := client.GetStatus(bg)
		if err != nil {
			return err
		}
		if !st.MonitorActive {
			if err := client.StartMonitor(bg, channels[0]); err != nil {
				return err
			}
		}
		if err := client.StartHop(bg, channels, dwellMs); err != nil {
			return err
		}
		setProgress(fmt.Sprintf("channels=%v dwell=%dms", channels, dwellMs))
		log(fmt.Sprintf("hopping %v", channels))
		<-ctx.Done()
		_ = client.StopHop(context.Background())
		return ctx.Err()
	})
}

func (s *shellState) startWifiConnect(ssid, password string, hidden bool) {
	client := s.client
	s.launch(KindWifiConnect, func(ctx context.Context, log func(string), setProgress func(string)) error {
		bg := context.Background()
		log(fmt.Sprintf("joining %q", ssid))
		if hidden {
			log("SSID was hidden; the drone will scan for it by name")
		}
		op, err := client.WifiConnect(bg, ssid, password, "", "", true)
		if err != nil {
			return err
		}
		waitCtx, cancel := context.WithCancel(bg)
		defer cancel()
		go func() {
			select {
			case <-ctx.Done():
				cancel()
			case <-waitCtx.Done():
			}
		}()
		err = client.WaitWifiConnect(waitCtx, op.OpID, func(p drone.WifiConnectProgress) {
			setProgress(fmt.Sprintf("%s %d%%", p.State, p.ProgressPct))
			log(fmt.Sprintf("%s (%d%%)", p.State, p.ProgressPct))
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	})
}

func (s *shellState) startUpgrade(imagePath string) {
	client := s.client
	target := s.target
	s.launch(KindUpgrade, func(ctx context.Context, log func(string), setProgress func(string)) error {
		size, sum, err := drone.ComputeImageMeta(imagePath)
		if err != nil {
			return err
		}
		localIP, err := drone.LocalIPFor(target)
		if err != nil {
			return err
		}
		server, err := drone.StartImageServer(imagePath)
		if err != nil {
			return err
		}
		defer server.Close()
		imageURL := fmt.Sprintf("http://%s:%d/image", localIP, server.Port())
		log(fmt.Sprintf("serving %s", imageURL))
		bg := context.Background()
		op, err := client.Upgrade(bg, imageURL, size, sum)
		if err != nil {
			return err
		}
		waitCtx, cancel := context.WithCancel(bg)
		defer cancel()
		go func() {
			select {
			case <-ctx.Done():
				cancel()
			case <-waitCtx.Done():
			}
		}()
		err = client.WaitUpgrade(waitCtx, op.OpID, func(p drone.UpgradeProgress) {
			setProgress(fmt.Sprintf("%s %d%%", p.State, p.ProgressPct))
			log(fmt.Sprintf("%s %d%% (%d/%d)", p.State, p.ProgressPct, p.BytesDone, p.BytesTotal))
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	})
}

type localCursor struct {
	LastAcked uint32
	seen      map[uint32]drone.CriticalFrame
}

func (cur *localCursor) Pull(ctx context.Context, c *drone.ControlClient) ([]drone.CriticalFrame, error) {
	if cur.seen == nil {
		cur.seen = map[uint32]drone.CriticalFrame{}
	}
	page, err := c.GetCriticalFrames(ctx, 4)
	if err != nil {
		return nil, err
	}
	var fresh []drone.CriticalFrame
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
