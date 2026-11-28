package console

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/3lyly0/Pwn4C/internal/drone"
)

// cleanupContext bounds a radio-restoring RPC after a job has been killed. The
// job context is already canceled at that point, so cleanup uses a fresh short
// deadline instead of skipping the restore entirely.
func cleanupContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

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
	session := s.session
	ops := s.ops
	s.launch(KindHarvest, func(ctx context.Context, log func(string), setProgress func(string)) error {
		var st *drone.StatusData
		err := session.Once(ctx, func(c *drone.ControlClient) error {
			var err error
			st, err = c.GetStatus(ctx)
			return err
		})
		if err != nil {
			return err
		}
		weStarted := false
		if !st.MonitorActive {
			if err := session.Once(ctx, func(c *drone.ControlClient) error {
				return c.StartMonitorOpts(ctx, channel, true, timeout)
			}); err != nil {
				return err
			}
			weStarted = true
		} else if st.Channel != channel {
			if err := session.Once(ctx, func(c *drone.ControlClient) error {
				return c.SetChannel(ctx, channel)
			}); err != nil {
				return err
			}
		}
		if weStarted {
			defer func() {
				cctx, cancel := cleanupContext()
				defer cancel()
				_ = session.Once(cctx, func(c *drone.ControlClient) error {
					return c.StopMonitor(cctx)
				})
			}()
		}
		_ = session.Once(ctx, func(c *drone.ControlClient) error {
			return c.SetFilter(ctx, false, "")
		})
		if kick && bssid != "" {
			if c := session.Current(); c != nil {
				ops.RunHarvestDeauth(c, bssid, "ff:ff:ff:ff:ff:ff", channel, 5)
			}
		}
		var cur drone.CriticalCursor
		seenUnit := map[string]bool{}
		var units []drone.Handshake
		deadline := time.Now().Add(time.Duration(timeout) * time.Second)
		log("handshake bytes come from the TCP critical-frame channel")
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			var fresh []drone.CriticalFrame
			err := session.Call(ctx, func(c *drone.ControlClient) error {
				var err error
				fresh, err = cur.Pull(ctx, c)
				return err
			})
			if err != nil {
				return err
			}
			if len(fresh) > 0 {
				log(fmt.Sprintf("critical frames +%d, acked through %d", len(fresh), cur.LastAcked))
			}
			var page []drone.Handshake
			err = session.Call(ctx, func(c *drone.ControlClient) error {
				var err error
				page, err = c.GetAllHandshakes(ctx)
				return err
			})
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
	session := s.session
	s.launch(KindMonitor, func(ctx context.Context, log func(string), setProgress func(string)) error {
		if err := session.Once(ctx, func(c *drone.ControlClient) error {
			return c.StartMonitorOpts(ctx, channel, persist, ttlSec)
		}); err != nil {
			return err
		}
		if !persist {
			defer func() {
				cctx, cancel := cleanupContext()
				defer cancel()
				_ = session.Once(cctx, func(c *drone.ControlClient) error {
					return c.StopMonitor(cctx)
				})
			}()
		}
		_ = session.Once(ctx, func(c *drone.ControlClient) error {
			return c.SetFilter(ctx, false, bssid)
		})
		log(fmt.Sprintf("monitor channel %d persist=%t ttl=%d -> %s", channel, persist, ttlSec, outPath))
		var cur drone.CriticalCursor
		frames := 0
		for {
			if err := ctx.Err(); err != nil {
				if persist {
					log("left the radio in persist monitor")
				}
				return err
			}
			var fresh []drone.CriticalFrame
			err := session.Call(ctx, func(c *drone.ControlClient) error {
				var err error
				fresh, err = cur.Pull(ctx, c)
				return err
			})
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
	session := s.session
	s.launch(KindHopper, func(ctx context.Context, log func(string), setProgress func(string)) error {
		var st *drone.StatusData
		if err := session.Once(ctx, func(c *drone.ControlClient) error {
			var err error
			st, err = c.GetStatus(ctx)
			return err
		}); err != nil {
			return err
		}
		if !st.MonitorActive {
			if err := session.Once(ctx, func(c *drone.ControlClient) error {
				return c.StartMonitor(ctx, channels[0])
			}); err != nil {
				return err
			}
		}
		if err := session.Once(ctx, func(c *drone.ControlClient) error {
			return c.StartHop(ctx, channels, dwellMs)
		}); err != nil {
			return err
		}
		setProgress(fmt.Sprintf("channels=%v dwell=%dms", channels, dwellMs))
		log(fmt.Sprintf("hopping %v", channels))
		<-ctx.Done()
		cctx, cancel := cleanupContext()
		_ = session.Once(cctx, func(c *drone.ControlClient) error {
			return c.StopHop(cctx)
		})
		cancel()
		return ctx.Err()
	})
}

func (s *shellState) startWifiConnect(ssid, password string, hidden bool) {
	session := s.session
	s.launch(KindWifiConnect, func(ctx context.Context, log func(string), setProgress func(string)) error {
		log(fmt.Sprintf("joining %q", ssid))
		if hidden {
			log("SSID was hidden; the drone will scan for it by name")
		}
		var op drone.AcceptedOp
		if err := session.Once(ctx, func(c *drone.ControlClient) error {
			var err error
			op, err = c.WifiConnect(ctx, ssid, password, "", "", true)
			return err
		}); err != nil {
			return err
		}
		waitCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		c := session.Current()
		if c == nil {
			return fmt.Errorf("control session down")
		}
		err := c.WaitWifiConnect(waitCtx, op.OpID, func(p drone.WifiConnectProgress) {
			setProgress(fmt.Sprintf("%s %d%%", p.State, p.ProgressPct))
			log(fmt.Sprintf("%s (%d%%)", p.State, p.ProgressPct))
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			return nil
		}
		// The wait reads the event stream, so a dropped socket surfaces here.
		// Ask the reconnected drone whether the link came up anyway.
		if eerr := session.Ensure(ctx); eerr != nil {
			return err
		}
		var link *drone.WifiLinkStatus
		if serr := session.Once(ctx, func(c *drone.ControlClient) error {
			var err error
			link, err = c.WifiStatus(ctx)
			return err
		}); serr == nil && link != nil && link.Connected {
			return nil
		}
		return err
	})
}

func (s *shellState) startUpgrade(imagePath, sigHex, dest string) {
	session := s.session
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
		var op drone.AcceptedOp
		if err := session.Once(ctx, func(c *drone.ControlClient) error {
			var err error
			op, err = c.Upgrade(ctx, imageURL, size, sum, sigHex, dest)
			return err
		}); err != nil {
			return err
		}
		waitCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		c := session.Current()
		if c == nil {
			return fmt.Errorf("control session down")
		}
		sawReboot := false
		sawHotswap := false
		err = c.WaitUpgrade(waitCtx, op.OpID, func(p drone.UpgradeProgress) {
			if p.Rebooting {
				sawReboot = true
			}
			if p.Hotswap {
				sawHotswap = true
			}
			setProgress(fmt.Sprintf("%s %d%%", p.State, p.ProgressPct))
			log(fmt.Sprintf("%s %d%% (%d/%d)", p.State, p.ProgressPct, p.BytesDone, p.BytesTotal))
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sawHotswap {
			log("daemon hot-swap complete, reconnecting")
			return nil
		}
		if err != nil && sawReboot {
			// The drone reboots before the terminal event, so a dropped socket
			// after the reboot notice is the expected outcome.
			return nil
		}
		return err
	})
}
