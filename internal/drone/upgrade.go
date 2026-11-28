package drone

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	protocolv1 "github.com/3lyly0/Pwn4C/internal/protocol/v1"
)

// Upgrade issues the UPGRADE command: the drone downloads the image from
// imageURL (a temporary HTTP server on the host), verifies size, SHA-256 and
// an optional Ed25519 signature, then flashes it with sysupgrade or hot-swaps
// the daemon binary. The call returns when the download is
// accepted; WaitUpgrade returns when the image is verified and sysupgrade has
// been spawned, or when verify fails. The image HTTP server must stay up until
// WaitUpgrade returns.
func (c *ControlClient) Upgrade(ctx context.Context, imageURL string, sizeBytes int64, sha256Hex string, sigHex string, target string) (AcceptedOp, error) {
	if sizeBytes > int64(^uint32(0)>>1) || sizeBytes < int64(-1<<31) {
		return AcceptedOp{}, fmt.Errorf("image size %d out of int32 range", sizeBytes)
	}
	size := int32(sizeBytes)
	url, sum := imageURL, sha256Hex
	params := &protocolv1.UpgradeParams{
		Url:    &url,
		Size:   &size,
		Sha256: &sum,
	}
	if sigHex != "" {
		params.Signature = &sigHex
	}
	if target != "" && target != "firmware" {
		params.Target = &target
	}
	resp, err := c.Do(ctx, &protocolv1.Request{
		Params: &protocolv1.Request_Upgrade{Upgrade: params},
	})
	if err != nil {
		return AcceptedOp{}, err
	}
	return acceptedOp(resp, "UPGRADE")
}

// UpgradeProgress is one UPGRADE_PROGRESS event pushed by the daemon while the
// download, verify and flash stages run. Terminal reports the last event.
type UpgradeProgress struct {
	BytesDone   int32  `json:"bytes_done"`
	BytesTotal  int32  `json:"bytes_total"`
	ErrorCode   string `json:"error_code"`
	Hotswap     bool   `json:"hotswap"`
	Message     string `json:"message"`
	Mock        bool   `json:"mock"`
	OK          bool   `json:"ok"`
	OpID        int32  `json:"op_id"`
	ProgressPct int32  `json:"progress_pct"`
	Rebooting   bool   `json:"rebooting"`
	State       string `json:"state"`
	Terminal    bool   `json:"terminal"`
}

// WaitUpgrade consumes UPGRADE_PROGRESS events until the terminal one. A
// cancelled context closes the control socket, matching the daemon contract
// that a dropped client does not abort the operation.
func (c *ControlClient) WaitUpgrade(ctx context.Context, opID int32, onProgress func(UpgradeProgress)) error {
	return c.waitTerminal(ctx, "UPGRADE_PROGRESS", func(raw json.RawMessage) (bool, error) {
		var p UpgradeProgress
		if err := json.Unmarshal(raw, &p); err != nil {
			return false, fmt.Errorf("UPGRADE_PROGRESS: %w", err)
		}
		if p.OpID != opID {
			return false, nil
		}
		if onProgress != nil {
			onProgress(p)
		}
		if !p.Terminal {
			return false, nil
		}
		if p.OK {
			return true, nil
		}
		if p.ErrorCode != "" {
			return true, fmt.Errorf("%s: %s", p.ErrorCode, p.Message)
		}
		return true, fmt.Errorf("UPGRADE_PROGRESS: %s", p.State)
	})
}

// ComputeImageMeta returns the size and SHA-256 of a local sysupgrade image.
func ComputeImageMeta(path string) (int64, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, "", err
	}
	sum := sha256.Sum256(data)
	return int64(len(data)), hex.EncodeToString(sum[:]), nil
}

// imageServer is a short-lived HTTP server that serves exactly one file —
// the sysupgrade image the drone pulls during UPGRADE.
type imageServer struct {
	port      int
	requested chan struct{}
	served    chan error
	listener  net.Listener
}

// StartImageServer binds an ephemeral TCP port and serves filePath on any
// GET request. Use IP() and Port() to build the URL handed to the drone.
func StartImageServer(filePath string) (*ImageServerHandle, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("image not found: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not a sysupgrade image", filePath)
	}

	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}

	srv := &imageServer{
		port:      l.Addr().(*net.TCPAddr).Port,
		requested: make(chan struct{}, 1),
		served:    make(chan error, 1),
		listener:  l,
	}
	go srv.serve(filePath)

	return &ImageServerHandle{srv: srv}, nil
}

// ImageServerHandle owns the lifecycle of the temporary image server.
type ImageServerHandle struct {
	srv *imageServer
}

// Port is the ephemeral TCP port the server listens on.
func (h *ImageServerHandle) Port() int { return h.srv.port }

// Requested receives a signal once the drone asked for the image.
func (h *ImageServerHandle) Requested() <-chan struct{} { return h.srv.requested }

// Served receives the transfer outcome once the image download finished
// (or failed).
func (h *ImageServerHandle) Served() <-chan error { return h.srv.served }

// Close shuts the listener down.
func (h *ImageServerHandle) Close() { _ = h.srv.listener.Close() }

func (s *imageServer) serve(filePath string) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()

			_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
			buf := make([]byte, 1024)
			if _, err := c.Read(buf); err != nil && err != io.EOF {
				return
			}

			select {
			case s.requested <- struct{}{}:
			default:
			}

			data, err := os.ReadFile(filePath)
			if err != nil {
				s.served <- err
				return
			}

			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(data))
			if _, err := io.WriteString(c, header); err != nil {
				s.served <- err
				return
			}
			written, err := io.Copy(c, bytes.NewReader(data))
			if err == nil && written != int64(len(data)) {
				err = io.ErrShortWrite
			}
			s.served <- err
		}(conn)
	}
}

// LocalIPFor returns the host IP that routes to targetIP (the address the
// drone will see as the source of host-originated connections).
func LocalIPFor(targetIP string) (string, error) {
	conn, err := net.Dial("udp", net.JoinHostPort(targetIP, "80"))
	if err != nil {
		return "", err
	}
	defer conn.Close()

	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return "", fmt.Errorf("could not determine local address for %s", targetIP)
	}
	if strings.HasPrefix(addr.IP.String(), "0.0.0.0") {
		return "", fmt.Errorf("could not determine local address for %s", targetIP)
	}
	return addr.IP.String(), nil
}
