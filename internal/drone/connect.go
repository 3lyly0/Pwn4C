package drone

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
)

// DefaultPSK holds the global pre-shared key configured via --psk or PWN4C_PSK.
var DefaultPSK string

// ConnectControl dials the drone's TCP control port and performs PSK
// challenge-response authentication if DefaultPSK or PWN4C_PSK is configured.
// The context bounds dial and authentication. It is not retained.
func ConnectControl(ctx context.Context, droneAddr string) (*ControlClient, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.Contains(droneAddr, ":") {
		droneAddr = fmt.Sprintf("%s:%d", droneAddr, DefaultControlPort)
	}

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", droneAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", droneAddr, err)
	}

	client := &ControlClient{
		conn:   conn,
		reader: bufio.NewReader(conn),
		addr:   droneAddr,
	}

	psk := DefaultPSK
	if psk == "" {
		psk = os.Getenv("PWN4C_PSK")
	}
	if psk != "" {
		if err := client.Authenticate(ctx, psk); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("authentication failed: %w", err)
		}
	}

	return client, nil
}
