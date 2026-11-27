package drone

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// DefaultPSK holds the global pre-shared key configured via --psk or PWN4C_PSK.
var DefaultPSK string

// ConnectControl dials the drone's TCP control port and performs PSK
// challenge-response authentication if DefaultPSK or PWN4C_PSK is configured.
func ConnectControl(droneAddr string, timeout time.Duration) (*ControlClient, error) {
	if !strings.Contains(droneAddr, ":") {
		droneAddr = fmt.Sprintf("%s:%d", droneAddr, DefaultControlPort)
	}

	conn, err := net.DialTimeout("tcp", droneAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", droneAddr, err)
	}

	client := &ControlClient{
		conn:   conn,
		reader: bufio.NewReader(conn),
	}

	psk := DefaultPSK
	if psk == "" {
		psk = os.Getenv("PWN4C_PSK")
	}
	if psk != "" {
		if err := client.Authenticate(psk); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("authentication failed: %w", err)
		}
	}

	return client, nil
}
