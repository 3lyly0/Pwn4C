package console

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/3lyly0/Pwn4C/internal/config"
	"github.com/3lyly0/Pwn4C/internal/drone"
	"github.com/3lyly0/Pwn4C/internal/updater"
	"golang.org/x/term"
)

// shellNet is the operator's selected network from the last survey.
type shellNet struct {
	ssid    string
	bssid   string
	channel int
	hidden  bool
}

type shellState struct {
	session       *drone.ReconnectingClient
	target        string
	in            *bufio.Reader
	nets          []drone.WirelessNetwork
	selected      *shellNet
	ops           Ops
	jobs          *Manager
	out           io.Writer
	listenPersist bool

	profile  *config.Profile
	channels []int
	dwellMs  int
	persist  bool
	ttlSec   int
	outDir   string
	band     string
	droneID  string

	updateCh       <-chan *updater.Release
	updateNotified bool
}

func (s *shellState) rpc() *drone.ControlClient {
	if s.session == nil {
		return nil
	}
	return s.session.Current()
}

func (s *shellState) printf(format string, args ...any) {
	if s.out == nil {
		fmt.Printf(format, args...)
		return
	}
	fmt.Fprintf(s.out, format, args...)
}

// readLine returns one input line without its terminator.
//
// A single bufio.Reader is shared by every prompt. The old code created a new
// bufio.Scanner whenever it saw an error, which discarded whatever the scanner
// had already buffered; the same buffered bytes also raced with the direct
// term.ReadPassword read on the password prompt. One reader, one source of
// truth.
func (s *shellState) readLine() (string, error) {
	line, err := s.in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readPassword reads a secret line. If the shared reader still holds typed-ahead
// input, that is consumed so nothing is lost; otherwise echo is disabled for
// the duration of the read.
func (s *shellState) readPassword() (string, error) {
	if s.in.Buffered() > 0 {
		return s.readLine()
	}
	raw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return "", err
	}
	// Never trim spaces: a WPA passphrase may legitimately contain them.
	return strings.TrimRight(string(raw), "\r\n"), nil
}
func (s *shellState) askYN(prompt string, defYes bool) bool {
	suffix := " [Y/n]: "
	if !defYes {
		suffix = " [y/N]: "
	}
	fmt.Print(prompt + suffix)
	ans, err := s.readLine()
	if err != nil {
		return false
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	if ans == "" {
		return defYes
	}
	return ans == "y" || ans == "yes"
}
