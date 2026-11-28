package console

import (
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"
)

func (s *shellState) doJobs() {
	if s.jobs == nil {
		s.printf("[!] Job table is not initialized.\n")
		return
	}
	now := time.Now()
	s.printf("%s", FormatJobs(s.jobs.List(now), now))
}

func (s *shellState) doKill(arg string) {
	id := strings.TrimSpace(arg)
	if id == "" {
		s.printf("[!] Usage: kill <id>\n")
		return
	}
	if err := s.jobs.Kill(id); err != nil {
		s.printf("[!] %v\n", err)
		return
	}
	s.printf("[+] canceled %s\n", id)
}

func (s *shellState) doAttach(arg string) {
	id := strings.TrimSpace(arg)
	if id == "" {
		s.printf("[!] Usage: attach <id>\n")
		return
	}
	stop := make(chan struct{})
	var once sync.Once
	detach := func() { once.Do(func() { close(stop) }) }
	defer detach()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)

	go func() {
		select {
		case <-sig:
			detach()
		case <-stop:
		}
	}()
	s.followAttach(id, stop)
}

func (s *shellState) followAttach(id string, stop <-chan struct{}) {
	replay, live, detach, err := s.jobs.Attach(id)
	if err != nil {
		s.printf("[!] %v\n", err)
		return
	}
	defer detach()
	s.printf("[*] attached %s (Ctrl+C detaches, the job keeps running)\n", id)
	for _, line := range replay {
		s.printf("%s\n", line)
	}
	for {
		select {
		case line, ok := <-live:
			if !ok {
				s.printf("[*] %s finished\n", id)
				return
			}
			s.printf("%s\n", line)
		case <-stop:
			s.printf("\n[*] Detached from %s (still running).\n", id)
			return
		}
	}
}

func (s *shellState) doUpgrade(arg string) {
	parts := strings.Fields(arg)
	if len(parts) == 0 {
		s.printf("[*] Sysupgrade image path: ")
		path, err := s.readLine()
		if err != nil {
			return
		}
		path = strings.TrimSpace(path)
		if path == "" {
			s.printf("[!] Upgrade needs an image path.\n")
			return
		}
		s.startUpgrade(path, "", "firmware")
		return
	}

	imagePath := parts[0]
	sigHex := ""
	dest := "firmware"
	for i := 1; i < len(parts); i++ {
		switch parts[i] {
		case "--sig":
			if i+1 < len(parts) {
				sigHex = parts[i+1]
				i++
			}
		case "--dest":
			if i+1 < len(parts) {
				dest = parts[i+1]
				i++
			}
		}
	}
	s.startUpgrade(imagePath, sigHex, dest)
}
