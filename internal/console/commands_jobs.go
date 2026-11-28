package console

import (
	"os"
	"os/signal"
	"strings"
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
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		select {
		case <-sig:
			close(stop)
		case <-stop:
		}
		signal.Stop(sig)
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

func (s *shellState) doUpgrade() {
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
	s.startUpgrade(path)
}
