package updater

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const fetchSizeCap = 200 * 1024 * 1024

var artifactClient = &http.Client{
	Timeout:       5 * time.Minute,
	CheckRedirect: secureRedirect,
}

func FetchArtifact(ctx context.Context, url, wantSHA string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "pwn4c-updater")
	resp, err := artifactClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("http status %d fetching %s", resp.StatusCode, url)
	}

	f, err := os.CreateTemp("", "pwn4c-artifact-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, fetchSizeCap+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(name)
		return "", copyErr
	}
	if closeErr != nil {
		_ = os.Remove(name)
		return "", closeErr
	}
	if n > fetchSizeCap {
		_ = os.Remove(name)
		return "", fmt.Errorf("artifact exceeds %d bytes", fetchSizeCap)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		_ = os.Remove(name)
		return "", fmt.Errorf("SHA-256 mismatch: got %s want %s", got, wantSHA)
	}
	return name, nil
}

func ServeOnce(filePath, droneAddr string) (string, func(), error) {
	conn, err := net.Dial("udp", droneAddr)
	if err != nil {
		return "", nil, fmt.Errorf("route to drone: %w", err)
	}
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	_ = conn.Close()
	if !ok || udpAddr.IP.IsUnspecified() {
		return "", nil, fmt.Errorf("route to drone: no local address for %s", droneAddr)
	}
	localIP := udpAddr.IP.String()

	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return "", nil, err
	}
	token := hex.EncodeToString(tok[:])

	ln, err := net.Listen("tcp", net.JoinHostPort(localIP, "0"))
	if err != nil {
		return "", nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	var once sync.Once
	shutdown := func() {
		once.Do(func() { _ = srv.Close() })
	}
	mux.HandleFunc("/"+token, func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filePath)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()
	})
	go func() {
		_ = srv.Serve(ln)
	}()

	url := "http://" + net.JoinHostPort(localIP, strconv.Itoa(port)) + "/" + token
	return url, shutdown, nil
}
