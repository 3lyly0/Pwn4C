package updater

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func artifactFiles(t *testing.T) map[string]bool {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(os.TempDir(), "pwn4c-artifact-*"))
	if err != nil {
		t.Fatal(err)
	}
	set := make(map[string]bool, len(paths))
	for _, p := range paths {
		set[p] = true
	}
	return set
}

func artifactServer(t *testing.T, body []byte, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchArtifactVerified(t *testing.T) {
	body := []byte("firmware image bytes")
	srv := artifactServer(t, body, 0)

	path, err := FetchArtifact(context.Background(), srv.URL+"/fw.bin", shaHex(body))
	if err != nil {
		t.Fatalf("FetchArtifact: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(path) })

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("content = %q", got)
	}
}

func TestFetchArtifactSHA256Mismatch(t *testing.T) {
	before := artifactFiles(t)
	srv := artifactServer(t, []byte("tampered"), 0)

	path, err := FetchArtifact(context.Background(), srv.URL+"/fw.bin", shaHex([]byte("expected")))
	if err == nil {
		_ = os.Remove(path)
		t.Fatal("SHA-256 mismatch was accepted")
	}
	after := artifactFiles(t)
	for p := range after {
		if !before[p] {
			_ = os.Remove(p)
			t.Fatalf("rejected artifact left behind: %s", p)
		}
	}
}

func TestFetchArtifactHTTPError(t *testing.T) {
	srv := artifactServer(t, nil, http.StatusNotFound)
	if _, err := FetchArtifact(context.Background(), srv.URL+"/fw.bin", strings.Repeat("0", 64)); err == nil {
		t.Fatal("HTTP 404 was accepted")
	}
}

func TestServeOnceShutdownBeforeDownload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "image.bin")
	if err := os.WriteFile(path, []byte("sysupgrade image"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, shutdown, err := ServeOnce(path, "127.0.0.1:9")
	if err != nil {
		t.Fatalf("ServeOnce: %v", err)
	}
	shutdown()
	if resp, err := http.Get(raw); err == nil {
		_ = resp.Body.Close()
		t.Fatal("server accepted a request after shutdown")
	}
}

func TestServeOnce(t *testing.T) {
	body := []byte("sysupgrade image")
	path := filepath.Join(t.TempDir(), "image.bin")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

	raw, shutdown, err := ServeOnce(path, "127.0.0.1:9")
	if err != nil {
		t.Fatalf("ServeOnce: %v", err)
	}
	defer shutdown()

	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Hostname() != "127.0.0.1" {
		t.Fatalf("server bound to %q, want 127.0.0.1", parsed.Hostname())
	}
	if parsed.Port() == "" {
		t.Fatal("server has no port")
	}
	if len(strings.TrimPrefix(parsed.Path, "/")) != 32 {
		t.Fatalf("token path = %q", parsed.Path)
	}

	other := parsed.Scheme + "://" + parsed.Host + "/other-path"
	resp, err := http.Get(other)
	if err != nil {
		t.Fatalf("GET other path: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other path status = %d, want 404", resp.StatusCode)
	}

	resp, err = http.Get(raw)
	if err != nil {
		t.Fatalf("GET artifact: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(got) != string(body) {
		t.Fatalf("artifact status = %d body = %q", resp.StatusCode, got)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := http.Get(raw)
		if err != nil {
			break
		}
		_ = resp.Body.Close()
		if time.Now().After(deadline) {
			t.Fatal("server still accepting requests after one download")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
