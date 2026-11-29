package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxCLIBytes = 200 * 1024 * 1024

func secureRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("too many redirects")
	}
	prev := via[len(via)-1]
	if prev.URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing https downgrade redirect")
	}
	return nil
}

var selfUpdateClient = &http.Client{
	Timeout:       10 * time.Minute,
	CheckRedirect: secureRedirect,
}

var (
	replaceBinary  = replaceExecutable
	relaunchBinary = relaunch
)

func CLIUpdate(ctx context.Context, baseURL string, m *Manifest, currentVersion string, yes bool, exePathOverride string, in io.Reader, out io.Writer) error {
	if m == nil {
		return fmt.Errorf("no release manifest")
	}
	if Compare(m.Version, currentVersion) <= 0 {
		return nil
	}

	key := runtime.GOOS + "-" + runtime.GOARCH
	entry, ok := m.CLI[key]
	if !ok {
		return fmt.Errorf("no binary for this platform (%s)", key)
	}
	if entry.SHA256 == "" {
		return fmt.Errorf("manifest entry for %s is incomplete", key)
	}
	if err := validateAsset(entry.Asset); err != nil {
		return fmt.Errorf("manifest entry for %s: %w", key, err)
	}
	if baseURL == "" {
		return fmt.Errorf("no asset base URL")
	}

	if !yes {
		fmt.Fprintf(out, "New CLI release %s available (current: %s). Update pwn4c now? [y/N]: ",
			m.Version, currentVersion)
		var ans string
		if _, err := fmt.Fscan(in, &ans); err != nil {
			return nil
		}
		if strings.ToLower(strings.TrimSpace(ans)) != "y" {
			return nil
		}
	}

	exePath := exePathOverride
	if exePath == "" {
		p, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate executable: %w", err)
		}
		exePath = p
	}

	tmp, err := os.CreateTemp(filepath.Dir(exePath), ".pwn4c-update-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()

	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmpPath)
		}
	}()

	url := strings.TrimRight(baseURL, "/") + "/" + entry.Asset
	if err := downloadCLI(ctx, url, tmpPath, entry.SHA256); err != nil {
		return err
	}
	if err := replaceBinary(tmpPath, exePath); err != nil {
		return err
	}
	removeTemp = false

	if runtime.GOOS == "windows" {
		fmt.Fprintln(out, "Updated. Run again.")
		return nil
	}
	return relaunchBinary(exePath)
}

func downloadCLI(ctx context.Context, url, dest, wantSHA string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "pwn4c-updater")
	resp, err := selfUpdateClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: http status %d", url, resp.StatusCode)
	}

	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxCLIBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > maxCLIBytes {
		return fmt.Errorf("download exceeds %d bytes", maxCLIBytes)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, wantSHA)
	}
	return nil
}

func CleanupStaleOld() {
	if runtime.GOOS != "windows" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	_ = os.Remove(exe + ".old")
}

func replaceWithBackup(tempPath, exePath string, rename func(string, string) error) error {
	oldPath := exePath + ".old"
	_ = os.Remove(oldPath)
	if err := rename(exePath, oldPath); err != nil {
		return err
	}
	if err := rename(tempPath, exePath); err != nil {
		_ = rename(oldPath, exePath)
		return fmt.Errorf("replace failed (rolled back): %w", err)
	}
	return nil
}
