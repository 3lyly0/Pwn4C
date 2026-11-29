package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func cliManifest(asset, sha string) *Manifest {
	return &Manifest{
		SchemaVersion: 1,
		Version:       "v1.2.3",
		MinCLIVersion: "v1.0.0",
		ProtoVersion:  2,
		CLI: map[string]CLIEntry{
			runtime.GOOS + "-" + runtime.GOARCH: {Asset: asset, SHA256: sha},
		},
	}
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func cliServer(t *testing.T, asset string, data []byte, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		if r.URL.Path != "/"+asset {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func stubRelaunch(t *testing.T) *bool {
	t.Helper()
	called := false
	old := relaunchBinary
	relaunchBinary = func(string) error {
		called = true
		return nil
	}
	t.Cleanup(func() { relaunchBinary = old })
	return &called
}

func TestCLIUpdateReplacesBinary(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pwn4c")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte("new binary")
	asset := "pwn4c-" + runtime.GOOS + "-" + runtime.GOARCH
	srv := cliServer(t, asset, data, nil)
	relaunched := stubRelaunch(t)

	var out bytes.Buffer
	err := CLIUpdate(context.Background(), srv.URL, cliManifest(asset, shaHex(data)), "v1.0.0", true, exe, strings.NewReader(""), &out)
	if err != nil {
		t.Fatalf("CLIUpdate: %v", err)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(data) {
		t.Fatalf("executable content = %q", got)
	}
	if runtime.GOOS == "windows" {
		if !strings.Contains(out.String(), "Updated.") {
			t.Fatalf("output = %q", out.String())
		}
	} else if !*relaunched {
		t.Fatal("relaunch was not called")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(exe)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("mode = %o", info.Mode().Perm())
		}
	}
}

func TestSecureRedirectRejectsHTTPSDowngrade(t *testing.T) {
	httpsReq, err := http.NewRequest(http.MethodGet, "https://example.test/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodGet, "http://example.test/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := secureRedirect(httpReq, []*http.Request{httpsReq}); err == nil {
		t.Fatal("https to http redirect was allowed")
	}
	if err := secureRedirect(httpsReq, []*http.Request{httpsReq}); err != nil {
		t.Fatalf("https to https redirect: %v", err)
	}
	if err := secureRedirect(httpReq, []*http.Request{httpReq}); err != nil {
		t.Fatalf("http to http redirect: %v", err)
	}
}

func TestCLIUpdateWrongSHA(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pwn4c")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte("new binary")
	asset := "pwn4c-" + runtime.GOOS + "-" + runtime.GOARCH
	srv := cliServer(t, asset, data, nil)
	stubRelaunch(t)

	err := CLIUpdate(context.Background(), srv.URL, cliManifest(asset, shaHex([]byte("different"))), "v1.0.0", true, exe, strings.NewReader(""), &bytes.Buffer{})
	if err == nil {
		t.Fatal("wrong SHA-256 was accepted")
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("executable was modified: %q", got)
	}
	left, err := filepath.Glob(filepath.Join(dir, ".pwn4c-update-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestCLIUpdateNotNewer(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pwn4c")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	asset := "pwn4c-" + runtime.GOOS + "-" + runtime.GOARCH
	var hits atomic.Int32
	srv := cliServer(t, asset, []byte("new"), &hits)
	stubRelaunch(t)

	var out bytes.Buffer
	if err := CLIUpdate(context.Background(), srv.URL, cliManifest(asset, shaHex([]byte("new"))), "v1.2.3", false, exe, strings.NewReader(""), &out); err != nil {
		t.Fatalf("CLIUpdate: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("downloaded %d times for a non-newer release", hits.Load())
	}
	if out.Len() != 0 {
		t.Fatalf("prompted unexpectedly: %q", out.String())
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old" {
		t.Fatalf("executable was modified: %q", got)
	}
}

func TestCLIUpdatePromptDeclined(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pwn4c")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	asset := "pwn4c-" + runtime.GOOS + "-" + runtime.GOARCH
	var hits atomic.Int32
	srv := cliServer(t, asset, []byte("new"), &hits)
	stubRelaunch(t)

	var out bytes.Buffer
	if err := CLIUpdate(context.Background(), srv.URL, cliManifest(asset, shaHex([]byte("new"))), "v1.0.0", false, exe, strings.NewReader("n\n"), &out); err != nil {
		t.Fatalf("CLIUpdate: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("downloaded after a declined prompt")
	}
	if !strings.Contains(out.String(), "Update pwn4c now?") {
		t.Fatalf("prompt missing: %q", out.String())
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old" {
		t.Fatalf("executable was modified: %q", got)
	}
}

func TestCLIUpdateYesSkipsPrompt(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pwn4c")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte("new")
	asset := "pwn4c-" + runtime.GOOS + "-" + runtime.GOARCH
	srv := cliServer(t, asset, data, nil)
	stubRelaunch(t)

	var out bytes.Buffer
	if err := CLIUpdate(context.Background(), srv.URL, cliManifest(asset, shaHex(data)), "v1.0.0", true, exe, strings.NewReader(""), &out); err != nil {
		t.Fatalf("CLIUpdate: %v", err)
	}
	if strings.Contains(out.String(), "Update pwn4c now?") {
		t.Fatalf("prompted despite --yes: %q", out.String())
	}
}

func TestCLIUpdateReplaceFailure(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pwn4c")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte("new")
	asset := "pwn4c-" + runtime.GOOS + "-" + runtime.GOARCH
	srv := cliServer(t, asset, data, nil)
	stubRelaunch(t)

	oldReplace := replaceBinary
	replaceBinary = func(string, string) error { return errors.New("boom") }
	t.Cleanup(func() { replaceBinary = oldReplace })

	err := CLIUpdate(context.Background(), srv.URL, cliManifest(asset, shaHex(data)), "v1.0.0", true, exe, strings.NewReader(""), &bytes.Buffer{})
	if err == nil {
		t.Fatal("replace failure was ignored")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old" {
		t.Fatalf("executable was modified: %q", got)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".pwn4c-update-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestCLIUpdateUnknownPlatform(t *testing.T) {
	m := &Manifest{
		SchemaVersion: 1,
		Version:       "v1.2.3",
		CLI:           map[string]CLIEntry{"plan9-amd64": {Asset: "pwn4c-plan9-amd64", SHA256: strings.Repeat("0", 64)}},
	}
	if err := CLIUpdate(context.Background(), "https://example.test", m, "v1.0.0", true, "x", strings.NewReader(""), &bytes.Buffer{}); err == nil {
		t.Fatal("unknown platform was accepted")
	}
}

func TestReplaceWithBackupSuccess(t *testing.T) {
	files := map[string]string{"exe": "old", "tmp": "new"}
	rename := func(from, to string) error {
		files[to] = files[from]
		delete(files, from)
		return nil
	}
	if err := replaceWithBackup("tmp", "exe", rename); err != nil {
		t.Fatalf("replaceWithBackup: %v", err)
	}
	if files["exe"] != "new" {
		t.Fatalf("exe = %q", files["exe"])
	}
	if files["exe.old"] != "old" {
		t.Fatalf("backup = %q", files["exe.old"])
	}
}

func TestReplaceWithBackupRollback(t *testing.T) {
	files := map[string]string{"exe": "old", "tmp": "new"}
	calls := 0
	rename := func(from, to string) error {
		calls++
		if from == "tmp" {
			return errors.New("locked")
		}
		files[to] = files[from]
		delete(files, from)
		return nil
	}
	if err := replaceWithBackup("tmp", "exe", rename); err == nil {
		t.Fatal("replaceWithBackup succeeded despite a failed second rename")
	}
	if files["exe"] != "old" {
		t.Fatalf("rollback left exe = %q", files["exe"])
	}
	if files["tmp"] != "new" {
		t.Fatalf("temp file was lost: %q", files["tmp"])
	}
	if calls != 3 {
		t.Fatalf("rename calls = %d, want 3", calls)
	}
}
