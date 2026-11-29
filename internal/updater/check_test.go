package updater

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type releaseServerConfig struct {
	body       []byte
	sig        []byte
	includeSig bool
	status     int
	delay      time.Duration
}

func newReleaseServer(t *testing.T, cfg releaseServerConfig) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if cfg.delay > 0 {
			time.Sleep(cfg.delay)
		}
		if cfg.status != 0 {
			w.WriteHeader(cfg.status)
			return
		}
		switch r.URL.Path {
		case "/releases/latest":
			base := "http://" + r.Host + "/download"
			assets := []map[string]string{
				{"name": "release-manifest.json", "browser_download_url": base + "/release-manifest.json"},
			}
			if cfg.includeSig {
				assets = append(assets, map[string]string{
					"name":                 "release-manifest.json.sig",
					"browser_download_url": base + "/release-manifest.json.sig",
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v1.2.3",
				"assets":   assets,
			})
		case "/download/release-manifest.json":
			_, _ = w.Write(cfg.body)
		case "/download/release-manifest.json.sig":
			_, _ = w.Write(cfg.sig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func isolateCache(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("LocalAppData", t.TempDir())
}

func signedRelease(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv := setTestKey(t)
	body := manifestJSON("v1.2.3", 1)
	return body, signHex(priv, body)
}

func TestCheckValidManifest(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, _ := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"})
	if rel == nil {
		t.Fatal("Check returned nil")
	}
	if rel.Manifest.Version != "v1.2.3" {
		t.Fatalf("version = %q", rel.Manifest.Version)
	}
	if rel.AssetBaseURL != srv.URL+"/download" {
		t.Fatalf("AssetBaseURL = %q", rel.AssetBaseURL)
	}
}

func TestCheckNotNewer(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, _ := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.2.3"}); rel != nil {
		t.Fatalf("unexpected release %+v", rel)
	}
}

func TestCheckForceReturnsCurrentRelease(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, _ := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	rel := Check(context.Background(), CheckOpts{Force: true, Current: "v1.2.3"})
	if rel == nil {
		t.Fatal("Check returned nil for the current version with Force")
	}
	if rel.Manifest.Version != "v1.2.3" {
		t.Fatalf("version = %q", rel.Manifest.Version)
	}
}

func TestCheckCachesUpToDateManifest(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, hits := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.2.3"}); rel != nil {
		t.Fatalf("unexpected release %+v", rel)
	}
	first := hits.Load()
	if first == 0 {
		t.Fatal("first check made no request")
	}
	if rel := Check(context.Background(), CheckOpts{Current: "v1.2.3"}); rel != nil {
		t.Fatalf("unexpected cached release %+v", rel)
	}
	if hits.Load() != first {
		t.Fatalf("second check hit the network: %d -> %d", first, hits.Load())
	}
}

func TestCheckDisabledByEnv(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, hits := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")
	t.Setenv("PWN4C_NO_UPDATE_CHECK", "1")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); rel != nil {
		t.Fatal("Check returned a release while disabled")
	}
	if hits.Load() != 0 {
		t.Fatalf("made %d requests while disabled", hits.Load())
	}
}

func TestCheckDisabledByPlaceholderKey(t *testing.T) {
	isolateCache(t)
	manifestVerifyKey = strings.Repeat("0", 64)
	t.Cleanup(func() { manifestVerifyKey = ManifestPubKeyHex })
	body := manifestJSON("v1.2.3", 1)
	srv, hits := newReleaseServer(t, releaseServerConfig{body: body, sig: []byte("00"), includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); rel != nil {
		t.Fatal("Check returned a release with the placeholder key")
	}
	if hits.Load() != 0 {
		t.Fatalf("made %d requests with the placeholder key", hits.Load())
	}
}

func TestCheckOffline(t *testing.T) {
	isolateCache(t)
	setTestKey(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	t.Setenv("PWN4C_RELEASE_API_URL", "http://"+addr+"/releases/latest")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); rel != nil {
		t.Fatalf("unexpected release %+v", rel)
	}
}

func TestCheckTimeout(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, _ := newReleaseServer(t, releaseServerConfig{
		body: body, sig: sig, includeSig: true, delay: 2500 * time.Millisecond,
	})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); rel != nil {
		t.Fatalf("unexpected release %+v", rel)
	}
}

func TestCheckHTTPErrors(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		isolateCache(t)
		body, sig := signedRelease(t)
		srv, _ := newReleaseServer(t, releaseServerConfig{
			body: body, sig: sig, includeSig: true, status: status,
		})
		t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")
		if rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); rel != nil {
			t.Fatalf("status %d returned a release", status)
		}
	}
}

func TestCheckTamperedManifest(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)-2] ^= 0x01
	srv, _ := newReleaseServer(t, releaseServerConfig{body: tampered, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); rel != nil {
		t.Fatalf("tampered manifest returned a release %+v", rel)
	}
}

func TestCheckMissingSignatureAsset(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, _ := newReleaseServer(t, releaseServerConfig{body: body, sig: sig})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	if rel := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); rel != nil {
		t.Fatalf("missing sig asset returned a release %+v", rel)
	}
}

func TestCheckCacheHit(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, hits := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	first := Check(context.Background(), CheckOpts{Current: "v1.0.0"})
	if first == nil {
		t.Fatal("first Check returned nil")
	}
	hits.Store(0)

	second := Check(context.Background(), CheckOpts{Current: "v1.0.0"})
	if second == nil {
		t.Fatal("cache hit returned nil")
	}
	if hits.Load() != 0 {
		t.Fatalf("cache hit made %d requests", hits.Load())
	}
	if second.AssetBaseURL != first.AssetBaseURL {
		t.Fatalf("cached base URL = %q, want %q", second.AssetBaseURL, first.AssetBaseURL)
	}
}

func TestCheckForceBypassesCache(t *testing.T) {
	isolateCache(t)
	body, sig := signedRelease(t)
	srv, hits := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	if first := Check(context.Background(), CheckOpts{Current: "v1.0.0"}); first == nil {
		t.Fatal("first Check returned nil")
	}
	hits.Store(0)

	if forced := Check(context.Background(), CheckOpts{Current: "v1.0.0", Force: true}); forced == nil {
		t.Fatal("forced Check returned nil")
	}
	if hits.Load() == 0 {
		t.Fatal("forced Check did not hit the network")
	}
}

func TestCheckVersionPrefix(t *testing.T) {
	isolateCache(t)
	priv := setTestKey(t)
	body := manifestJSON("1.2.3", 1)
	sig := signHex(priv, body)
	srv, _ := newReleaseServer(t, releaseServerConfig{body: body, sig: sig, includeSig: true})
	t.Setenv("PWN4C_RELEASE_API_URL", srv.URL+"/releases/latest")

	rel := Check(context.Background(), CheckOpts{Current: "v1.2.2"})
	if rel == nil {
		t.Fatal("v-prefix mismatch was not tolerated")
	}
}

func TestAssetBaseURL(t *testing.T) {
	cases := map[string]string{
		"https://example.test/releases/download/v1/release-manifest.json": "https://example.test/releases/download/v1",
		"https://example.test/release-manifest.json":                      "https://example.test",
		"release-manifest.json":                                           "",
		"":                                                                "",
	}
	for in, want := range cases {
		if got := assetBaseURL(in); got != want {
			t.Errorf("assetBaseURL(%q) = %q, want %q", in, got, want)
		}
	}
}
