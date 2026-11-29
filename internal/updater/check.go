package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	defaultReleaseAPI = "https://api.github.com/repos/3lyly0/Pwn4C/releases/latest"
	maxManifestBytes  = 2 * 1024 * 1024
	checkTimeout      = 2 * time.Second
)

type CheckOpts struct {
	Force   bool
	Current string
}

type Release struct {
	Manifest     *Manifest
	AssetBaseURL string
}

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type releaseInfo struct {
	TagName string         `json:"tag_name"`
	Assets  []releaseAsset `json:"assets"`
}

func (r *releaseInfo) assetURL(name string) string {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.BrowserDownloadURL
		}
	}
	return ""
}

var httpClient = &http.Client{
	Timeout: checkTimeout,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing non-https redirect")
		}
		return nil
	},
}

func Check(ctx context.Context, opts CheckOpts) *Release {
	if os.Getenv("PWN4C_NO_UPDATE_CHECK") == "1" {
		return nil
	}
	if !updatesEnabled() {
		return nil
	}

	if !opts.Force {
		if entry, m := loadCache(); m != nil {
			if Compare(m.Version, opts.Current) > 0 {
				return &Release{Manifest: m, AssetBaseURL: entry.AssetBaseURL}
			}
			return nil
		}
	}

	apiURL := os.Getenv("PWN4C_RELEASE_API_URL")
	if apiURL == "" {
		apiURL = defaultReleaseAPI
	}

	info, err := fetchRelease(ctx, apiURL)
	if err != nil {
		return nil
	}

	manifestURL := info.assetURL("release-manifest.json")
	sigURL := info.assetURL("release-manifest.json.sig")
	if manifestURL == "" || sigURL == "" {
		return nil
	}

	body, err := fetch(ctx, manifestURL)
	if err != nil {
		return nil
	}
	sigText, err := fetch(ctx, sigURL)
	if err != nil {
		return nil
	}

	m, err := VerifyManifest(body, sigText)
	if err != nil {
		return nil
	}

	base := assetBaseURL(manifestURL)
	saveCache(&cacheEntry{
		CheckedAt:    time.Now(),
		ManifestBody: body,
		ManifestSig:  sigText,
		AssetBaseURL: base,
	})
	if !opts.Force && Compare(m.Version, opts.Current) <= 0 {
		return nil
	}
	return &Release{Manifest: m, AssetBaseURL: base}
}

func fetchRelease(ctx context.Context, url string) (*releaseInfo, error) {
	body, err := fetch(ctx, url)
	if err != nil {
		return nil, err
	}
	var info releaseInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

func fetch(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pwn4c-updater")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	return readLimited(resp.Body, maxManifestBytes)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response too large")
	}
	return body, nil
}

func assetBaseURL(manifestURL string) string {
	i := strings.LastIndex(manifestURL, "/")
	if i <= 0 {
		return ""
	}
	return manifestURL[:i]
}
