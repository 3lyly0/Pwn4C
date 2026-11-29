package updater

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const cacheTTL = 24 * time.Hour

type cacheEntry struct {
	CheckedAt    time.Time `json:"checked_at"`
	ETag         string    `json:"etag"`
	ManifestBody []byte    `json:"manifest_body"`
	ManifestSig  []byte    `json:"manifest_sig"`
	AssetBaseURL string    `json:"asset_base_url"`
}

func cachePath() string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		return ""
	}
	return filepath.Join(base, "pwn4c", "update-check.json")
}

func loadCache() (*cacheEntry, *Manifest) {
	path := cachePath()
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	var entry cacheEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, nil
	}
	if time.Since(entry.CheckedAt) > cacheTTL {
		return nil, nil
	}
	m, err := VerifyManifest(entry.ManifestBody, entry.ManifestSig)
	if err != nil {
		return nil, nil
	}
	return &entry, m
}

func saveCache(entry *cacheEntry) {
	path := cachePath()
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, raw, 0600)
}
