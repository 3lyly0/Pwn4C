// Package config stores operator conveniences that are not part of the drone
// protocol. Target profiles are plain JSON files under the user's config
// directory so they can be edited, copied, and committed to a lab repo.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Profile is a named target: which AP, which channels, and how to capture it.
// Empty fields mean "use the command's own default".
type Profile struct {
	Name      string `json:"name"`
	DroneID   string `json:"drone_id,omitempty"`
	BSSID     string `json:"bssid,omitempty"`
	Channels  []int  `json:"channels,omitempty"`
	Band      string `json:"band,omitempty"`
	DwellMs   int    `json:"dwell_ms,omitempty"`
	OutputDir string `json:"output_dir,omitempty"`
	Persist   bool   `json:"persist,omitempty"`
	TTLSec    int    `json:"ttl_sec,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

var profileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Dir returns the directory that holds the profile JSON files. PWN4C_CONFIG_DIR
// points at the config root, so tests and portable installs can redirect it.
func Dir() (string, error) {
	if root := os.Getenv("PWN4C_CONFIG_DIR"); root != "" {
		return filepath.Join(root, "profiles"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, ".config", "pwn4c", "profiles"), nil
}

// Save validates p and writes it as <name>.json with a trailing newline.
func Save(p Profile) error {
	if err := validate(p); err != nil {
		return err
	}
	path, err := profilePath(p.Name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create profile directory: %w", err)
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("encode profile: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write profile: %w", err)
	}
	return nil
}

// Load reads and validates one profile. Unknown fields are rejected so a typo
// in a hand-edited file cannot be silently ignored.
func Load(name string) (Profile, error) {
	if !profileNamePattern.MatchString(name) {
		return Profile{}, fmt.Errorf("invalid profile name %q", name)
	}
	path, err := profilePath(name)
	if err != nil {
		return Profile{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Profile{}, fmt.Errorf("profile %q not found", name)
		}
		return Profile{}, fmt.Errorf("open profile: %w", err)
	}
	defer f.Close()

	var p Profile
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Profile{}, fmt.Errorf("profile %q: %w", name, err)
	}
	if err := validate(p); err != nil {
		return Profile{}, fmt.Errorf("profile %q: %w", name, err)
	}
	return p, nil
}

// List returns every valid profile sorted by name. A missing directory is not
// an error: no profiles have been saved yet.
func List() ([]Profile, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read profile directory: %w", err)
	}
	var out []Profile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		p, err := Load(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Delete removes one profile file.
func Delete(name string) error {
	if !profileNamePattern.MatchString(name) {
		return fmt.Errorf("invalid profile name %q", name)
	}
	path, err := profilePath(name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("profile %q not found", name)
		}
		return fmt.Errorf("delete profile: %w", err)
	}
	return nil
}

// profilePath joins the profile name onto Dir and proves the result stays
// inside it. The name pattern already rejects separators; the Rel check is the
// second line of defense against a future loosening of that pattern.
func profilePath(name string) (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name+".json")
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return "", fmt.Errorf("resolve profile path: %w", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("invalid profile name %q", name)
	}
	return path, nil
}

func validate(p Profile) error {
	if !profileNamePattern.MatchString(p.Name) {
		return fmt.Errorf("invalid profile name %q", p.Name)
	}
	if p.BSSID != "" {
		hw, err := net.ParseMAC(p.BSSID)
		if err != nil || len(hw) != 6 {
			return fmt.Errorf("invalid bssid %q (need a 6-octet MAC)", p.BSSID)
		}
	}
	if len(p.Channels) > 14 {
		return fmt.Errorf("too many channels (%d, max 14)", len(p.Channels))
	}
	for _, ch := range p.Channels {
		if ch < 1 || ch > 13 {
			return fmt.Errorf("invalid channel %d (must be 1-13)", ch)
		}
	}
	if p.Band != "" && p.Band != "2.4" {
		return fmt.Errorf("invalid band %q (this radio is 2.4 GHz only)", p.Band)
	}
	if p.DwellMs != 0 && (p.DwellMs < 50 || p.DwellMs > 60000) {
		return fmt.Errorf("invalid dwell_ms %d (must be 50-60000)", p.DwellMs)
	}
	if p.TTLSec != 0 && (p.TTLSec < 1 || p.TTLSec > 86400) {
		return fmt.Errorf("invalid ttl_sec %d (must be 1-86400)", p.TTLSec)
	}
	if len(p.DroneID) > 64 || strings.ContainsAny(p.DroneID, `/\`) {
		return fmt.Errorf("invalid drone_id %q", p.DroneID)
	}
	if len(p.Notes) > 200 {
		return fmt.Errorf("notes too long (%d, max 200)", len(p.Notes))
	}
	return nil
}
