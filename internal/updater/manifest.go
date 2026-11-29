package updater

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

type CLIEntry struct {
	Asset  string `json:"asset"`
	SHA256 string `json:"sha256"`
}

type DroneEntry struct {
	Asset      string `json:"asset"`
	SHA256     string `json:"sha256"`
	Ed25519Sig string `json:"ed25519_sig"`
}

type DroneArtifacts struct {
	Daemon   DroneEntry `json:"daemon"`
	Firmware DroneEntry `json:"firmware"`
}

type Manifest struct {
	SchemaVersion int                 `json:"schema_version"`
	Version       string              `json:"version"`
	MinCLIVersion string              `json:"min_cli_version"`
	ProtoVersion  int                 `json:"proto_version"`
	FwTreeHash    string              `json:"fw_tree_hash"`
	DaemonVersion string              `json:"daemon_version"`
	CLI           map[string]CLIEntry `json:"cli"`
	Drone         DroneArtifacts      `json:"drone"`
}

func VerifyManifest(body, sigText []byte) (*Manifest, error) {
	if !updatesEnabled() {
		return nil, fmt.Errorf("updater disabled")
	}
	pub, err := hex.DecodeString(manifestVerifyKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid embedded public key")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid manifest signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), body, sig) {
		return nil, fmt.Errorf("manifest signature verification failed")
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("manifest JSON: %w", err)
	}
	if m.SchemaVersion != 1 {
		return nil, fmt.Errorf("unknown manifest schema_version %d", m.SchemaVersion)
	}
	if m.Version == "" {
		return nil, fmt.Errorf("manifest version is empty")
	}
	for key, entry := range m.CLI {
		if err := validateAsset(entry.Asset); err != nil {
			return nil, fmt.Errorf("manifest cli %s: %w", key, err)
		}
	}
	if err := validateAsset(m.Drone.Daemon.Asset); err != nil {
		return nil, fmt.Errorf("manifest drone daemon: %w", err)
	}
	if err := validateAsset(m.Drone.Firmware.Asset); err != nil {
		return nil, fmt.Errorf("manifest drone firmware: %w", err)
	}
	return &m, nil
}

func validateAsset(asset string) error {
	if asset == "" {
		return fmt.Errorf("asset is empty")
	}
	if path.Base(asset) != asset || strings.Contains(asset, "..") {
		return fmt.Errorf("asset %q is not a plain file name", asset)
	}
	return nil
}
