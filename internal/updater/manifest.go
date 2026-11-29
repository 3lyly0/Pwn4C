package updater

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	return &m, nil
}
