package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func setTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifestVerifyKey = hex.EncodeToString(pub)
	t.Cleanup(func() { manifestVerifyKey = ManifestPubKeyHex })
	return priv
}

func TestUpdatesEnabledWithDefaultKey(t *testing.T) {
	manifestVerifyKey = ManifestPubKeyHex
	if !updatesEnabled() {
		t.Fatal("updatesEnabled() = false with the production key")
	}
}

func TestUpdatesEnabledWithPlaceholderKey(t *testing.T) {
	manifestVerifyKey = strings.Repeat("0", 64)
	t.Cleanup(func() { manifestVerifyKey = ManifestPubKeyHex })
	if updatesEnabled() {
		t.Fatal("updatesEnabled() = true with the all-zero placeholder")
	}
}

func manifestJSON(version string, schema int) []byte {
	m := Manifest{
		SchemaVersion: schema,
		Version:       version,
		MinCLIVersion: "v1.0.0",
		ProtoVersion:  2,
		FwTreeHash:    strings.Repeat("a", 64),
		DaemonVersion: "v1.0.0",
		CLI: map[string]CLIEntry{
			"linux-amd64": {Asset: "pwn4c-linux-amd64", SHA256: strings.Repeat("b", 64)},
		},
		Drone: DroneArtifacts{
			Daemon:   DroneEntry{Asset: "pwn4cd-mips", SHA256: strings.Repeat("c", 64), Ed25519Sig: strings.Repeat("d", 128)},
			Firmware: DroneEntry{Asset: "pwn4c-firmware-mi4c-sysupgrade.bin", SHA256: strings.Repeat("e", 64), Ed25519Sig: strings.Repeat("f", 128)},
		},
	}
	body, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return body
}

func signHex(priv ed25519.PrivateKey, body []byte) []byte {
	return []byte(hex.EncodeToString(ed25519.Sign(priv, body)))
}

func TestVerifyManifestValid(t *testing.T) {
	priv := setTestKey(t)
	body := manifestJSON("v1.2.3", 1)
	m, err := VerifyManifest(body, signHex(priv, body))
	if err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}
	if m.Version != "v1.2.3" || m.ProtoVersion != 2 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if m.Drone.Daemon.Ed25519Sig != strings.Repeat("d", 128) {
		t.Fatalf("daemon sig = %q", m.Drone.Daemon.Ed25519Sig)
	}
}

func TestVerifyManifestAcceptsTrailingNewline(t *testing.T) {
	priv := setTestKey(t)
	body := manifestJSON("v1.2.3", 1)
	sig := append(signHex(priv, body), '\n')
	if _, err := VerifyManifest(body, sig); err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}
}

func TestVerifyManifestTamperedBody(t *testing.T) {
	priv := setTestKey(t)
	body := manifestJSON("v1.2.3", 1)
	sig := signHex(priv, body)
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)-2] ^= 0x01
	if _, err := VerifyManifest(tampered, sig); err == nil {
		t.Fatal("tampered body accepted")
	}
}

func TestVerifyManifestRejectsUnsafeAsset(t *testing.T) {
	priv := setTestKey(t)
	base := manifestJSON("v1.2.3", 1)

	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"cli slash", func(m *Manifest) {
			m.CLI["linux-amd64"] = CLIEntry{Asset: "sub/pwn4c", SHA256: strings.Repeat("b", 64)}
		}},
		{"cli dotdot", func(m *Manifest) {
			m.CLI["linux-amd64"] = CLIEntry{Asset: "..", SHA256: strings.Repeat("b", 64)}
		}},
		{"cli empty", func(m *Manifest) {
			m.CLI["linux-amd64"] = CLIEntry{Asset: "", SHA256: strings.Repeat("b", 64)}
		}},
		{"daemon slash", func(m *Manifest) {
			m.Drone.Daemon.Asset = "sub/pwn4cd-mips"
		}},
		{"firmware dotdot", func(m *Manifest) {
			m.Drone.Firmware.Asset = "../pwn4c-firmware.bin"
		}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var m Manifest
			if err := json.Unmarshal(base, &m); err != nil {
				t.Fatal(err)
			}
			c.mutate(&m)
			body, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyManifest(body, signHex(priv, body)); err == nil {
				t.Fatal("unsafe asset was accepted")
			}
		})
	}
}

func TestVerifyManifestDisabled(t *testing.T) {
	body := manifestJSON("v1.2.3", 1)
	if _, err := VerifyManifest(body, []byte(strings.Repeat("0", 128))); err == nil {
		t.Fatal("placeholder key did not disable verification")
	}
}

func TestVerifyManifestBadSignatureEncoding(t *testing.T) {
	setTestKey(t)
	body := manifestJSON("v1.2.3", 1)
	cases := [][]byte{
		[]byte("not-hex"),
		[]byte(strings.Repeat("0", 126)),
		[]byte(strings.Repeat("0", 130)),
		{},
	}
	for _, sig := range cases {
		if _, err := VerifyManifest(body, sig); err == nil {
			t.Fatalf("accepted bad signature %q", sig)
		}
	}
}

func TestVerifyManifestWrongSchema(t *testing.T) {
	priv := setTestKey(t)
	body := manifestJSON("v1.2.3", 2)
	if _, err := VerifyManifest(body, signHex(priv, body)); err == nil {
		t.Fatal("schema 2 accepted")
	}
}

func TestVerifyManifestEmptyVersion(t *testing.T) {
	priv := setTestKey(t)
	body := manifestJSON("", 1)
	if _, err := VerifyManifest(body, signHex(priv, body)); err == nil {
		t.Fatal("empty version accepted")
	}
}
