package drone

import (
	"encoding/json"
	"testing"

	"github.com/3lyly0/Pwn4C/internal/protocol/ndjson"
)

// WIFI_CONNECT must always carry an explicit share flag: the daemon defaults
// to sharing when the key is absent, so omitting it would make --no-share a
// no-op against newer firmware.
func TestWifiConnectParams(t *testing.T) {
	p := wifiConnectParams("TestNet", "", "", "", "", true)
	raw, err := ndjson.MarshalParams(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"share":true,"ssid":"TestNet"}` {
		t.Fatalf("params = %s", raw)
	}

	p = wifiConnectParams("TestNet", "p@ssw0rd!", "aa:bb:cc:dd:ee:ff", "sae-mixed", "02:11:22:33:44:55", false)
	raw, err = ndjson.MarshalParams(p)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bssid":"aa:bb:cc:dd:ee:ff","encryption":"sae-mixed","mac":"02:11:22:33:44:55","psk":"p@ssw0rd!","share":false,"ssid":"TestNet"}`
	if string(raw) != want {
		t.Fatalf("params = %s", raw)
	}
}

// Older firmware omits "sharing"; the zero value must read as "not sharing"
// so the CLI does not claim NAT that is not installed.
func TestWifiLinkStatusSharing(t *testing.T) {
	var legacy WifiLinkStatus
	if err := json.Unmarshal([]byte(`{"connected":true,"ssid":"TestNet"}`), &legacy); err != nil {
		t.Fatalf("legacy status: %v", err)
	}
	if legacy.Sharing {
		t.Fatal("legacy Sharing = true, want false")
	}

	var current WifiLinkStatus
	if err := json.Unmarshal([]byte(`{"connected":true,"sharing":true}`), &current); err != nil {
		t.Fatalf("current status: %v", err)
	}
	if !current.Sharing {
		t.Fatal("Sharing = false, want true")
	}
}
