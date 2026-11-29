package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func resetUpdateFlags(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		for _, name := range []string{"cli-only", "drone-only", "yes", "drone", "target"} {
			f := updateCmd.Flags().Lookup(name)
			if f == nil {
				continue
			}
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
		updateCLIOnly = false
		updateDroneOnly = false
		updateYes = false
		updateDroneFlag = false
		updateTarget = ""
	})
}

func TestUpdateCommandFlags(t *testing.T) {
	resetUpdateFlags(t)
	for _, name := range []string{"cli-only", "drone-only", "yes", "drone", "target"} {
		if updateCmd.Flags().Lookup(name) == nil {
			t.Errorf("missing --%s flag", name)
		}
	}
}

func TestUpdateCommandDisabled(t *testing.T) {
	resetUpdateFlags(t)
	t.Setenv("PWN4C_NO_UPDATE_CHECK", "")
	t.Setenv("PWN4C_RELEASE_API_URL", "http://127.0.0.1:1/releases/latest")

	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetIn(strings.NewReader(""))
	rootCmd.SetArgs([]string{"update"})
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetIn(nil)
		rootCmd.SetArgs(nil)
	})

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("update: %v", err)
	}
	if !strings.Contains(buf.String(), "Could not check for updates") {
		t.Fatalf("output = %q", buf.String())
	}
}
