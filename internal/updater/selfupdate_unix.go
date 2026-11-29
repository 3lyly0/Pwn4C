//go:build !windows

package updater

import (
	"os"
	"syscall"
)

func replaceExecutable(tempPath, exePath string) error {
	if err := os.Chmod(tempPath, 0o755); err != nil {
		return err
	}
	return os.Rename(tempPath, exePath)
}

func relaunch(exePath string) error {
	return syscall.Exec(exePath, os.Args, os.Environ())
}
