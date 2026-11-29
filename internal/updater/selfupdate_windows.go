//go:build windows

package updater

import "os"

func replaceExecutable(tempPath, exePath string) error {
	return replaceWithBackup(tempPath, exePath, os.Rename)
}

func relaunch(_ string) error {
	return nil
}
