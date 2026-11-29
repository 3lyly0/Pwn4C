package main

import (
	"github.com/3lyly0/Pwn4C/cmd/pwn4c/cmd"
	"github.com/3lyly0/Pwn4C/internal/updater"
)

func main() {
	updater.CleanupStaleOld()
	cmd.Execute()
}
