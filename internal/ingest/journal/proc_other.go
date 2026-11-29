//go:build !linux

package journal

import "os/exec"

func setDeathSignal(*exec.Cmd) {}
