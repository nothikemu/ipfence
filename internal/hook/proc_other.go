//go:build !linux

package hook

import "os/exec"

func isolate(*exec.Cmd) {}
