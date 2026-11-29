package hook

import (
	"os/exec"
	"syscall"
)

// isolate puts the hook in its own process group so a timeout also stops
// anything it started.
func isolate(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
