package journal

import (
	"os/exec"
	"syscall"
)

// setDeathSignal stops journalctl if the daemon dies without cleaning up.
func setDeathSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
