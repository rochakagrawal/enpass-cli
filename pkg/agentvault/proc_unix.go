//go:build !windows

package agentvault

import (
	"os/exec"
	"syscall"
	"time"
)

// configureCommand puts the child in its own process group and kills the whole
// group if the context is cancelled or times out.
func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
}
