//go:build windows

package agentvault

import "os/exec"

func configureCommand(cmd *exec.Cmd) {
	// Windows process-group killing is outside the first slice; context
	// cancellation kills the direct child via os/exec.
}
