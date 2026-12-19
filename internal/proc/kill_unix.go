//go:build !windows

package proc

import (
	"os"
	"os/exec"
	"syscall"
)

// setupProcGroup puts the child into its own process group so the whole
// tree can be signalled on timeout (Unix).
func setupProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killTree signals the child's process group.
func killTree(p *os.Process) {
	if p == nil {
		return
	}
	_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
}
