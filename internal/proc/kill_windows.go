//go:build windows

package proc

import (
	"os"
	"os/exec"
)

// setupProcGroup is a no-op on Windows; the tree kill goes through taskkill.
func setupProcGroup(cmd *exec.Cmd) {}

// killTree asks taskkill to terminate the whole process tree. taskkill is
// invoked with an argument vector (no shell involved).
func killTree(p *os.Process) {
	if p == nil {
		return
	}
	c := exec.Command("taskkill", "/T", "/F", "/PID", itoa(p.Pid))
	_ = c.Run()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}
