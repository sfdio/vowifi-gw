//go:build linux

package egress

import "syscall"

// childSysProcAttr asks the kernel to SIGKILL the proxy core if vowifid dies
// without running its shutdown path, so no orphan keeps a SOCKS port open.
func childSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
}
