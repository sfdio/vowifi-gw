//go:build !linux

package egress

import "syscall"

func childSysProcAttr() *syscall.SysProcAttr { return nil }
