//go:build linux && amd64

package tools

import "syscall"

const sysFstatat = syscall.SYS_NEWFSTATAT
