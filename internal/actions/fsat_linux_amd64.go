//go:build linux && amd64

package actions

import "syscall"

const sysFstatat = syscall.SYS_NEWFSTATAT
