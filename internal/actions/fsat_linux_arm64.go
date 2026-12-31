//go:build linux && arm64

package actions

import "syscall"

const sysFstatat = syscall.SYS_FSTATAT
