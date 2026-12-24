//go:build linux && arm64

package tools

import "syscall"

const sysFstatat = syscall.SYS_FSTATAT
