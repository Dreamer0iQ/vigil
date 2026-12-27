//go:build !linux

package main

import (
	"errors"
	"strings"
)

var errLinuxDaemonOnly = errors.New("vigil daemon runs on Linux hosts only; use 'vigil connect' or 'vigil tui' to manage remote Linux hubs over SSH")

func resolveConfigPath(explicit string) string {
	return strings.TrimSpace(explicit)
}

func hasLocalConfig(string) bool {
	return false
}

func dispatchLocalStart(string) error              { return errLinuxDaemonOnly }
func dispatchLocalSetup(string, []string) error    { return errLinuxDaemonOnly }
func dispatchLocalMigrate(string, []string) error  { return errLinuxDaemonOnly }
func dispatchLocalStatus(string, []string) error   { return errLinuxDaemonOnly }
func dispatchLocalScan(string) error               { return errLinuxDaemonOnly }
func dispatchLocalHunt(string) error               { return errLinuxDaemonOnly }
func dispatchLocalVulns(string) error              { return errLinuxDaemonOnly }
func dispatchLocalDoctor(string) error             { return errLinuxDaemonOnly }
func dispatchLocalWork(string, []string) error     { return errLinuxDaemonOnly }
func dispatchLocalAutonomy(string, []string) error { return errLinuxDaemonOnly }
func dispatchLocalAIMode(string, []string) error   { return errLinuxDaemonOnly }
func dispatchLocalUndo(string, []string) error     { return errLinuxDaemonOnly }
func dispatchLocalNodes(string, []string) error    { return errLinuxDaemonOnly }
func dispatchLocalToken(string) error              { return errLinuxDaemonOnly }
func dispatchLocalHealthcheck(string, []string) error {
	return errLinuxDaemonOnly
}

func dispatchLocalChain(string, []string) error         { return errLinuxDaemonOnly }
func dispatchLocalArchiveChain(string, []string) error  { return errLinuxDaemonOnly }
func dispatchLocalDeadmanRevert(string, []string) error { return errLinuxDaemonOnly }
