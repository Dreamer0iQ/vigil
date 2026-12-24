//go:build windows

package remote

import (
	"io"
	"os"

	"golang.org/x/crypto/ssh/agent"
)

const windowsSSHAgentPipe = `\\.\pipe\openssh-ssh-agent`

func connectSSHAgent() (agent.ExtendedAgent, io.Closer, error) {
	pipe, err := os.OpenFile(windowsSSHAgentPipe, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	return agent.NewClient(pipe), pipe, nil
}
