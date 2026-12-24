//go:build !windows

package remote

import (
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh/agent"
)

func connectSSHAgent() (agent.ExtendedAgent, io.Closer, error) {
	sock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	if sock == "" {
		return nil, nil, nil
	}
	// #nosec G704 -- dials local Unix domain socket from SSH_AUTH_SOCK for ssh-agent auth (never network SSRF)
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	return agent.NewClient(conn), conn, nil
}
