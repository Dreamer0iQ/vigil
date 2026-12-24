package remote

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type testSSHServerConfig struct {
	HostSigner        ssh.Signer
	ExtraHostSigners  []ssh.Signer
	AllowedPubKeys    []ssh.PublicKey
	PasswordOnly      bool
	AcceptedPassword  string
	ExecHandler       func(cmd string) (stdout string, exitCode uint32)
	ExecStreamHandler func(cmd string, ch ssh.Channel) (exitCode uint32)
	AllowDirectTCPIP  bool
	DropKeepAlive     bool
	HangSessions      bool
	HandshakeDelay    time.Duration
}

type testSSHServer struct {
	Addr             string
	Host             string
	Port             int
	HostKey          ssh.PublicKey
	HostKeyFP        string
	PasswordAttempts atomic.Int32
	PubKeyAttempts   atomic.Int32
	ExecCommands     []string
	ActiveConns      atomic.Int32

	mu       sync.Mutex
	listener net.Listener
	wg       sync.WaitGroup
	closed   atomic.Bool
}

func generateTestEd25519Key(t *testing.T, passphrase string) (keyPath string, signer ssh.Signer, pub ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err = ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test-encrypted-key", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "test-key")
	}
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	dir := t.TempDir()
	keyPath = filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	return keyPath, signer, signer.PublicKey()
}

func startTestSSHServer(t *testing.T, cfg testSSHServerConfig) *testSSHServer {
	t.Helper()

	hostSigner := cfg.HostSigner
	if hostSigner == nil {
		_, hostSigner, _ = generateTestEd25519Key(t, "")
	}

	srv := &testSSHServer{
		HostKey:   hostSigner.PublicKey(),
		HostKeyFP: ssh.FingerprintSHA256(hostSigner.PublicKey()),
	}

	sshCfg := &ssh.ServerConfig{}
	if cfg.PasswordOnly {
		sshCfg.PasswordCallback = func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			srv.PasswordAttempts.Add(1)
			if string(password) == cfg.AcceptedPassword {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid password")
		}
	} else {
		sshCfg.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			srv.PubKeyAttempts.Add(1)
			for _, allowed := range cfg.AllowedPubKeys {
				if bytes.Equal(allowed.Marshal(), key.Marshal()) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, fmt.Errorf("unauthorized public key")
		}
		if cfg.AcceptedPassword != "" {
			sshCfg.PasswordCallback = func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				srv.PasswordAttempts.Add(1)
				return nil, fmt.Errorf("password auth disabled")
			}
		}
	}
	sshCfg.AddHostKey(hostSigner)
	for _, extra := range cfg.ExtraHostSigners {
		if extra != nil {
			sshCfg.AddHostKey(extra)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test ssh server: %v", err)
	}
	srv.listener = ln
	srv.Addr = ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(srv.Addr)
	srv.Host = host
	srv.Port, _ = strconv.Atoi(portStr)

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				srv.handleConn(c, sshCfg, cfg)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		srv.Close()
	})
	return srv
}

func (s *testSSHServer) Close() {
	if s.closed.Swap(true) {
		return
	}
	_ = s.listener.Close()
	s.wg.Wait()
}

func (s *testSSHServer) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.ExecCommands))
	copy(out, s.ExecCommands)
	return out
}

func (s *testSSHServer) handleConn(raw net.Conn, sshCfg *ssh.ServerConfig, cfg testSSHServerConfig) {
	defer raw.Close()
	if cfg.HandshakeDelay > 0 {
		time.Sleep(cfg.HandshakeDelay)
	}
	sConn, chans, reqs, err := ssh.NewServerConn(raw, sshCfg)
	if err != nil {
		return
	}
	s.ActiveConns.Add(1)
	defer func() {
		s.ActiveConns.Add(-1)
		_ = sConn.Close()
	}()

	go func() {
		for req := range reqs {
			if req.Type == sshKeepAliveRequestName && cfg.DropKeepAlive {
				// Intentionally drop keepalive reply to simulate blackholed link!
				continue
			}
			if req.WantReply {
				_ = req.Reply(req.Type == sshKeepAliveRequestName, nil)
			}
		}
	}()

	for newChan := range chans {
		switch newChan.ChannelType() {
		case "session":
			if cfg.HangSessions {
				// Intentionally ignore session open request to simulate blackholed NewSession!
				continue
			}
			ch, requests, err := newChan.Accept()
			if err != nil {
				continue
			}
			go s.handleSession(ch, requests, cfg)
		case "direct-tcpip":
			if !cfg.AllowDirectTCPIP {
				_ = newChan.Reject(ssh.Prohibited, "direct-tcpip disabled")
				continue
			}
			var payload struct {
				DestAddr   string
				DestPort   uint32
				OriginAddr string
				OriginPort uint32
			}
			if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, "bad payload")
				continue
			}
			dest := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
			remoteConn, err := net.Dial("tcp", dest)
			if err != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, requests, err := newChan.Accept()
			if err != nil {
				_ = remoteConn.Close()
				continue
			}
			go ssh.DiscardRequests(requests)
			go proxyBidirectional(ch, remoteConn)
		default:
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel")
		}
	}
}

func (s *testSSHServer) handleSession(ch ssh.Channel, requests <-chan *ssh.Request, cfg testSSHServerConfig) {
	defer ch.Close()
	for req := range requests {
		switch req.Type {
		case "exec":
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)

			s.mu.Lock()
			s.ExecCommands = append(s.ExecCommands, payload.Command)
			s.mu.Unlock()

			var exitCode uint32
			if cfg.ExecStreamHandler != nil {
				exitCode = cfg.ExecStreamHandler(payload.Command, ch)
			} else if cfg.ExecHandler != nil {
				var stdout string
				stdout, exitCode = cfg.ExecHandler(payload.Command)
				if stdout != "" {
					_, _ = io.WriteString(ch, stdout)
				}
			}
			var status [4]byte
			binary.BigEndian.PutUint32(status[:], exitCode)
			_, _ = ch.SendRequest("exit-status", false, status[:])
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func proxyBidirectional(ch ssh.Channel, conn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, ch)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, conn)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	_ = ch.Close()
	_ = conn.Close()
}
