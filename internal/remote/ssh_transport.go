package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	defaultSSHDialTimeout      = 15 * time.Second
	defaultSSHKeepAlive        = 30 * time.Second
	defaultSSHKeepAliveTimeout = 10 * time.Second
	maxProxyJumpHops           = 8
	maxSSHCommandOutputBytes   = 256 << 10 // 256 KiB per stdout/stderr stream in RunCommand
	sshKeepAliveRequestName    = "keepalive@openssh.com"
)

var (
	// ErrNoSSHKeys is returned when no usable SSH private keys or agent signers are available.
	ErrNoSSHKeys = errors.New("no SSH public-key credentials available (password authentication is disabled)")
	// ErrPassphraseRequired is returned when an explicitly requested key is encrypted and no PassphraseFn was provided.
	ErrPassphraseRequired = errors.New("SSH private key is encrypted and requires a passphrase")
	// ErrHostKeyMismatch is returned when a server's host key differs from known_hosts or the pinned profile fingerprint.
	ErrHostKeyMismatch = errors.New("SSH host key mismatch (possible MITM attack)")
	// ErrUnknownHostKey is returned when a server's host key is not in known_hosts and no TOFU callback accepted it.
	ErrUnknownHostKey = errors.New("unknown SSH host key")
	// ErrHostKeyRejected is returned when the TOFU callback declines or fails to trust an unknown host key.
	ErrHostKeyRejected = errors.New("SSH host key rejected")
	// ErrNotConnected is returned when using an SSHTunnel before Connect or after disconnect/Close.
	ErrNotConnected = errors.New("SSH tunnel is not connected")
	// ErrCommandOutputLimit is returned when RunCommand output exceeds maxSSHCommandOutputBytes.
	ErrCommandOutputLimit = errors.New("remote SSH command output exceeded limit")

	knownHostsMu sync.Mutex

	openSSHDefaultHostKeyAlgos = []string{
		ssh.KeyAlgoED25519,
		ssh.CertAlgoED25519v01,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.CertAlgoECDSA256v01,
		ssh.CertAlgoECDSA384v01,
		ssh.CertAlgoECDSA521v01,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256,
		ssh.CertAlgoRSASHA512v01,
		ssh.CertAlgoRSASHA256v01,
		ssh.KeyAlgoRSA,
		ssh.CertAlgoRSAv01,
	}
)

// HostKeyMismatchError provides detailed fingerprint diagnostics for a host-key mismatch.
type HostKeyMismatchError struct {
	Host     string
	KeyType  string
	Expected string
	Actual   string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("%s for %s (%s): expected %s, got %s",
		ErrHostKeyMismatch.Error(), e.Host, e.KeyType, e.Expected, e.Actual)
}

func (e *HostKeyMismatchError) Unwrap() error { return ErrHostKeyMismatch }

// UnknownHostKeyError describes an unverified host key encountered without an accepting TOFU callback.
type UnknownHostKeyError struct {
	Host        string
	KeyType     string
	Fingerprint string
}

func (e *UnknownHostKeyError) Error() string {
	return fmt.Sprintf("%s for %s (%s %s); host verification is required",
		ErrUnknownHostKey.Error(), e.Host, e.KeyType, e.Fingerprint)
}

func (e *UnknownHostKeyError) Unwrap() error { return ErrUnknownHostKey }

// DialOptions configures key decryption, host-key TOFU verification, and timeouts
// for SSH connections. Password authentication is NEVER supported.
type DialOptions struct {
	// PassphraseFn optionally prompts for the passphrase of an encrypted SSH private key.
	PassphraseFn func(keyPath string) (string, error)
	// TrustHostKeyFn optionally prompts for interactive TOFU confirmation on an unknown host key.
	// If nil, unknown hosts fail closed. Never invoked on a host-key mismatch.
	TrustHostKeyFn func(host, keyType, fp string) (bool, error)
	// Timeout limits each TCP dial and SSH handshake attempt (default 15s).
	Timeout time.Duration
	// KeepAliveInterval controls periodic SSH keepalive probes (default 30s; <0 disables).
	KeepAliveInterval time.Duration
	// KeepAliveTimeout limits how long monitorConnection waits for a keepalive reply (default 10s).
	KeepAliveTimeout time.Duration
	// KnownHostsPath overrides ~/.ssh/known_hosts when non-empty.
	KnownHostsPath string
	// DisableSSHAgent disables querying the local ssh-agent when true.
	DisableSSHAgent bool
	// DisableDefaultKeys disables scanning ~/.ssh/{id_ed25519,id_ecdsa,id_rsa} when true.
	DisableDefaultKeys bool
}

func (o DialOptions) dialTimeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return defaultSSHDialTimeout
}

func (o DialOptions) keepAliveInterval() time.Duration {
	if o.KeepAliveInterval < 0 {
		return 0
	}
	if o.KeepAliveInterval > 0 {
		return o.KeepAliveInterval
	}
	return defaultSSHKeepAlive
}

func (o DialOptions) keepAliveTimeout() time.Duration {
	if o.KeepAliveTimeout > 0 {
		return o.KeepAliveTimeout
	}
	return defaultSSHKeepAliveTimeout
}

func (o DialOptions) knownHostsPath() string {
	if strings.TrimSpace(o.KnownHostsPath) != "" {
		return filepath.Clean(expandTilde(o.KnownHostsPath))
	}
	return defaultKnownHostsPath()
}

// SSHTunnel manages a strict key-only SSH connection (optionally over ProxyJump hops)
// and dials remote loopback targets entirely in-process with zero local port binding.
type SSHTunnel struct {
	profile RemoteProfile
	opts    DialOptions

	dialMu     sync.Mutex
	mu         sync.RWMutex
	client     *ssh.Client
	jumps      []*ssh.Client
	hostKeyFP  string
	connected  bool
	closed     bool
	stopCh     chan struct{}
	dialCancel context.CancelFunc
}

// NewSSHTunnel creates an unconnected SSHTunnel for profile and opts.
func NewSSHTunnel(profile RemoteProfile, opts DialOptions) *SSHTunnel {
	p := profile.WithDefaults()
	return &SSHTunnel{
		profile: p,
		opts:    opts,
	}
}

// Connect establishes the SSH tunnel (including any ProxyJump chain) using strictly
// public-key authentication and verified host keys. Calling Connect on an already
// connected tunnel is a no-op.
func (t *SSHTunnel) Connect(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	t.dialMu.Lock()
	defer t.dialMu.Unlock()

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrNotConnected
	}
	if t.connected && t.client != nil {
		t.mu.Unlock()
		return nil
	}
	// Clean up any stale half-closed client before re-dialing.
	oldClient, oldJumps, oldStop := t.detachLocked()
	dialCtx, cancel := context.WithCancel(ctx)
	t.dialCancel = cancel
	t.mu.Unlock()
	defer func() {
		cancel()
		t.mu.Lock()
		t.dialCancel = nil
		t.mu.Unlock()
	}()

	closeSSHResources(oldClient, oldJumps, oldStop)
	return t.connectFresh(dialCtx)
}

// Reconnect tears down any active SSH session and establishes a fresh connection.
func (t *SSHTunnel) Reconnect(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	t.dialMu.Lock()
	defer t.dialMu.Unlock()

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrNotConnected
	}
	oldClient, oldJumps, oldStop := t.detachLocked()
	dialCtx, cancel := context.WithCancel(ctx)
	t.dialCancel = cancel
	t.mu.Unlock()
	defer func() {
		cancel()
		t.mu.Lock()
		t.dialCancel = nil
		t.mu.Unlock()
	}()

	closeSSHResources(oldClient, oldJumps, oldStop)
	return t.connectFresh(dialCtx)
}

func (t *SSHTunnel) connectFresh(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	stanzas := loadUserSSHConfigStanzas()

	// Enrich target from ~/.ssh/config if fields like user, port, identity, or ProxyJump were omitted.
	lookupTarget := t.profile.SSHAlias
	if lookupTarget == "" {
		lookupTarget = t.profile.SSHHost
	}
	resolved := resolveSSHHostWithStanzas(lookupTarget, stanzas)

	targetHost := t.profile.SSHHost
	if targetHost == "" {
		targetHost = resolved.HostName
	}
	if targetHost == "" {
		return errors.New("ssh host is required")
	}
	targetPort := t.profile.SSHPort
	if targetPort <= 0 {
		targetPort = resolved.Port
	}
	if targetPort <= 0 {
		targetPort = DefaultSSHPort
	}
	targetUser := t.profile.SSHUser
	if targetUser == "" {
		targetUser = resolved.User
	}
	if targetUser == "" {
		targetUser = currentUsername()
	}

	proxyJump := strings.TrimSpace(t.profile.ProxyJump)
	if proxyJump == "" {
		proxyJump = resolved.ProxyJump
	}
	hops, err := expandProxyJumpChain(proxyJump, targetHost, targetPort, stanzas)
	if err != nil {
		return err
	}

	passCache := make(map[string]ssh.Signer)
	var openedJumps []*ssh.Client
	cleanupJumps := func() {
		for i := len(openedJumps) - 1; i >= 0; i-- {
			_ = openedJumps[i].Close()
		}
	}

	var prevClient *ssh.Client
	for _, hop := range hops {
		hopAddr := net.JoinHostPort(hop.HostName, strconv.Itoa(hop.Port))
		hopClient, _, err := t.dialHop(ctx, prevClient, hopSpec{
			user:          hop.User,
			host:          hop.HostName,
			port:          hop.Port,
			configIDFiles: hop.IdentityFiles,
		}, passCache)
		if err != nil {
			cleanupJumps()
			return fmt.Errorf("ProxyJump hop %s: %w", hopAddr, err)
		}
		openedJumps = append(openedJumps, hopClient)
		prevClient = hopClient
	}

	targetClient, fp, err := t.dialHop(ctx, prevClient, hopSpec{
		user:          targetUser,
		host:          targetHost,
		port:          targetPort,
		explicitKey:   t.profile.IdentityFile,
		configIDFiles: resolved.IdentityFiles,
		pinnedFP:      t.profile.HostKeyFP,
	}, passCache)
	if err != nil {
		cleanupJumps()
		return err
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = closeSSHResources(targetClient, openedJumps, nil)
		return ErrNotConnected
	}
	stopCh := make(chan struct{})
	t.client = targetClient
	t.jumps = openedJumps
	t.hostKeyFP = fp
	t.connected = true
	t.stopCh = stopCh
	t.mu.Unlock()

	go t.monitorConnection(targetClient, openedJumps, stopCh)
	return nil
}

// expandProxyJumpChain recursively expands ProxyJump hops (including hops whose own
// ~/.ssh/config stanzas define further ProxyJump bastions) into an ordered dial list,
// rejecting loops and chains exceeding maxProxyJumpHops.
func expandProxyJumpChain(rawJump, targetHost string, targetPort int, stanzas []sshConfigStanza) ([]DiscoveredHost, error) {
	initial := parseProxyJumpHops(rawJump)
	if len(initial) == 0 {
		return nil, nil
	}

	var chain []DiscoveredHost
	targetKey := strings.ToLower(net.JoinHostPort(targetHost, strconv.Itoa(targetPort)))
	inStack := map[string]struct{}{
		targetKey: {},
	}
	seenEndpoints := map[string]struct{}{
		targetKey: {},
	}

	var expand func(hopList []string) error
	expand = func(hopList []string) error {
		for _, rawHop := range hopList {
			hop := resolveSSHHostWithStanzas(rawHop, stanzas)
			if hop.HostName == "" {
				return fmt.Errorf("invalid ProxyJump hop %q", rawHop)
			}
			hopAddr := net.JoinHostPort(hop.HostName, strconv.Itoa(hop.Port))
			hopKey := strings.ToLower(hopAddr)
			if _, active := inStack[hopKey]; active {
				return fmt.Errorf("ProxyJump loop detected at %s", hopAddr)
			}
			if _, dup := seenEndpoints[hopKey]; dup {
				return fmt.Errorf("ProxyJump loop detected at %s", hopAddr)
			}

			inStack[hopKey] = struct{}{}
			if subHops := parseProxyJumpHops(hop.ProxyJump); len(subHops) > 0 {
				if err := expand(subHops); err != nil {
					delete(inStack, hopKey)
					return err
				}
			}
			delete(inStack, hopKey)

			if len(chain) >= maxProxyJumpHops {
				return fmt.Errorf("too many ProxyJump hops (> %d)", maxProxyJumpHops)
			}
			seenEndpoints[hopKey] = struct{}{}
			chain = append(chain, hop)
		}
		return nil
	}

	if err := expand(initial); err != nil {
		return nil, err
	}
	return chain, nil
}

type hopSpec struct {
	user          string
	host          string
	port          int
	explicitKey   string
	configIDFiles []string
	pinnedFP      string
}

func (t *SSHTunnel) dialHop(
	ctx context.Context,
	via *ssh.Client,
	spec hopSpec,
	passCache map[string]ssh.Signer,
) (*ssh.Client, string, error) {
	if spec.port <= 0 {
		spec.port = DefaultSSHPort
	}
	if spec.user == "" {
		spec.user = currentUsername()
	}

	handshakeCtx, handshakeCancel := context.WithCancel(ctx)
	defer handshakeCancel()

	deadline := newHandshakeDeadline(t.opts.dialTimeout(), handshakeCancel)
	defer deadline.Stop()

	signers, agentCloser, err := t.collectSigners(spec.explicitKey, spec.configIDFiles, passCache, deadline)
	if agentCloser != nil {
		defer agentCloser.Close()
	}
	if err != nil {
		return nil, "", err
	}
	if len(signers) == 0 {
		return nil, "", ErrNoSSHKeys
	}

	var verifiedFP string
	var fpMu sync.Mutex
	addr := net.JoinHostPort(spec.host, strconv.Itoa(spec.port))
	hostKeyCB := t.buildHostKeyCallback(handshakeCtx, deadline, addr, spec.pinnedFP, func(fp string) {
		fpMu.Lock()
		verifiedFP = fp
		fpMu.Unlock()
	})

	// SECURITY INVARIANT: Auth contains ONLY public-key authentication.
	// Password and KeyboardInteractive methods are NEVER registered.
	sshCfg := &ssh.ClientConfig{
		User:              spec.user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signers...)},
		HostKeyCallback:   hostKeyCB,
		HostKeyAlgorithms: preferredHostKeyAlgos(t.opts.knownHostsPath(), addr, spec.pinnedFP),
		Timeout:           t.opts.dialTimeout(),
	}

	tcpCtx := ctx
	var tcpCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		tcpCtx, tcpCancel = context.WithTimeout(ctx, t.opts.dialTimeout())
		defer tcpCancel()
	}

	var rawConn net.Conn
	if via != nil {
		rawConn, err = via.DialContext(tcpCtx, "tcp", addr)
	} else {
		dialer := &net.Dialer{Timeout: t.opts.dialTimeout()}
		rawConn, err = dialer.DialContext(tcpCtx, "tcp", addr)
	}
	if err != nil {
		return nil, "", fmt.Errorf("dial ssh %s: %w", addr, err)
	}

	// Start the pausable handshake timer once TCP is connected; it pauses while
	// interactive TrustHostKeyFn / PassphraseFn prompts await human input.
	deadline.Start()

	// Enforce context/timeout cancellation during the SSH handshake so it cannot hang.
	handshakeDone := make(chan struct{})
	go func() {
		select {
		case <-handshakeCtx.Done():
			_ = rawConn.Close()
		case <-handshakeDone:
		}
	}()

	cConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	deadline.Stop()
	close(handshakeDone)
	if err != nil {
		_ = rawConn.Close()
		if !errors.Is(err, ErrHostKeyMismatch) && !errors.Is(err, ErrUnknownHostKey) && !errors.Is(err, ErrHostKeyRejected) {
			if ctx.Err() != nil {
				return nil, "", fmt.Errorf("ssh handshake %s: %w", addr, ctx.Err())
			}
			if deadline.TimedOut() {
				return nil, "", fmt.Errorf("ssh handshake %s: %w", addr, context.DeadlineExceeded)
			}
		}
		return nil, "", fmt.Errorf("ssh handshake %s: %w", addr, err)
	}

	fpMu.Lock()
	fp := verifiedFP
	fpMu.Unlock()

	return ssh.NewClient(cConn, chans, reqs), fp, nil
}

type handshakeDeadline struct {
	mu       sync.Mutex
	timeout  time.Duration
	timer    *time.Timer
	paused   int
	timedOut bool
	stopped  bool
	started  bool
	onExpire func()
}

func newHandshakeDeadline(timeout time.Duration, onExpire func()) *handshakeDeadline {
	return &handshakeDeadline{
		timeout:  timeout,
		onExpire: onExpire,
	}
}

func (d *handshakeDeadline) Start() {
	if d == nil || d.timeout <= 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.started {
		return
	}
	d.started = true
	if d.paused == 0 {
		d.timer = time.AfterFunc(d.timeout, d.fire)
	}
}

func (d *handshakeDeadline) fire() {
	d.mu.Lock()
	if d.stopped || d.paused > 0 {
		d.mu.Unlock()
		return
	}
	d.timedOut = true
	fn := d.onExpire
	d.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (d *handshakeDeadline) Pause() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.paused++
	if d.timer != nil {
		d.timer.Stop()
	}
	d.mu.Unlock()
}

func (d *handshakeDeadline) Resume() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused > 0 {
		d.paused--
	}
	if d.paused == 0 && d.started && !d.stopped && !d.timedOut && d.timeout > 0 {
		if d.timer != nil {
			d.timer.Stop()
		}
		d.timer = time.AfterFunc(d.timeout, d.fire)
	}
}

func (d *handshakeDeadline) Stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.stopped = true
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.mu.Unlock()
}

func (d *handshakeDeadline) TimedOut() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.timedOut
}

type staticNetAddr string

func (a staticNetAddr) Network() string { return "tcp" }
func (a staticNetAddr) String() string  { return string(a) }

type probePublicKey struct{}

func (probePublicKey) Type() string                        { return "" }
func (probePublicKey) Marshal() []byte                     { return nil }
func (probePublicKey) Verify([]byte, *ssh.Signature) error { return errors.New("probe key") }

func expandHostKeyAlgos(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	case ssh.CertAlgoRSAv01:
		return []string{ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01}
	default:
		if keyType == "" {
			return nil
		}
		return []string{keyType}
	}
}

// preferredHostKeyAlgos inspects known_hosts for addr (supporting hashed |1|... and
// [host]:port entries via knownhosts.New) and orders existing host-key algorithms FIRST
// (prioritizing pinnedFP's matching key type when set), followed by OpenSSH-ordered defaults
// (ssh-ed25519 before ecdsa-sha2-nistp256) to prevent false MITM mismatches on multi-key servers.
func preferredHostKeyAlgos(khPath, addr, pinnedFP string) []string {
	pinnedFP = strings.TrimSpace(pinnedFP)
	var algos []string

	if cb, err := knownhosts.New(khPath); err == nil {
		khErr := cb(addr, staticNetAddr(addr), probePublicKey{})
		var keyErr *knownhosts.KeyError
		if errors.As(khErr, &keyErr) && len(keyErr.Want) > 0 {
			if pinnedFP != "" {
				for _, w := range keyErr.Want {
					if w.Key != nil && ssh.FingerprintSHA256(w.Key) == pinnedFP {
						algos = append(algos, expandHostKeyAlgos(w.Key.Type())...)
					}
				}
			}
			for _, w := range keyErr.Want {
				if w.Key != nil {
					algos = append(algos, expandHostKeyAlgos(w.Key.Type())...)
				}
			}
		}
	}

	algos = append(algos, openSSHDefaultHostKeyAlgos...)
	return dedupeStrings(algos)
}

func (t *SSHTunnel) buildHostKeyCallback(
	handshakeCtx context.Context,
	deadline *handshakeDeadline,
	expectedAddr, pinnedFP string,
	onVerified func(fp string),
) ssh.HostKeyCallback {
	pinnedFP = strings.TrimSpace(pinnedFP)
	khPath := t.opts.knownHostsPath()

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		actualFP := ssh.FingerprintSHA256(key)
		hostLabel := hostname
		if hostLabel == "" {
			hostLabel = expectedAddr
		}

		// Step 1: Enforce pinned profile fingerprint first (never prompt on mismatch).
		if pinnedFP != "" && actualFP != pinnedFP {
			return &HostKeyMismatchError{
				Host:     hostLabel,
				KeyType:  key.Type(),
				Expected: pinnedFP,
				Actual:   actualFP,
			}
		}

		// Step 2: Check known_hosts database.
		cb, err := knownhosts.New(khPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("read known_hosts %s: %w", khPath, err)
			}
			// No known_hosts file yet -> treat as unknown host.
			if pinnedFP != "" {
				onVerified(actualFP)
				return nil
			}
			return t.handleUnknownHostKey(handshakeCtx, deadline, khPath, hostLabel, key, actualFP, onVerified)
		}

		khErr := cb(hostLabel, remote, key)
		if khErr == nil {
			onVerified(actualFP)
			return nil
		}

		var keyErr *knownhosts.KeyError
		if errors.As(khErr, &keyErr) {
			if len(keyErr.Want) > 0 {
				// Hard fail on mismatch — NEVER invoke TOFU prompt!
				expected := make([]string, 0, len(keyErr.Want))
				for _, w := range keyErr.Want {
					if w.Key != nil {
						expected = append(expected, ssh.FingerprintSHA256(w.Key))
					}
				}
				return &HostKeyMismatchError{
					Host:     hostLabel,
					KeyType:  key.Type(),
					Expected: strings.Join(expected, ", "),
					Actual:   actualFP,
				}
			}
			// Host not present in known_hosts.
			if pinnedFP != "" {
				onVerified(actualFP)
				return nil
			}
			return t.handleUnknownHostKey(handshakeCtx, deadline, khPath, hostLabel, key, actualFP, onVerified)
		}

		return fmt.Errorf("verify host key for %s: %w", hostLabel, khErr)
	}
}

func (t *SSHTunnel) handleUnknownHostKey(
	handshakeCtx context.Context,
	deadline *handshakeDeadline,
	khPath, hostAddr string,
	key ssh.PublicKey,
	actualFP string,
	onVerified func(fp string),
) error {
	if handshakeCtx != nil && handshakeCtx.Err() != nil {
		return handshakeCtx.Err()
	}
	if t.opts.TrustHostKeyFn == nil {
		return &UnknownHostKeyError{
			Host:        hostAddr,
			KeyType:     key.Type(),
			Fingerprint: actualFP,
		}
	}
	deadline.Pause()
	trusted, err := t.opts.TrustHostKeyFn(hostAddr, key.Type(), actualFP)
	deadline.Resume()
	if err != nil {
		return fmt.Errorf("%w for %s: %v", ErrHostKeyRejected, hostAddr, err)
	}
	if !trusted {
		return fmt.Errorf("%w for %s (%s)", ErrHostKeyRejected, hostAddr, actualFP)
	}
	// Do not persist known_hosts if the dial/handshake context was canceled during the prompt.
	if handshakeCtx != nil && handshakeCtx.Err() != nil {
		return handshakeCtx.Err()
	}
	if err := appendKnownHost(khPath, hostAddr, key); err != nil {
		return fmt.Errorf("persist trusted host key to %s: %w", khPath, err)
	}
	onVerified(actualFP)
	return nil
}

func appendKnownHost(khPath, hostAddr string, key ssh.PublicKey) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	dir := filepath.Dir(khPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		// #nosec G302 -- directory requires 0700 (owner rwx) for traversal
		_ = os.Chmod(dir, 0o700)
	}

	f, err := os.OpenFile(khPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	if runtime.GOOS != "windows" {
		_ = f.Chmod(0o600)
	}

	needsLeadingNewline := false
	if info, statErr := f.Stat(); statErr == nil && info.Size() > 0 {
		if _, seekErr := f.Seek(-1, io.SeekEnd); seekErr == nil {
			var last [1]byte
			if n, readErr := f.Read(last[:]); readErr == nil && n == 1 && last[0] != '\n' {
				needsLeadingNewline = true
			}
		}
		_, _ = f.Seek(0, io.SeekEnd)
	}

	line := knownhosts.Line([]string{knownhosts.Normalize(hostAddr)}, key) + "\n"
	if needsLeadingNewline {
		line = "\n" + line
	}
	if _, err := io.WriteString(f, line); err != nil {
		return err
	}
	return f.Sync()
}

// collectSigners gathers SSH public-key signers in strict priority order:
//  1. Explicit profile IdentityFile (reusing an already-unlocked ssh-agent signer if matched!)
//  2. Local ssh-agent (SSH_AUTH_SOCK on Unix, OpenSSH named pipe on Windows)
//  3. ~/.ssh/config IdentityFile directives
//  4. Default ~/.ssh/{id_ed25519,id_ecdsa,id_rsa}
func (t *SSHTunnel) collectSigners(
	explicitKey string,
	configIDFiles []string,
	passCache map[string]ssh.Signer,
	deadline *handshakeDeadline,
) ([]ssh.Signer, io.Closer, error) {
	var signers []ssh.Signer
	seenFP := make(map[string]struct{})
	seenPath := make(map[string]struct{})
	skippedEncrypted := 0

	// Query ssh-agent into a fingerprint lookup map BEFORE Step 1 so an explicit
	// encrypted IdentityFile that is already unlocked in ssh-agent is used seamlessly
	// without prompting or failing with ErrPassphraseRequired.
	var agentSigners []ssh.Signer
	var agentCloser io.Closer
	agentByFP := make(map[string]ssh.Signer)
	usedAgent := false

	closeAgent := func() {
		if agentCloser != nil {
			_ = agentCloser.Close()
			agentCloser = nil
		}
	}

	if !t.opts.DisableSSHAgent {
		ag, closer, err := connectSSHAgent()
		if err == nil && ag != nil {
			sList, sErr := ag.Signers()
			if sErr == nil && len(sList) > 0 {
				agentCloser = closer
				agentSigners = sList
				for _, s := range sList {
					if s != nil && s.PublicKey() != nil {
						fp := ssh.FingerprintSHA256(s.PublicKey())
						if _, exists := agentByFP[fp]; !exists {
							agentByFP[fp] = s
						}
					}
				}
			} else if closer != nil {
				_ = closer.Close()
			}
		}
	}

	addSigner := func(s ssh.Signer, fromAgent bool) {
		if s == nil || s.PublicKey() == nil {
			return
		}
		fp := ssh.FingerprintSHA256(s.PublicKey())
		if _, dup := seenFP[fp]; dup {
			return
		}
		seenFP[fp] = struct{}{}
		if fromAgent {
			usedAgent = true
		}
		signers = append(signers, s)
	}

	wrappedPassphraseFn := t.opts.PassphraseFn
	if wrappedPassphraseFn != nil && deadline != nil {
		rawFn := wrappedPassphraseFn
		wrappedPassphraseFn = func(keyPath string) (string, error) {
			deadline.Pause()
			defer deadline.Resume()
			return rawFn(keyPath)
		}
	}

	loadFile := func(rawPath string, required bool) error {
		p := filepath.Clean(expandTilde(rawPath))
		if p == "" || p == "." {
			return nil
		}
		if _, tried := seenPath[p]; tried {
			return nil
		}
		seenPath[p] = struct{}{}

		if cached, ok := passCache[p]; ok {
			addSigner(cached, false)
			return nil
		}

		pemBytes, err := os.ReadFile(p)
		if err != nil {
			if required {
				return fmt.Errorf("read SSH identity file %s: %w", p, err)
			}
			return nil
		}
		signer, err := ssh.ParsePrivateKey(pemBytes)
		if err == nil {
			addSigner(signer, false)
			return nil
		}

		var passErr *ssh.PassphraseMissingError
		if errors.As(err, &passErr) {
			pub := passErr.PublicKey
			if pub == nil {
				pub = loadCompanionPublicKey(p)
			}
			if pub != nil {
				fp := ssh.FingerprintSHA256(pub)
				if _, alreadyLoaded := seenFP[fp]; alreadyLoaded {
					return nil
				}
				// Reuse already-unlocked ssh-agent signer at this key's priority!
				if agSigner, inAgent := agentByFP[fp]; inAgent {
					addSigner(agSigner, true)
					return nil
				}
			}
			if wrappedPassphraseFn == nil {
				skippedEncrypted++
				if required {
					return fmt.Errorf("%w: %s", ErrPassphraseRequired, p)
				}
				return nil
			}
			if pub != nil {
				// Defer passphrase prompting until the server actually requests a signature for this key.
				lazy := &lazyPassphraseSigner{
					keyPath:      p,
					pemBytes:     pemBytes,
					pubKey:       pub,
					passphraseFn: wrappedPassphraseFn,
					cache:        passCache,
				}
				addSigner(lazy, false)
				return nil
			}
			// Legacy PEM key with no unencrypted public key available: decrypt now.
			pass, pErr := wrappedPassphraseFn(p)
			if pErr != nil {
				if required {
					return fmt.Errorf("read passphrase for %s: %w", p, pErr)
				}
				return nil
			}
			passBytes := []byte(pass)
			decrypted, dErr := ssh.ParsePrivateKeyWithPassphrase(pemBytes, passBytes)
			zeroBytes(passBytes)
			if dErr != nil {
				if required {
					return fmt.Errorf("decrypt SSH key %s: %w", p, dErr)
				}
				return nil
			}
			passCache[p] = decrypted
			addSigner(decrypted, false)
			return nil
		}

		if required {
			return fmt.Errorf("parse SSH identity file %s: %w", p, err)
		}
		return nil
	}

	// 1. Explicit IdentityFile from profile.
	if strings.TrimSpace(explicitKey) != "" {
		if err := loadFile(explicitKey, true); err != nil {
			closeAgent()
			return nil, nil, err
		}
	}

	// 2. Remaining ssh-agent signers.
	for _, s := range agentSigners {
		addSigner(s, true)
	}

	// 3. ~/.ssh/config IdentityFiles.
	for _, idPath := range configIDFiles {
		_ = loadFile(idPath, false)
	}

	// 4. Default ~/.ssh/{id_ed25519,id_ecdsa,id_rsa}.
	if !t.opts.DisableDefaultKeys {
		if dir := userSSHDir(); dir != "" {
			for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
				_ = loadFile(filepath.Join(dir, name), false)
			}
		}
	}

	if !usedAgent {
		closeAgent()
	}

	if len(signers) == 0 && skippedEncrypted > 0 {
		closeAgent()
		return nil, nil, fmt.Errorf("%w (%d encrypted key(s) skipped without passphrase prompt)", ErrPassphraseRequired, skippedEncrypted)
	}
	return signers, agentCloser, nil
}

func loadCompanionPublicKey(privKeyPath string) ssh.PublicKey {
	data, err := os.ReadFile(privKeyPath + ".pub")
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil
	}
	return pub
}

// lazyPassphraseSigner implements ssh.AlgorithmSigner so encrypted OpenSSH keys
// only prompt for a passphrase when the remote server accepts the public key.
type lazyPassphraseSigner struct {
	keyPath      string
	pemBytes     []byte
	pubKey       ssh.PublicKey
	passphraseFn func(keyPath string) (string, error)
	cache        map[string]ssh.Signer

	mu       sync.Mutex
	resolved ssh.Signer
}

func (l *lazyPassphraseSigner) PublicKey() ssh.PublicKey {
	return l.pubKey
}

func (l *lazyPassphraseSigner) unlock() (ssh.Signer, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.resolved != nil {
		return l.resolved, nil
	}
	if l.cache != nil {
		if cached, ok := l.cache[l.keyPath]; ok {
			l.resolved = cached
			return cached, nil
		}
	}
	pass, err := l.passphraseFn(l.keyPath)
	if err != nil {
		return nil, err
	}
	passBytes := []byte(pass)
	signer, err := ssh.ParsePrivateKeyWithPassphrase(l.pemBytes, passBytes)
	zeroBytes(passBytes)
	if err != nil {
		return nil, fmt.Errorf("decrypt SSH key %s: %w", l.keyPath, err)
	}
	l.resolved = signer
	if l.cache != nil {
		l.cache[l.keyPath] = signer
	}
	return signer, nil
}

func (l *lazyPassphraseSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	s, err := l.unlock()
	if err != nil {
		return nil, err
	}
	return s.Sign(rand, data)
}

func (l *lazyPassphraseSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	s, err := l.unlock()
	if err != nil {
		return nil, err
	}
	if algSigner, ok := s.(ssh.AlgorithmSigner); ok {
		return algSigner.SignWithAlgorithm(rand, data, algorithm)
	}
	return s.Sign(rand, data)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func parseProxyJumpHops(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "none") {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || strings.EqualFold(p, "none") {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (t *SSHTunnel) monitorConnection(client *ssh.Client, jumps []*ssh.Client, stopCh <-chan struct{}) {
	waitDone := make(chan struct{})
	go func() {
		_ = client.Wait()
		close(waitDone)
	}()

	interval := t.opts.keepAliveInterval()
	kaTimeout := t.opts.keepAliveTimeout()
	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if interval > 0 {
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		tickCh = ticker.C
	}

	for {
		select {
		case <-stopCh:
			return
		case <-waitDone:
			t.disconnectClient(client, jumps)
			return
		case <-tickCh:
			kaErrCh := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest(sshKeepAliveRequestName, true, nil)
				kaErrCh <- err
			}()
			kaTimer := time.NewTimer(kaTimeout)
			select {
			case <-stopCh:
				kaTimer.Stop()
				return
			case <-waitDone:
				kaTimer.Stop()
				t.disconnectClient(client, jumps)
				return
			case err := <-kaErrCh:
				kaTimer.Stop()
				if err != nil {
					t.disconnectClient(client, jumps)
					return
				}
			case <-kaTimer.C:
				t.disconnectClient(client, jumps)
				return
			}
		}
	}
}

func (t *SSHTunnel) disconnectClient(client *ssh.Client, jumps []*ssh.Client) {
	var toCloseClient *ssh.Client
	var toCloseJumps []*ssh.Client
	t.mu.Lock()
	if t.client == client {
		t.connected = false
		toCloseClient = t.client
		toCloseJumps = t.jumps
		t.client = nil
		t.jumps = nil
		t.stopCh = nil
	}
	t.mu.Unlock()
	if toCloseClient != nil {
		_ = closeSSHResources(toCloseClient, toCloseJumps, nil)
	} else {
		_ = closeSSHResources(client, jumps, nil)
	}
}

// DialContext opens a TCP stream through the SSH connection directly to addr on the
// remote host (e.g. "127.0.0.1:9090"), without binding any local port.
func (t *SSHTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	t.mu.RLock()
	client := t.client
	connected := t.connected
	t.mu.RUnlock()

	if !connected || client == nil {
		return nil, ErrNotConnected
	}
	conn, err := client.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("ssh tunnel dial %s: %w", addr, err)
	}
	return conn, nil
}

type limitedSessionWriter struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	limit      int
	overflowed atomic.Bool
	onOverflow func()
}

func (w *limitedSessionWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	rem := w.limit - w.buf.Len()
	if rem <= 0 || len(p) > rem {
		if rem > 0 {
			_, _ = w.buf.Write(p[:rem])
		}
		w.mu.Unlock()
		if w.overflowed.CompareAndSwap(false, true) && w.onOverflow != nil {
			w.onOverflow()
		}
		return 0, ErrCommandOutputLimit
	}
	n, err := w.buf.Write(p)
	w.mu.Unlock()
	return n, err
}

func (w *limitedSessionWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// RunCommand executes cmd on the remote host over an SSH exec session and returns stdout.
// Output on both stdout and stderr is bounded at maxSSHCommandOutputBytes (256 KiB).
func (t *SSHTunnel) RunCommand(ctx context.Context, cmd string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	t.mu.RLock()
	client := t.client
	connected := t.connected
	t.mu.RUnlock()

	if !connected || client == nil {
		return "", ErrNotConnected
	}

	type sessRes struct {
		s   *ssh.Session
		err error
	}
	sessCh := make(chan sessRes, 1)
	go func() {
		s, err := client.NewSession()
		sessCh <- sessRes{s: s, err: err}
	}()

	var session *ssh.Session
	select {
	case res := <-sessCh:
		if res.err != nil {
			return "", fmt.Errorf("open ssh session: %w", res.err)
		}
		session = res.s
	case <-ctx.Done():
		go func() {
			if res := <-sessCh; res.s != nil {
				_ = res.s.Close()
			}
		}()
		return "", ctx.Err()
	}
	defer session.Close()

	abortSession := func() {
		_ = session.Close()
	}
	stdout := &limitedSessionWriter{limit: maxSSHCommandOutputBytes, onOverflow: abortSession}
	stderr := &limitedSessionWriter{limit: maxSSHCommandOutputBytes, onOverflow: abortSession}
	session.Stdout = stdout
	session.Stderr = stderr

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = session.Close()
		case <-done:
		}
	}()

	runErr := session.Run(cmd)
	close(done)

	out := stdout.String()
	if stdout.overflowed.Load() || stderr.overflowed.Load() {
		return out, fmt.Errorf("%w (%d bytes max)", ErrCommandOutputLimit, maxSSHCommandOutputBytes)
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return out, fmt.Errorf("remote command failed: %w (%s)", runErr, errMsg)
		}
		return out, fmt.Errorf("remote command failed: %w", runErr)
	}
	return out, nil
}

// HostKeyFP returns the verified SHA256 host-key fingerprint of the remote target.
func (t *SSHTunnel) HostKeyFP() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.hostKeyFP
}

// Connected reports whether the SSH tunnel is currently established.
func (t *SSHTunnel) Connected() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.connected && t.client != nil
}

// Close closes the SSH connection and all ProxyJump hops cleanly, aborting any
// in-flight Connect or Reconnect and preventing subsequent reconnects.
func (t *SSHTunnel) Close() error {
	t.mu.Lock()
	t.closed = true
	cancel := t.dialCancel
	client, jumps, stopCh := t.detachLocked()
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	err := closeSSHResources(client, jumps, stopCh)

	// Wait for any in-flight Connect/Reconnect to exit so no resources outlive Close.
	t.dialMu.Lock()
	t.mu.Lock()
	client2, jumps2, stopCh2 := t.detachLocked()
	t.mu.Unlock()
	t.dialMu.Unlock()

	if err2 := closeSSHResources(client2, jumps2, stopCh2); err == nil {
		err = err2
	}
	return err
}

func (t *SSHTunnel) detachLocked() (*ssh.Client, []*ssh.Client, chan struct{}) {
	client := t.client
	jumps := t.jumps
	stopCh := t.stopCh
	t.client = nil
	t.jumps = nil
	t.stopCh = nil
	t.connected = false
	return client, jumps, stopCh
}

func closeSSHResources(client *ssh.Client, jumps []*ssh.Client, stopCh chan struct{}) error {
	if stopCh != nil {
		close(stopCh)
	}
	var firstErr error
	if client != nil {
		if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			firstErr = err
		}
	}
	for i := len(jumps) - 1; i >= 0; i-- {
		if err := jumps[i].Close(); err != nil && firstErr == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			firstErr = err
		}
	}
	return firstErr
}
