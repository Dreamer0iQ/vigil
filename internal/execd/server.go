package execd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
)

// DefaultAllowedActions returns the canonical allowlist of privileged typed action
// tools permitted through vigil-execd. Arbitrary shell or read-only log parsing tools
// are NEVER in this set.
func DefaultAllowedActions() []string {
	return []string{
		"clean_cache",
		"confirm_action",
		"crowdsec_ban",
		"docker_action",
		"firewall_action",
		"freeze_process",
		"kill_process",
		"patch_package",
		"save_evidence",
		"systemd_action",
		"undo_action",
	}
}

// ServerConfig configures the minimal privileged Unix domain socket RPC daemon.
type ServerConfig struct {
	SocketPath         string
	SocketMode         os.FileMode // defaults to 0660
	SocketGID          int         // -1 to leave group unchanged
	AllowedUIDs        []uint32
	AllowRoot          bool // must be explicitly set to allow UID 0 peers
	Guard              core.PolicyGuard
	Registry           core.ToolRegistry
	Redactor           *policy.Redactor
	Fanotify           *FanotifyRelay
	AllowedActions     []string // defaults to DefaultAllowedActions()
	MaxFrameBytes      int      // defaults to MaxFrameBytes (256 KiB)
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	ExecTimeout        time.Duration
	MaxConns           int
	EvidenceRateLimit  int           // defaults to DefaultEvidenceRateLimit (10)
	EvidenceRateWindow time.Duration // defaults to DefaultEvidenceRateWindow (1m)
	Version            string
	Logger             *slog.Logger

	// PeerCredFunc overrides kernel SO_PEERCRED retrieval (for cross-platform unit tests).
	// When nil, defaults to OS getPeerCred (SO_PEERCRED on Linux, fail-closed elsewhere).
	PeerCredFunc PeerCredFunc
	// NowFunc overrides the wall clock for rate-limiter unit tests.
	NowFunc func() time.Time
}

// Server is the privileged Unix domain socket RPC server.
type Server struct {
	cfg                ServerConfig
	allowedUIDs        map[uint32]struct{}
	allowedActions     map[string]struct{}
	allowedList        []string
	redactor           *policy.Redactor
	peerCredFn         PeerCredFunc
	nowFn              func() time.Time
	log                *slog.Logger
	startedAt          time.Time
	connSem            chan struct{}
	evidenceRateLimit  int
	evidenceRateWindow time.Duration
	evidenceMu         sync.Mutex
	evidenceTS         []time.Time

	mu       sync.Mutex
	listener *net.UnixListener
	closed   bool
	wg       sync.WaitGroup
}

// NewServer validates cfg and constructs an execd Server.
// Fails closed if Guard or Registry is missing or if neither AllowedUIDs nor AllowRoot is configured.
func NewServer(cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.SocketPath) == "" {
		cfg.SocketPath = DefaultSocketPath
	}
	if cfg.SocketMode == 0 {
		cfg.SocketMode = 0o660
	}
	if cfg.Guard == nil {
		return nil, errors.New("execd: PolicyGuard is required (fail-closed)")
	}
	if cfg.Registry == nil {
		return nil, errors.New("execd: ToolRegistry is required")
	}
	if len(cfg.AllowedUIDs) == 0 && !cfg.AllowRoot {
		return nil, errors.New("execd: at least one allowed UID or AllowRoot must be configured")
	}
	if cfg.MaxFrameBytes <= 0 || cfg.MaxFrameBytes > MaxFrameBytes {
		cfg.MaxFrameBytes = MaxFrameBytes
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = DefaultReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.ExecTimeout <= 0 {
		cfg.ExecTimeout = DefaultExecTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	red := cfg.Redactor
	if red == nil {
		red = policy.NewRedactor()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	peerFn := cfg.PeerCredFunc
	if peerFn == nil {
		peerFn = getPeerCred
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	evLimit := cfg.EvidenceRateLimit
	if evLimit <= 0 {
		evLimit = DefaultEvidenceRateLimit
	}
	evWin := cfg.EvidenceRateWindow
	if evWin <= 0 {
		evWin = DefaultEvidenceRateWindow
	}

	uidSet := make(map[uint32]struct{}, len(cfg.AllowedUIDs)+1)
	for _, u := range cfg.AllowedUIDs {
		uidSet[u] = struct{}{}
	}
	if cfg.AllowRoot {
		uidSet[0] = struct{}{}
	}

	actions := cfg.AllowedActions
	if len(actions) == 0 {
		actions = DefaultAllowedActions()
	}
	actSet := make(map[string]struct{}, len(actions))
	actList := make([]string, 0, len(actions))
	for _, raw := range actions {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if _, dup := actSet[name]; dup {
			continue
		}
		actSet[name] = struct{}{}
		actList = append(actList, name)
	}
	sort.Strings(actList)
	if len(actList) == 0 {
		return nil, errors.New("execd: allowed actions list cannot be empty")
	}

	return &Server{
		cfg:                cfg,
		allowedUIDs:        uidSet,
		allowedActions:     actSet,
		allowedList:        actList,
		redactor:           red,
		peerCredFn:         peerFn,
		nowFn:              nowFn,
		log:                logger,
		startedAt:          time.Now().UTC(),
		connSem:            make(chan struct{}, cfg.MaxConns),
		evidenceRateLimit:  evLimit,
		evidenceRateWindow: evWin,
	}, nil
}

// Listen binds the Unix domain socket with strict mode 0660 and group ownership.
func (s *Server) Listen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("execd: server already closed")
	}
	if s.listener != nil {
		return nil
	}
	ln, err := listenUnixWithMode(s.cfg.SocketPath, s.cfg.SocketMode, s.cfg.SocketGID)
	if err != nil {
		return err
	}
	s.listener = ln
	return nil
}

// Serve accepts Unix domain socket connections until ctx is canceled or Close is called.
// If Listen was not called beforehand, Serve binds the socket automatically.
func (s *Server) Serve(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}

	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			s.log.Warn("execd accept error", "err", err)
			continue
		}

		select {
		case s.connSem <- struct{}{}:
			s.wg.Add(1)
			go func(c *net.UnixConn) {
				defer s.wg.Done()
				defer func() { <-s.connSem }()
				s.handleConn(ctx, c)
			}(conn)
		default:
			s.log.Warn("execd max concurrent connections reached; rejecting connection")
			_ = conn.Close()
		}
	}
}

// Close stops accepting new connections, unlinks the Unix socket, and waits for active handlers.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.listener
	s.listener = nil
	s.mu.Unlock()

	var closeErr error
	if ln != nil {
		closeErr = ln.Close()
	}
	if err := os.Remove(s.cfg.SocketPath); err != nil && !os.IsNotExist(err) && closeErr == nil {
		closeErr = err
	}
	return closeErr
}

// isAllowedUID verifies a peer UID against the server allowlist.
func (s *Server) isAllowedUID(uid uint32) bool {
	if uid == 0 && !s.cfg.AllowRoot {
		return false
	}
	_, ok := s.allowedUIDs[uid]
	return ok
}

// handleConn enforces SO_PEERCRED before reading or dispatching ANY RPC request.
func (s *Server) handleConn(ctx context.Context, conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()

	// Mandatory OS peer credential verification BEFORE reading any client bytes.
	cred, err := s.peerCredFn(conn)
	if err != nil {
		s.log.Warn("execd rejected peer: credential lookup failed", "err", err)
		s.writeError(conn, "", "", ErrCodeUnauthorized, fmt.Sprintf("%v: %v", ErrPeerDenied, err))
		return
	}
	if !s.isAllowedUID(cred.UID) {
		s.log.Warn("execd rejected unauthorized peer", "peer_uid", cred.UID, "peer_gid", cred.GID, "peer_pid", cred.PID)
		s.writeError(conn, "", "", ErrCodeUnauthorized, fmt.Sprintf("%v: uid=%d not permitted", ErrPeerDenied, cred.UID))
		return
	}

	// Read exactly one framed request with strict deadline and size cap.
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.ReadTimeout))
	var req Request
	if err := readJSONFrame(conn, &req, s.cfg.MaxFrameBytes); err != nil {
		if errors.Is(err, io.EOF) {
			return
		}
		code := ErrCodeInvalidRequest
		if errors.Is(err, ErrFrameTooLarge) {
			code = ErrCodeFrameTooLarge
		}
		s.log.Warn("execd rejected malformed frame", "peer_uid", cred.UID, "peer_pid", cred.PID, "err", err)
		s.writeError(conn, "", "", code, err.Error())
		return
	}

	if req.Version != 0 && req.Version != ProtocolVersion {
		s.writeError(conn, req.Op, req.RequestID, ErrCodeInvalidRequest, fmt.Sprintf("unsupported protocol version %d", req.Version))
		return
	}

	switch req.Op {
	case OpPing:
		s.handlePing(conn, cred, req)
	case OpFanotifyStatus:
		s.handleFanotifyStatus(conn, req)
	case OpStreamMayday:
		s.handleStreamMayday(ctx, conn, cred, req)
	case OpExecuteAction:
		s.handleExecuteAction(ctx, conn, cred, req)
	default:
		s.writeError(conn, req.Op, req.RequestID, ErrCodeInvalidRequest, fmt.Sprintf("unsupported op %q", req.Op))
	}
}

func (s *Server) registerPeerRefresh(cred PeerCred) {
	if s.cfg.Fanotify == nil || cred.PID <= 0 {
		return
	}
	pid := int(cred.PID)
	if st, exe, ok := s.cfg.Fanotify.readPeerIdentity(pid); ok {
		s.cfg.Fanotify.RefreshPeerPID(pid, st, exe, defaultPeerRefreshTTL)
	}
}

func (s *Server) handlePing(conn *net.UnixConn, cred PeerCred, req Request) {
	s.registerPeerRefresh(cred)
	var fStatus FanotifyStatus
	if s.cfg.Fanotify != nil {
		fStatus = s.cfg.Fanotify.Status()
	} else {
		fStatus = FanotifyStatus{Backend: "disabled"}
	}
	resp := Response{
		Version:   ProtocolVersion,
		Op:        OpPing,
		RequestID: req.RequestID,
		OK:        true,
		Health: &HealthInfo{
			Status:         "ok",
			Version:        s.cfg.Version,
			PID:            os.Getpid(),
			UID:            os.Geteuid(),
			PeerUID:        cred.UID,
			PeerPID:        cred.PID,
			AllowedActions: append([]string(nil), s.allowedList...),
			Fanotify:       fStatus,
			UptimeSec:      int64(time.Since(s.startedAt).Seconds()),
		},
	}
	s.writeResponse(conn, resp)
}

func (s *Server) handleFanotifyStatus(conn *net.UnixConn, req Request) {
	var fStatus FanotifyStatus
	if s.cfg.Fanotify != nil {
		fStatus = s.cfg.Fanotify.Status()
	} else {
		fStatus = FanotifyStatus{Backend: "disabled"}
	}
	s.writeResponse(conn, Response{
		Version:   ProtocolVersion,
		Op:        OpFanotifyStatus,
		RequestID: req.RequestID,
		OK:        true,
		Fanotify:  &fStatus,
	})
}

func (s *Server) handleStreamMayday(ctx context.Context, conn *net.UnixConn, cred PeerCred, req Request) {
	if s.cfg.Fanotify == nil {
		s.writeError(conn, OpStreamMayday, req.RequestID, ErrCodeUnavailable, "fanotify relay is not enabled")
		return
	}

	if cred.PID > 0 {
		pid := int(cred.PID)
		if st, exe, ok := s.cfg.Fanotify.readPeerIdentity(pid); ok {
			s.cfg.Fanotify.AllowPeerPID(pid, st, exe)
			defer s.cfg.Fanotify.RevokePeerPID(pid)
		}
	}

	ch, unsub := s.cfg.Fanotify.Subscribe(defaultMaydaySubscriberBuf)
	defer unsub()

	st := s.cfg.Fanotify.Status()
	if err := s.writeResponseErr(conn, Response{
		Version:   ProtocolVersion,
		Op:        OpStreamMayday,
		RequestID: req.RequestID,
		OK:        true,
		Fanotify:  &st,
	}); err != nil {
		return
	}

	s.log.Info("execd mayday stream subscribed", "peer_uid", cred.UID, "peer_pid", cred.PID)

	// Detect client EOF/disconnect concurrently so idle streams clean up immediately.
	clientClosed := make(chan struct{})
	go func() {
		defer close(clientClosed)
		_ = conn.SetReadDeadline(time.Time{})
		var b [1]byte
		_, _ = conn.Read(b[:])
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-clientClosed:
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			evCopy := ev
			if err := s.writeResponseErr(conn, Response{
				Version:   ProtocolVersion,
				Op:        OpStreamMayday,
				RequestID: req.RequestID,
				OK:        true,
				Mayday:    &evCopy,
			}); err != nil {
				return
			}
		}
	}
}

// handleExecuteAction enforces the single PolicyGuard gate:
//  1. Strict tool allowlist check
//  2. policy.DecodeStrictLowerArgs canonicalization (rejects non-lowercase / EqualFold duplicates)
//  3. PolicyGuard.CheckAction across EVERY extracted target field
//  4. Execution via core.ToolRegistry with allowAction=true and canonical lowercase JSON args
//  5. Secret redaction before sending response
func (s *Server) handleExecuteAction(ctx context.Context, conn *net.UnixConn, cred PeerCred, req Request) {
	s.registerPeerRefresh(cred)
	toolName := strings.TrimSpace(req.Tool)
	lowerTool := strings.ToLower(toolName)

	// Enforce exact canonical lowercase tool name and strict allowlist.
	if toolName == "" || toolName != lowerTool {
		s.writeError(conn, OpExecuteAction, req.RequestID, ErrCodeToolNotAllowed, fmt.Sprintf("%v: %q", ErrToolNotAllowed, req.Tool))
		return
	}
	if _, allowed := s.allowedActions[toolName]; !allowed {
		s.log.Warn("execd rejected non-allowlisted tool", "tool", toolName, "peer_uid", cred.UID, "peer_pid", cred.PID)
		s.writeError(conn, OpExecuteAction, req.RequestID, ErrCodeToolNotAllowed, fmt.Sprintf("%v: %q", ErrToolNotAllowed, toolName))
		return
	}

	if s.cfg.Guard == nil {
		s.writeError(conn, OpExecuteAction, req.RequestID, ErrCodePolicyDenied, "policy guard unavailable")
		return
	}

	rawArgs := req.Args
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}

	// Single entry canonicalization: reject non-lowercase keys, Unicode confusables, duplicates.
	params, canonicalArgs, err := policy.DecodeStrictLowerArgs(rawArgs)
	if err != nil {
		s.log.Warn("execd rejected invalid action args", "tool", toolName, "peer_uid", cred.UID, "err", err)
		s.writeError(conn, OpExecuteAction, req.RequestID, ErrCodeInvalidArgs, err.Error())
		return
	}

	if toolName == "save_evidence" && !s.allowSaveEvidence() {
		s.log.Warn("execd rate-limited save_evidence", "peer_uid", cred.UID, "peer_pid", cred.PID, "limit", s.evidenceRateLimit, "window", s.evidenceRateWindow)
		s.writeError(conn, OpExecuteAction, req.RequestID, ErrCodeRateLimited, fmt.Sprintf("save_evidence rate limit exceeded (%d per %s)", s.evidenceRateLimit, s.evidenceRateWindow))
		return
	}

	// Single PolicyGuard gate on entry across all candidate targets.
	targets := extractActionTargets(params)
	for _, target := range targets {
		if err := s.cfg.Guard.CheckAction(toolName, target, params); err != nil {
			s.log.Warn("execd policy guard denied action", "tool", toolName, "target", target, "peer_uid", cred.UID, "peer_pid", cred.PID, "err", err)
			s.writeError(conn, OpExecuteAction, req.RequestID, ErrCodePolicyDenied, fmt.Sprintf("%v: %v", ErrPolicyDenied, err))
			return
		}
	}

	// Bound action execution duration.
	execTimeout := s.cfg.ExecTimeout
	if req.TimeoutMS > 0 {
		reqDur := time.Duration(req.TimeoutMS) * time.Millisecond
		if reqDur < execTimeout {
			execTimeout = reqDur
		} else if reqDur <= MaxExecTimeout {
			execTimeout = reqDur
		} else {
			execTimeout = MaxExecTimeout
		}
	}
	execCtx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()

	s.log.Info("execd executing privileged action",
		"tool", toolName,
		"call_id", req.CallID,
		"peer_uid", cred.UID,
		"peer_pid", cred.PID,
	)

	res := s.cfg.Registry.Execute(execCtx, core.ToolCall{
		ID:        req.CallID,
		Name:      toolName,
		Arguments: string(canonicalArgs),
	}, true)

	if s.redactor != nil {
		res.Content, _ = s.redactor.Redact(res.Content)
	}

	resp := Response{
		Version:   ProtocolVersion,
		Op:        OpExecuteAction,
		RequestID: req.RequestID,
		OK:        !res.IsError,
		Result:    &res,
	}
	if res.IsError {
		resp.Code = ErrCodeExecFailed
		resp.Error = res.Content
	}
	s.writeResponse(conn, resp)
}

func (s *Server) allowSaveEvidence() bool {
	now := s.nowFn().UTC()
	cutoff := now.Add(-s.evidenceRateWindow)
	s.evidenceMu.Lock()
	defer s.evidenceMu.Unlock()

	kept := s.evidenceTS[:0]
	for _, ts := range s.evidenceTS {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= s.evidenceRateLimit {
		s.evidenceTS = kept
		return false
	}
	s.evidenceTS = append(kept, now)
	return true
}

func extractActionTargets(params map[string]any) []string {
	var targets []string
	seen := make(map[string]struct{})
	for _, k := range []string{"target", "ip", "unit", "service", "container", "pid", "port", "path", "package", "action_id"} {
		if v, ok := params[k]; ok && v != nil {
			tval := strings.TrimSpace(fmt.Sprintf("%v", v))
			if tval == "" {
				continue
			}
			if _, dup := seen[tval]; !dup {
				seen[tval] = struct{}{}
				targets = append(targets, tval)
			}
		}
	}
	if len(targets) == 0 {
		return []string{""}
	}
	return targets
}

func (s *Server) writeError(conn *net.UnixConn, op, reqID, code, msg string) {
	if s.redactor != nil {
		msg, _ = s.redactor.Redact(msg)
	}
	s.writeResponse(conn, Response{
		Version:   ProtocolVersion,
		Op:        op,
		RequestID: reqID,
		OK:        false,
		Code:      code,
		Error:     msg,
	})
}

func (s *Server) writeResponse(conn *net.UnixConn, resp Response) {
	_ = s.writeResponseErr(conn, resp)
}

func (s *Server) writeResponseErr(conn *net.UnixConn, resp Response) error {
	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	return writeJSONFrame(conn, resp, s.cfg.MaxFrameBytes)
}
