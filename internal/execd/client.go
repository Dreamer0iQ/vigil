package execd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"vigil/internal/core"
)

// ExecdExecutor defines the client contract used by unprivileged vigil-agent
// instances to delegate privileged actions and consume fanotify relays over the
// local vigil-execd Unix domain socket.
type ExecdExecutor interface {
	Ping(ctx context.Context) (*HealthInfo, error)
	ExecuteAction(ctx context.Context, call core.ToolCall) core.ToolResult
	FanotifyStatus(ctx context.Context) (*FanotifyStatus, error)
	StreamMaydayEvents(ctx context.Context, onEvent func(MaydayEvent)) error
}

// ClientOption configures a Client instance.
type ClientOption func(*Client)

// WithDialTimeout overrides the Unix socket dial timeout.
func WithDialTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.dialTimeout = d
		}
	}
}

// WithRequestTimeout overrides the default per-RPC deadline when ctx has none.
func WithRequestTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.reqTimeout = d
		}
	}
}

// WithMaxFrameBytes caps client-side frame reads/writes (never exceeding MaxFrameBytes).
func WithMaxFrameBytes(n int) ClientOption {
	return func(c *Client) {
		if n > 0 && n <= MaxFrameBytes {
			c.maxFrameBytes = n
		}
	}
}

// Client communicates with vigil-execd over a Unix domain socket.
type Client struct {
	socketPath    string
	dialTimeout   time.Duration
	reqTimeout    time.Duration
	maxFrameBytes int
	reqSeq        atomic.Uint64
}

var _ ExecdExecutor = (*Client)(nil)

// NewClient constructs an execd Unix socket RPC client.
func NewClient(socketPath string, opts ...ClientOption) *Client {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = DefaultSocketPath
	}
	c := &Client{
		socketPath:    socketPath,
		dialTimeout:   5 * time.Second,
		reqTimeout:    DefaultExecTimeout,
		maxFrameBytes: MaxFrameBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// SocketPath returns the configured Unix domain socket path.
func (c *Client) SocketPath() string {
	return c.socketPath
}

func (c *Client) nextRequestID() string {
	return fmt.Sprintf("req-%d", c.reqSeq.Add(1))
}

func (c *Client) dial(ctx context.Context) (*net.UnixConn, error) {
	dialer := net.Dialer{Timeout: c.dialTimeout}
	rawConn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return nil, fmt.Errorf("dial execd socket %s: %w", c.socketPath, err)
	}
	uconn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return nil, errors.New("execd: dial did not return a UnixConn")
	}
	return uconn, nil
}

func (c *Client) roundTrip(ctx context.Context, req Request) (Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		ctx, cancel = context.WithTimeout(ctx, c.reqTimeout)
		defer cancel()
		deadline, _ = ctx.Deadline()
	}

	conn, err := c.dial(ctx)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(deadline); err != nil {
		return Response{}, fmt.Errorf("set socket deadline: %w", err)
	}

	req.Version = ProtocolVersion
	if req.RequestID == "" {
		req.RequestID = c.nextRequestID()
	}

	if err := writeJSONFrame(conn, req, c.maxFrameBytes); err != nil {
		return Response{}, fmt.Errorf("send execd request: %w", err)
	}

	var resp Response
	if err := readJSONFrame(conn, &resp, c.maxFrameBytes); err != nil {
		return Response{}, fmt.Errorf("read execd response: %w", err)
	}
	return resp, nil
}

// Ping checks vigil-execd health and peer authentication status.
func (c *Client) Ping(ctx context.Context) (*HealthInfo, error) {
	resp, err := c.roundTrip(ctx, Request{Op: OpPing})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("execd ping failed (%s): %s", resp.Code, resp.Error)
	}
	if resp.Health == nil {
		return nil, errors.New("execd ping returned empty health info")
	}
	return resp.Health, nil
}

// FanotifyStatus queries the current state of the privileged fanotify watcher.
func (c *Client) FanotifyStatus(ctx context.Context) (*FanotifyStatus, error) {
	resp, err := c.roundTrip(ctx, Request{Op: OpFanotifyStatus})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("execd fanotify_status failed (%s): %s", resp.Code, resp.Error)
	}
	if resp.Fanotify == nil {
		return nil, errors.New("execd fanotify_status returned empty status")
	}
	return resp.Fanotify, nil
}

// ExecuteAction delegates a single privileged action tool call to vigil-execd.
func (c *Client) ExecuteAction(ctx context.Context, call core.ToolCall) core.ToolResult {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}

	rawArgs := json.RawMessage(strings.TrimSpace(call.Arguments))
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}

	var timeoutMS int64
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 {
			timeoutMS = rem.Milliseconds()
		}
	}

	resp, err := c.roundTrip(ctx, Request{
		Op:        OpExecuteAction,
		CallID:    call.ID,
		Tool:      call.Name,
		Args:      rawArgs,
		TimeoutMS: timeoutMS,
	})
	if err != nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: execd rpc failed: %v", err),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	if resp.Result != nil {
		res := *resp.Result
		if res.CallID == "" {
			res.CallID = call.ID
		}
		if res.Name == "" {
			res.Name = call.Name
		}
		return res
	}

	if !resp.OK {
		msg := strings.TrimSpace(resp.Error)
		if msg == "" {
			msg = resp.Code
		}
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    "error: " + msg,
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	return core.ToolResult{
		CallID:     call.ID,
		Name:       call.Name,
		Content:    "{}",
		IsError:    false,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

// StreamMaydayEvents subscribes to the privileged fanotify MAYDAY stream from
// vigil-execd and invokes onEvent for each received event until ctx is canceled
// or the stream closes.
func (c *Client) StreamMaydayEvents(ctx context.Context, onEvent func(MaydayEvent)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	// Close the connection promptly when ctx is canceled so Read unblocks cleanly.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	_ = conn.SetWriteDeadline(time.Now().Add(DefaultWriteTimeout))
	if err := writeJSONFrame(conn, Request{
		Version:   ProtocolVersion,
		Op:        OpStreamMayday,
		RequestID: c.nextRequestID(),
	}, c.maxFrameBytes); err != nil {
		return fmt.Errorf("send stream_mayday request: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})

	// Read initial handshake ack with read timeout.
	_ = conn.SetReadDeadline(time.Now().Add(DefaultReadTimeout))
	var ack Response
	if err := readJSONFrame(conn, &ack, c.maxFrameBytes); err != nil {
		return fmt.Errorf("read stream_mayday ack: %w", err)
	}
	if !ack.OK {
		return fmt.Errorf("stream_mayday rejected (%s): %s", ack.Code, ack.Error)
	}

	// Clear read deadline for persistent streaming; ctx cancellation closes conn.
	_ = conn.SetReadDeadline(time.Time{})
	for {
		var frame Response
		if err := readJSONFrame(conn, &frame, c.maxFrameBytes); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return io.EOF
			}
			return fmt.Errorf("read stream_mayday event: %w", err)
		}
		if frame.Mayday != nil && onEvent != nil {
			onEvent(*frame.Mayday)
		}
	}
}

// DelegatingRegistry wraps a local read-only ToolRegistry and delegates
// privileged action tool calls over Unix socket to an ExecdExecutor.
// Read-only tools stay in the unprivileged vigil-agent process; action tools
// are denied fail-closed when allowAction is false and delegated to vigil-execd
// when allowAction is true.
type DelegatingRegistry struct {
	local          core.ToolRegistry
	execd          ExecdExecutor
	delegatedTools map[string]struct{}
}

var _ core.ToolRegistry = (*DelegatingRegistry)(nil)

// NewDelegatingRegistry creates a ToolRegistry that delegates privileged actions
// to execdClient while keeping read-only inspection tools local.
func NewDelegatingRegistry(local core.ToolRegistry, execdClient ExecdExecutor, delegatedTools ...string) *DelegatingRegistry {
	if len(delegatedTools) == 0 {
		delegatedTools = DefaultAllowedActions()
	}
	set := make(map[string]struct{}, len(delegatedTools))
	for _, name := range delegatedTools {
		n := strings.ToLower(strings.TrimSpace(name))
		if n != "" {
			set[n] = struct{}{}
		}
	}
	return &DelegatingRegistry{
		local:          local,
		execd:          execdClient,
		delegatedTools: set,
	}
}

func (d *DelegatingRegistry) Register(t core.Tool) {
	if d.local != nil {
		d.local.Register(t)
	}
}

func (d *DelegatingRegistry) Get(name string) (core.Tool, bool) {
	if d.local != nil {
		if t, ok := d.local.Get(name); ok {
			return t, true
		}
	}
	if _, ok := d.delegatedTools[strings.ToLower(strings.TrimSpace(name))]; ok {
		return &stubActionTool{name: strings.ToLower(strings.TrimSpace(name))}, true
	}
	return nil, false
}

func (d *DelegatingRegistry) List(mode core.ToolMode) []core.ToolSpec {
	if d.local != nil {
		return d.local.List(mode)
	}
	return nil
}

func (d *DelegatingRegistry) ListAll() []core.ToolSpec {
	if d.local != nil {
		return d.local.ListAll()
	}
	return nil
}

func (d *DelegatingRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	lowerName := strings.ToLower(strings.TrimSpace(call.Name))
	_, isDelegated := d.delegatedTools[lowerName]
	isActionTool := isDelegated
	if !isActionTool && d.local != nil {
		if t, ok := d.local.Get(call.Name); ok && t.Spec().Mode == core.ToolModeAction {
			isActionTool = true
		}
	}

	if isActionTool {
		if !allowAction {
			return core.ToolResult{
				CallID:  call.ID,
				Name:    call.Name,
				Content: fmt.Sprintf("error: action tool %q denied in read-only mode", call.Name),
				IsError: true,
			}
		}
		if d.execd == nil {
			return core.ToolResult{
				CallID:  call.ID,
				Name:    call.Name,
				Content: fmt.Sprintf("error: execd client unavailable for privileged action %q", call.Name),
				IsError: true,
			}
		}
		return d.execd.ExecuteAction(ctx, call)
	}

	if d.local == nil {
		return core.ToolResult{
			CallID:  call.ID,
			Name:    call.Name,
			Content: fmt.Sprintf("error: unknown tool %q", call.Name),
			IsError: true,
		}
	}
	return d.local.Execute(ctx, call, false)
}

type stubActionTool struct {
	name string
}

func (s *stubActionTool) Spec() core.ToolSpec {
	return core.ToolSpec{
		Name: s.name,
		Mode: core.ToolModeAction,
	}
}

func (s *stubActionTool) Execute(_ context.Context, _ json.RawMessage) (string, error) {
	return "", fmt.Errorf("tool %q must execute through execd", s.name)
}
