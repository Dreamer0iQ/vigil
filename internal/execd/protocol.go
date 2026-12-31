// Package execd implements Vigil's minimal privileged execution and fanotify
// relay daemon over a local Unix domain socket.
//
// Security boundaries:
//   - Zero HTTP servers/clients, zero network listeners, zero untrusted log parsing.
//   - Every connection is authenticated via OS peer credentials (SO_PEERCRED on Linux)
//     before ANY RPC request is processed.
//   - Strictly framed length-prefixed JSON messages capped at MaxFrameBytes (256 KiB).
//   - Single PolicyGuard gate on entry: every ExecuteAction RPC runs
//     policy.DecodeStrictLowerArgs and PolicyGuard.CheckAction before dispatching
//     strictly allowlisted typed actions.
package execd

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"vigil/internal/core"
)

const (
	// DefaultSocketPath is the default privileged Unix domain socket path.
	DefaultSocketPath = "/run/vigil/execd.sock"

	// ProtocolVersion is the wire protocol version spoken by execd.
	ProtocolVersion = 1

	// MaxFrameBytes is the strict maximum size of a single length-prefixed JSON RPC frame (256 KiB).
	MaxFrameBytes = 256 * 1024

	// DefaultReadTimeout bounds reading a single RPC request frame.
	DefaultReadTimeout = 10 * time.Second

	// DefaultWriteTimeout bounds writing a single RPC response or event frame.
	DefaultWriteTimeout = 10 * time.Second

	// DefaultExecTimeout is the default maximum execution time for a single privileged action.
	DefaultExecTimeout = 60 * time.Second

	// MaxExecTimeout caps client-requested action execution deadlines.
	MaxExecTimeout = 5 * time.Minute

	// DefaultMaxConns caps concurrent Unix socket client connections.
	DefaultMaxConns = 64

	// DefaultEvidenceRateLimit caps save_evidence invocations per DefaultEvidenceRateWindow.
	DefaultEvidenceRateLimit  = 10
	DefaultEvidenceRateWindow = time.Minute
)

// Typed RPC operation names.
const (
	OpPing           = "ping"
	OpExecuteAction  = "execute_action"
	OpFanotifyStatus = "fanotify_status"
	OpStreamMayday   = "stream_mayday"
)

// Machine-readable RPC error codes.
const (
	ErrCodeUnauthorized   = "unauthorized"
	ErrCodeInvalidRequest = "invalid_request"
	ErrCodeInvalidArgs    = "invalid_args"
	ErrCodeToolNotAllowed = "tool_not_allowed"
	ErrCodePolicyDenied   = "policy_denied"
	ErrCodeFrameTooLarge  = "frame_too_large"
	ErrCodeExecFailed     = "exec_failed"
	ErrCodeUnavailable    = "unavailable"
	ErrCodeRateLimited    = "rate_limited"
)

// Sentinel errors returned by framing, peer verification, and RPC execution.
var (
	ErrFrameTooLarge       = errors.New("execd: frame exceeds 256 KiB maximum size")
	ErrEmptyFrame          = errors.New("execd: empty RPC frame")
	ErrPeerDenied          = errors.New("execd: peer credential rejected")
	ErrPeerCredUnsupported = errors.New("execd: SO_PEERCRED unsupported on this platform")
	ErrToolNotAllowed      = errors.New("execd: action tool is not in privileged allowlist")
	ErrPolicyDenied        = errors.New("execd: action rejected by policy guard")
	ErrSocketSymlink       = errors.New("execd: refusing to bind or unlink symlink at socket path")
)

// Request is a strictly typed RPC request frame sent from vigil-agent to vigil-execd.
type Request struct {
	Version   int             `json:"version"`
	Op        string          `json:"op"`
	RequestID string          `json:"request_id,omitempty"`
	CallID    string          `json:"call_id,omitempty"`
	Tool      string          `json:"tool,omitempty"`
	Args      json.RawMessage `json:"args,omitempty"`
	TimeoutMS int64           `json:"timeout_ms,omitempty"`
}

// Response is a strictly typed RPC response or streamed event frame returned by vigil-execd.
type Response struct {
	Version   int              `json:"version"`
	Op        string           `json:"op"`
	RequestID string           `json:"request_id,omitempty"`
	OK        bool             `json:"ok"`
	Code      string           `json:"code,omitempty"`
	Error     string           `json:"error,omitempty"`
	Result    *core.ToolResult `json:"result,omitempty"`
	Health    *HealthInfo      `json:"health,omitempty"`
	Fanotify  *FanotifyStatus  `json:"fanotify,omitempty"`
	Mayday    *MaydayEvent     `json:"mayday,omitempty"`
}

// HealthInfo reports daemon liveness and security metadata for Ping RPCs.
type HealthInfo struct {
	Status         string         `json:"status"`
	Version        string         `json:"version,omitempty"`
	PID            int            `json:"pid"`
	UID            int            `json:"uid"`
	PeerUID        uint32         `json:"peer_uid"`
	PeerPID        int32          `json:"peer_pid"`
	AllowedActions []string       `json:"allowed_actions"`
	Fanotify       FanotifyStatus `json:"fanotify"`
	UptimeSec      int64          `json:"uptime_sec"`
}

// FanotifyStatus describes the privileged kernel file-access watcher state.
type FanotifyStatus struct {
	Available     bool     `json:"available"`
	Active        bool     `json:"active"`
	Backend       string   `json:"backend"`
	WatchedPaths  []string `json:"watched_paths,omitempty"`
	EventsEmitted uint64   `json:"events_emitted"`
	DroppedEvents uint64   `json:"dropped_events"`
	LastError     string   `json:"last_error,omitempty"`
}

// MaydayEvent is a kernel-attributed sensitive path access event relayed from
// vigil-execd to subscribed vigil-agent instances.
type MaydayEvent struct {
	Path     string    `json:"path"`
	PID      int       `json:"pid"`
	Process  string    `json:"process"`
	Access   string    `json:"access"` // "read" or "write"
	Severity string    `json:"severity"`
	Backend  string    `json:"backend"`
	RawMask  uint64    `json:"raw_mask,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	TS       time.Time `json:"ts"`
}

// writeFrame writes a single 4-byte big-endian length-prefixed frame, enforcing maxBytes.
func writeFrame(w io.Writer, payload []byte, maxBytes int) error {
	if maxBytes <= 0 || maxBytes > MaxFrameBytes {
		maxBytes = MaxFrameBytes
	}
	if len(payload) == 0 {
		return ErrEmptyFrame
	}
	if len(payload) > maxBytes {
		return fmt.Errorf("%w: %d > %d bytes", ErrFrameTooLarge, len(payload), maxBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload))) // #nosec G115 -- len(payload) <= MaxFrameBytes (256 KiB)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// readFrame reads a single 4-byte big-endian length-prefixed frame, rejecting
// zero-length or oversized frames BEFORE allocating the payload buffer.
func readFrame(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 || maxBytes > MaxFrameBytes {
		maxBytes = MaxFrameBytes
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, ErrEmptyFrame
	}
	if int(n) > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d bytes", ErrFrameTooLarge, n, maxBytes)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// writeJSONFrame marshals v and writes it as a length-prefixed frame.
func writeJSONFrame(w io.Writer, v any, maxBytes int) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal rpc frame: %w", err)
	}
	return writeFrame(w, b, maxBytes)
}

// readJSONFrame reads a length-prefixed frame and strictly unmarshals a single JSON object.
func readJSONFrame(r io.Reader, dst any, maxBytes int) error {
	raw, err := readFrame(r, maxBytes)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid rpc JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("invalid rpc JSON: trailing data after frame object")
	}
	return nil
}
