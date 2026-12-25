package hub

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"vigil/internal/core"
)

// Wire protocol message types carried in Envelope.Type.
const (
	// MsgChallenge is sent by the hub immediately after WebSocket upgrade
	// with a single-use random nonce and the hub's public key identity.
	MsgChallenge = "challenge"
	// MsgHello is sent by the node to authenticate (challenge signature + optional join token).
	MsgHello = "hello"
	// MsgHelloAck confirms enrollment/authentication and reports the hub's chain head.
	MsgHelloAck = "hello_ack"
	// MsgHeartbeat is sent periodically by the node with boot/uptime/binary integrity metadata.
	MsgHeartbeat = "heartbeat"
	// MsgEvent carries a single hash-chained, Ed25519-signed node event.
	MsgEvent = "event"
	// MsgEventAck is sent by the hub after durably persisting a signed event to confirm receipt.
	MsgEventAck = "event_ack"
	// MsgMayday carries a highest-priority signed tamper/security alert (e.g. fanotify /etc/vigil).
	MsgMayday = "mayday"
	// MsgCommand carries a hub-signed remote CommandRequest to execute via the node's ToolRegistry.
	MsgCommand = "command"
	// MsgCommandAck returns a correlated signed CommandResponse from node to hub.
	MsgCommandAck = "command_ack"
	// MsgNodeTelemetry carries periodic signed host telemetry (services, ports, metrics, vulns) from node to hub.
	MsgNodeTelemetry = "node_telemetry"
	// MsgError reports protocol, authentication, or integrity validation failures.
	MsgError = "error"

	// Standard remote Dead-Man's Switch command actions dispatched over MsgCommand / MsgCommandAck.
	// CommandAck.Output carries structured JSON (e.g. core.ActionRecord or status payload).
	CommandActionConfirm = "confirm_action"
	CommandActionUndo    = "undo_action"
)

// CommandAck is the payload carried in MsgCommandAck frames.
type CommandAck = core.CommandResponse

// Envelope is the top-level JSON frame exchanged over the hub/node WebSocket.
type Envelope struct {
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	NodeID    string          `json:"node_id,omitempty"`
	Nonce     string          `json:"nonce,omitempty"`
	TS        time.Time       `json:"ts"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Signature string          `json:"signature,omitempty"`
}

// ChallengePayload is sent by the hub in MsgChallenge frames.
type ChallengePayload struct {
	Nonce              string `json:"nonce"`
	HubPubKey          string `json:"hub_pubkey"`
	HubPubKeyFP        string `json:"hub_pubkey_fp"`
	TLSBindingRequired bool   `json:"tls_binding_required,omitempty"`
	TLSBindingDisabled bool   `json:"tls_binding_disabled,omitempty"`
}

// HelloPayload is sent by a node in MsgHello frames to prove key possession
// (and enroll via a single-use JoinToken on first connect).
type HelloPayload struct {
	JoinToken       string `json:"join_token,omitempty"`
	NodeID          string `json:"node_id"`
	NodeName        string `json:"node_name"`
	PubKey          string `json:"pubkey"`
	Nonce           string `json:"nonce"`
	ClientNonce     string `json:"client_nonce,omitempty"`
	BinarySHA256    string `json:"binary_sha256,omitempty"`
	BootID          string `json:"boot_id,omitempty"`
	UptimeSec       int64  `json:"uptime_sec,omitempty"`
	CloudProvider   string `json:"cloud_provider,omitempty"`
	CloudInstanceID string `json:"cloud_instance_id,omitempty"`
	LastSeq         int64  `json:"last_seq,omitempty"`
}

// HelloAckPayload is sent by the hub in MsgHelloAck frames.
type HelloAckPayload struct {
	Accepted    bool   `json:"accepted"`
	NodeID      string `json:"node_id"`
	ClientNonce string `json:"client_nonce,omitempty"`
	HubPubKey   string `json:"hub_pubkey"`
	HubPubKeyFP string `json:"hub_pubkey_fp"`
	LastSeq     int64  `json:"last_seq"`
	LastHash    string `json:"last_hash"`
	Message     string `json:"message,omitempty"`
}

// HeartbeatPayload is sent by a node in MsgHeartbeat frames.
type HeartbeatPayload struct {
	NodeID       string    `json:"node_id"`
	SessionNonce string    `json:"session_nonce,omitempty"`
	BootID       string    `json:"boot_id"`
	UptimeSec    int64     `json:"uptime_sec"`
	BinarySHA256 string    `json:"binary_sha256"`
	LastSeq      int64     `json:"last_seq"`
	TS           time.Time `json:"ts"`
}

// TelemetryPayload is sent by a node in MsgNodeTelemetry frames with periodic
// host snapshots, survival metrics, and vulnerability findings.
type TelemetryPayload struct {
	NodeID         string                `json:"node_id"`
	SessionNonce   string                `json:"session_nonce,omitempty"`
	TS             time.Time             `json:"ts"`
	Snapshot       *core.NodeSnapshot    `json:"snapshot,omitempty"`
	Metrics        *core.SurvivalMetrics `json:"metrics,omitempty"`
	Vulns          []core.VulnFinding    `json:"vulns,omitempty"`
	VulnChunkIndex int                   `json:"vuln_chunk_index,omitempty"`
	VulnChunkCount int                   `json:"vuln_chunk_count,omitempty"`
	VulnsComplete  bool                  `json:"vulns_complete,omitempty"`
}

// EventAckPayload is sent by the hub in MsgEventAck frames after durably persisting a node's signed event.
type EventAckPayload struct {
	NodeID       string    `json:"node_id"`
	AckSeq       uint64    `json:"ack_seq"`
	AckHash      string    `json:"ack_hash"`
	SessionNonce string    `json:"session_nonce"`
	TS           time.Time `json:"ts"`
}

// ErrorPayload is carried in MsgError frames.
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func canonicalHelloBytes(p HelloPayload) []byte {
	return canonicalHelloBytesWithTLS(p, "")
}

// canonicalHelloBytesWithTLS computes the canonical SHA-256 signing digest for MsgHello.
// When tlsLeafFP is non-empty (TLS active), it binds the peer TLS leaf certificate SHA-256
// fingerprint into the digest so a TLS MITM cannot relay MsgHello across a rogue certificate.
// When tlsLeafFP is empty (plain loopback test sockets), the digest is identical to canonicalHelloBytes.
func canonicalHelloBytesWithTLS(p HelloPayload, tlsLeafFP string) []byte {
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("hello")
	writeLP(p.NodeID)
	writeLP(p.NodeName)
	writeLP(p.PubKey)
	writeLP(p.Nonce)
	writeLP(p.ClientNonce)
	writeLP(p.JoinToken)
	writeLP(p.BinarySHA256)
	writeLP(p.BootID)
	writeLP(fmt.Sprintf("%d", p.UptimeSec))
	writeLP(p.CloudProvider)
	writeLP(p.CloudInstanceID)
	writeLP(fmt.Sprintf("%d", p.LastSeq))
	if tlsLeafFP != "" {
		writeLP("tls_leaf_fp")
		writeLP(tlsLeafFP)
	}
	return h.Sum(nil)
}

func canonicalHelloAckBytes(p HelloAckPayload) []byte {
	return canonicalHelloAckBytesWithTLS(p, "")
}

// canonicalHelloAckBytesWithTLS computes the canonical SHA-256 signing digest for MsgHelloAck,
// binding tlsLeafFP when TLS is active so the Hub's Ed25519 signature rejects any TLS MITM.
func canonicalHelloAckBytesWithTLS(p HelloAckPayload, tlsLeafFP string) []byte {
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("hello_ack")
	writeLP(fmt.Sprintf("%t", p.Accepted))
	writeLP(p.NodeID)
	writeLP(p.ClientNonce)
	writeLP(p.HubPubKey)
	writeLP(p.HubPubKeyFP)
	writeLP(fmt.Sprintf("%d", p.LastSeq))
	writeLP(p.LastHash)
	if tlsLeafFP != "" {
		writeLP("tls_leaf_fp")
		writeLP(tlsLeafFP)
	}
	return h.Sum(nil)
}

func canonicalHeartbeatBytes(p HeartbeatPayload) []byte {
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("heartbeat")
	writeLP(p.NodeID)
	writeLP(p.SessionNonce)
	writeLP(p.BootID)
	writeLP(fmt.Sprintf("%d", p.UptimeSec))
	writeLP(p.BinarySHA256)
	writeLP(fmt.Sprintf("%d", p.LastSeq))
	writeLP(p.TS.UTC().Format(time.RFC3339Nano))
	return h.Sum(nil)
}

// canonicalRawEnvelopeBytes hashes the exact wire env.Payload bytes bound to
// msgType, id, nodeID, sessionNonce, and ts so unknown future fields and
// int64/struct Params survive rolling upgrades without re-marshal drift.
func canonicalRawEnvelopeBytes(msgType, id, nodeID, sessionNonce string, ts time.Time, rawPayload []byte) []byte {
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("raw_v2")
	writeLP(msgType)
	writeLP(id)
	writeLP(nodeID)
	writeLP(sessionNonce)
	writeLP(ts.UTC().Format(time.RFC3339Nano))
	fmt.Fprintf(h, "%d:", len(rawPayload))
	_, _ = h.Write(rawPayload)
	_, _ = h.Write([]byte{';'})
	return h.Sum(nil)
}

func canonicalCommandBytes(req core.CommandRequest, sessionNonce string, ts time.Time) []byte {
	raw, _ := json.Marshal(req)
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("command")
	writeLP(req.NodeID)
	writeLP(req.ID)
	writeLP(sessionNonce)
	writeLP(ts.UTC().Format(time.RFC3339Nano))
	writeLP(string(raw))
	return h.Sum(nil)
}

func canonicalCommandAckBytes(ack CommandAck, sessionNonce string, ts time.Time) []byte {
	raw, _ := json.Marshal(ack)
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("command_ack")
	writeLP(ack.ID)
	writeLP(sessionNonce)
	writeLP(ts.UTC().Format(time.RFC3339Nano))
	writeLP(string(raw))
	return h.Sum(nil)
}

func canonicalTelemetryBytes(p TelemetryPayload) []byte {
	norm := p
	norm.TS = time.Time{}
	if len(norm.Vulns) == 0 {
		norm.Vulns = nil
	}
	raw, _ := json.Marshal(norm)
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("node_telemetry")
	writeLP(p.NodeID)
	writeLP(p.SessionNonce)
	writeLP(p.TS.UTC().Format(time.RFC3339Nano))
	writeLP(string(raw))
	return h.Sum(nil)
}

func canonicalEventAckBytes(p EventAckPayload) []byte {
	h := sha256.New()
	writeLP := func(s string) {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	writeLP("event_ack")
	writeLP(p.NodeID)
	writeLP(fmt.Sprintf("%d", p.AckSeq))
	writeLP(p.AckHash)
	writeLP(p.SessionNonce)
	writeLP(p.TS.UTC().Format(time.RFC3339Nano))
	return h.Sum(nil)
}

func marshalEnvelope(msgType, id, nodeID string, payload any, sig string) (Envelope, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Envelope{}, fmt.Errorf("marshal %s payload: %w", msgType, err)
		}
		raw = b
	}
	return Envelope{
		Type:      msgType,
		ID:        id,
		NodeID:    nodeID,
		TS:        time.Now().UTC(),
		Payload:   raw,
		Signature: sig,
	}, nil
}

func marshalRawEnvelope(msgType, id, nodeID, sessionNonce string, ts time.Time, rawPayload json.RawMessage, sig string) Envelope {
	return Envelope{
		Type:      msgType,
		ID:        id,
		NodeID:    nodeID,
		Nonce:     sessionNonce,
		TS:        ts,
		Payload:   rawPayload,
		Signature: sig,
	}
}
