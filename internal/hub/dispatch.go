package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
)

// CreateJoinToken mints a cryptographically random, single-use enrollment token
// valid for cfg.JoinTokenTTL (default 15 minutes).
func (s *Server) CreateJoinToken(name string) (string, error) {
	tok, err := GenerateToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	s.mu.Lock()
	// Prune expired tokens opportunistically.
	for k, v := range s.tokens {
		if now.After(v.expiresAt) || v.used {
			delete(s.tokens, k)
		}
	}
	s.tokens[tok] = &joinToken{
		token:     tok,
		name:      strings.TrimSpace(name),
		expiresAt: now.Add(s.cfg.JoinTokenTTL),
	}
	s.mu.Unlock()
	return tok, nil
}

// ListNodes returns a snapshot of all known nodes sorted by name then ID.
func (s *Server) ListNodes() []core.NodeInfo {
	if s.cfg.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		nodes, err := s.cfg.Store.ListNodes(ctx)
		cancel()
		if err == nil {
			sort.Slice(nodes, func(i, j int) bool {
				if nodes[i].Name != nodes[j].Name {
					return nodes[i].Name < nodes[j].Name
				}
				return nodes[i].ID < nodes[j].ID
			})
			return nodes
		}
	}

	s.mu.RLock()
	out := make([]core.NodeInfo, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, n)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// DispatchCommand sends a hub-signed CommandRequest to nodeID over WebSocket
// and waits for the correlated CommandResponse or timeout.
func (s *Server) DispatchCommand(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
	if req.ID == "" {
		id, err := GenerateToken(12)
		if err != nil {
			return nil, err
		}
		req.ID = "cmd-" + id
	}
	req.NodeID = nodeID

	timeout := s.cfg.CommandTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ch := make(chan core.CommandResponse, 1)

	s.mu.Lock()
	sess, ok := s.conns[nodeID]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrNodeNotConnected, nodeID)
	}
	s.pending[req.ID] = pendingCommand{nodeID: nodeID, ch: ch}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.pending, req.ID)
		s.mu.Unlock()
	}()

	cmdTS := time.Now().UTC()
	sig := SignBytes(s.privKey, canonicalCommandBytes(req, sess.nonce, cmdTS))
	env, err := marshalEnvelope(MsgCommand, req.ID, nodeID, req, sig)
	if err != nil {
		return nil, err
	}
	env.Nonce = sess.nonce
	env.TS = cmdTS
	if err := sess.send(cctx, env); err != nil {
		return nil, fmt.Errorf("send command %s to %s: %w", req.ID, nodeID, err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, fmt.Errorf("%w: %s disconnected during command %s", ErrNodeNotConnected, nodeID, req.ID)
		}
		return &resp, nil
	case <-cctx.Done():
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %s (%s)", ErrCommandTimeout, req.ID, nodeID)
		}
		return nil, cctx.Err()
	}
}

func (s *Server) handleCommandAck(sess *nodeSession, env Envelope) {
	var resp core.CommandResponse
	if err := json.Unmarshal(env.Payload, &resp); err != nil {
		s.log.Warn("invalid command_ack payload", "node_id", sess.nodeID, "err", err)
		return
	}
	if resp.ID == "" {
		resp.ID = env.ID
	}

	s.mu.Lock()
	pending, ok := s.pending[resp.ID]
	if ok && pending.nodeID == sess.nodeID {
		delete(s.pending, resp.ID)
	} else {
		ok = false
	}
	s.mu.Unlock()

	if ok {
		select {
		case pending.ch <- resp:
		default:
		}
	}
}
