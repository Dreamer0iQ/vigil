// Package hub implements the vigil witness hub/node protocol, including
// Ed25519 identity pinning, append-only hash-chained event logs, Dead-Man's
// heartbeat monitoring, out-of-band probing, and remote command dispatch.
package hub

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"vigil/internal/core"
)

// GenesisHash is the prev_hash anchor for the first event (seq == 1) in a node's event chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

const (
	pemTypePrivateKey = "PRIVATE KEY"
	pemTypePublicKey  = "PUBLIC KEY"
)

// GenerateKeyPair generates a new Ed25519 keypair using crypto/rand.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// SaveKeyPair writes an Ed25519 private key in PKCS#8 PEM format (mode 0400)
// and its matching public key in PKIX PEM format (mode 0644) to privPath+".pub"
// (or pubPath when non-empty).
func SaveKeyPair(privPath string, pub ed25519.PublicKey, priv ed25519.PrivateKey) error {
	return SaveKeyPairFiles(privPath, privPath+".pub", pub, priv)
}

// SaveKeyPairFiles writes the private key (0400) to privPath and public key (0644) to pubPath
// using atomic temp-file renames so existing 0400 keys can be replaced safely.
func SaveKeyPairFiles(privPath, pubPath string, pub ed25519.PublicKey, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid ed25519 private key length: %d", len(priv))
	}
	if len(pub) == 0 {
		pub = priv.Public().(ed25519.PublicKey)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length: %d", len(pub))
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: privDER})

	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypePublicKey, Bytes: pubDER})

	if err := writeFileAtomic(privPath, privPEM, 0o400); err != nil {
		return fmt.Errorf("save private key: %w", err)
	}
	if err := writeFileAtomic(pubPath, pubPEM, 0o644); err != nil {
		return fmt.Errorf("save public key: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vigil-key-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LoadPrivateKey reads an Ed25519 private key in PKCS#8 PEM format.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("decode private key PEM %s: no PEM block found", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key %s is not an ed25519 private key", path)
	}
	return priv, nil
}

// LoadPublicKey reads an Ed25519 public key in PKIX PEM format.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("decode public key PEM %s: no PEM block found", path)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key %s: %w", path, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key %s is not an ed25519 public key", path)
	}
	return pub, nil
}

// LoadKeyPair loads an Ed25519 private key from privPath and derives its public key.
// If privPath+".pub" exists, it is also verified to match the private key.
func LoadKeyPair(privPath string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		return nil, nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubPath := privPath + ".pub"
	if _, err := os.Stat(pubPath); err == nil {
		filePub, err := LoadPublicKey(pubPath)
		if err != nil {
			return nil, nil, err
		}
		if subtle.ConstantTimeCompare(pub, filePub) != 1 {
			return nil, nil, fmt.Errorf("public key %s does not match private key %s", pubPath, privPath)
		}
	}
	return pub, priv, nil
}

// LoadOrCreateKeyPair loads an existing keypair from privPath or generates and saves a new one.
func LoadOrCreateKeyPair(privPath string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if _, err := os.Stat(privPath); err == nil {
		return LoadKeyPair(privPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	if err := SaveKeyPair(privPath, pub, priv); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

// PubKeyFingerprint returns the canonical SHA256 fingerprint ("SHA256:<hex>") of pub.
func PubKeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

// EncodePublicKey encodes an Ed25519 public key as standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey decodes a standard base64-encoded Ed25519 public key.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key size: %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// ComputeEventHash computes the canonical SHA256 hex digest for a hash-chain event.
// Fields are length-prefixed to prevent delimiter collisions across arbitrary payloads.
// Timestamps are truncated to UTC microsecond precision to survive PostgreSQL TIMESTAMPTZ round-trips.
func ComputeEventHash(prevHash string, seq uint64, nodeID, eventType, payloadJSON string, ts time.Time) string {
	if prevHash == "" {
		prevHash = GenesisHash
	}
	tsStr := ts.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s|%d|%d:%s|%d:%s|%d:%s|%d:%s",
		len(prevHash), prevHash,
		seq,
		len(nodeID), nodeID,
		len(eventType), eventType,
		len(payloadJSON), payloadJSON,
		len(tsStr), tsStr,
	)
	return hex.EncodeToString(h.Sum(nil))
}

// SignEvent normalizes ev.TS (UTC, truncated to microsecond precision) and ev.PrevHash
// (genesis default when seq == 1), computes ev.Hash, and populates ev.Signature using priv.
func SignEvent(priv ed25519.PrivateKey, ev *core.SignedEvent) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid ed25519 private key length: %d", len(priv))
	}
	if ev.Seq < 1 {
		return fmt.Errorf("event seq must be >= 1, got %d", ev.Seq)
	}
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		ev.TS = ev.TS.UTC().Truncate(time.Microsecond)
	}
	if ev.PrevHash == "" && ev.Seq == 1 {
		ev.PrevHash = GenesisHash
	}
	ev.Hash = ComputeEventHash(ev.PrevHash, uint64(ev.Seq), ev.NodeID, ev.EventType, ev.PayloadJSON, ev.TS)
	sig := ed25519.Sign(priv, []byte(ev.Hash))
	ev.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifyEventSignature recomputes ev.Hash and verifies ev.Signature against pub.
func VerifyEventSignature(pub ed25519.PublicKey, ev core.SignedEvent) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length: %d", len(pub))
	}
	if ev.Seq < 1 {
		return fmt.Errorf("event seq must be >= 1, got %d", ev.Seq)
	}
	expected := ComputeEventHash(ev.PrevHash, uint64(ev.Seq), ev.NodeID, ev.EventType, ev.PayloadJSON, ev.TS)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(ev.Hash)) != 1 {
		return fmt.Errorf("event hash mismatch at seq %d: got %s, want %s", ev.Seq, ev.Hash, expected)
	}
	sig, err := base64.StdEncoding.DecodeString(ev.Signature)
	if err != nil {
		return fmt.Errorf("decode event signature at seq %d: %w", ev.Seq, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid event signature length at seq %d: %d", ev.Seq, len(sig))
	}
	if !ed25519.Verify(pub, []byte(ev.Hash), sig) {
		return fmt.Errorf("invalid ed25519 signature at seq %d", ev.Seq)
	}
	return nil
}

// VerifyChain validates sequential ordering, prev_hash linking, and recomputed event hashes
// for a slice of SignedEvent records. On success it returns (len(events), nil).
// On failure it returns the 0-based index of the first invalid event and a descriptive error.
func VerifyChain(events []core.SignedEvent) (int, error) {
	for i, ev := range events {
		if ev.Seq < 1 {
			return i, fmt.Errorf("invalid seq %d at index %d", ev.Seq, i)
		}
		if i == 0 {
			if ev.Seq == 1 && ev.PrevHash != "" && ev.PrevHash != GenesisHash {
				return i, fmt.Errorf("genesis event seq 1 has invalid prev_hash %q", ev.PrevHash)
			}
		} else {
			prev := events[i-1]
			if ev.NodeID != prev.NodeID {
				return i, fmt.Errorf("node_id mismatch at index %d: got %q, want %q", i, ev.NodeID, prev.NodeID)
			}
			if ev.Seq != prev.Seq+1 {
				return i, fmt.Errorf("seq gap/out-of-order at index %d: got %d, want %d", i, ev.Seq, prev.Seq+1)
			}
			if ev.PrevHash != prev.Hash {
				return i, fmt.Errorf("broken prev_hash at seq %d: got %s, want %s", ev.Seq, ev.PrevHash, prev.Hash)
			}
		}
		expected := ComputeEventHash(ev.PrevHash, uint64(ev.Seq), ev.NodeID, ev.EventType, ev.PayloadJSON, ev.TS)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(ev.Hash)) != 1 {
			return i, fmt.Errorf("hash mismatch at seq %d: got %s, want %s", ev.Seq, ev.Hash, expected)
		}
	}
	return len(events), nil
}

// VerifySignedChain validates an event chain's sequential ordering, hash linkage,
// every event's Ed25519 signature under pub, and (when requireGenesis is true)
// that the chain begins at seq == 1 anchored to GenesisHash.
func VerifySignedChain(pub ed25519.PublicKey, events []core.SignedEvent, requireGenesis bool) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length: %d", len(pub))
	}
	if len(events) == 0 {
		return nil
	}
	for i, ev := range events {
		if ev.Seq < 1 {
			return fmt.Errorf("invalid seq %d at index %d", ev.Seq, i)
		}
		if i == 0 {
			if requireGenesis {
				if ev.Seq != 1 {
					return fmt.Errorf("chain must start at genesis seq 1, got seq %d", ev.Seq)
				}
				if ev.PrevHash != GenesisHash {
					return fmt.Errorf("genesis event seq 1 has invalid prev_hash %q (want %s)", ev.PrevHash, GenesisHash)
				}
			} else if ev.Seq == 1 && ev.PrevHash != "" && ev.PrevHash != GenesisHash {
				return fmt.Errorf("genesis event seq 1 has invalid prev_hash %q", ev.PrevHash)
			}
		} else {
			prev := events[i-1]
			if ev.NodeID != prev.NodeID {
				return fmt.Errorf("node_id mismatch at index %d: got %q, want %q", i, ev.NodeID, prev.NodeID)
			}
			if ev.Seq != prev.Seq+1 {
				return fmt.Errorf("seq gap/out-of-order at index %d: got %d, want %d", i, ev.Seq, prev.Seq+1)
			}
			if ev.PrevHash != prev.Hash {
				return fmt.Errorf("broken prev_hash at seq %d: got %s, want %s", ev.Seq, ev.PrevHash, prev.Hash)
			}
		}
		if err := VerifyEventSignature(pub, ev); err != nil {
			return err
		}
	}
	return nil
}

// SignBytes signs arbitrary bytes with priv and returns a base64-encoded Ed25519 signature.
func SignBytes(priv ed25519.PrivateKey, data []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))
}

// VerifyBytes verifies a base64-encoded Ed25519 signature over data against pub.
func VerifyBytes(pub ed25519.PublicKey, data []byte, sigB64 string) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length: %d", len(pub))
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature length: %d", len(sig))
	}
	if !ed25519.Verify(pub, data, sig) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

// GenerateToken returns a cryptographically random base64url-encoded token of numBytes entropy.
func GenerateToken(numBytes int) (string, error) {
	if numBytes <= 0 {
		numBytes = 32
	}
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// SelfBinarySHA256 computes the SHA256 hex digest of the running executable (/proc/self/exe).
// Returns an empty string if the executable cannot be opened or read.
func SelfBinarySHA256() string {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
