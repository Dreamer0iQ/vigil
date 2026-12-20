package hub

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"vigil/internal/core"
)

func FuzzCanonicalVerifySignedEvent(f *testing.F) {
	f.Add(int64(1), "node-1", "MAYDAY_FANOTIFY", GenesisHash, `{"path":"/etc/vigil/config.yaml"}`, int64(1700000000000000000), []byte(`{"seq":1}`))
	f.Add(int64(42), "edge-eu", "signal:intrusion", "deadbeef", `{"msg":"hello\nworld","nested":{"a":1}}`, int64(0), []byte(`not-json`))
	f.Add(int64(0), "", "", "", "", int64(-1), []byte(`{"seq":1,"node_id":"n","hash":"bad","signature":"bad"}`))

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	otherSeed := make([]byte, ed25519.SeedSize)
	for i := range otherSeed {
		otherSeed[i] = byte(255 - i)
	}
	otherPub := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)

	f.Fuzz(func(t *testing.T, seq int64, nodeID, eventType, prevHash, payloadJSON string, tsNano int64, rawJSON []byte) {
		// 1. Canonical sign + verify round-trip for arbitrary event fields.
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      nodeID,
			EventType:   eventType,
			PrevHash:    prevHash,
			PayloadJSON: payloadJSON,
			TS:          time.Unix(0, tsNano).UTC(),
		}
		err := SignEvent(priv, &ev)
		if seq < 1 {
			if err == nil {
				t.Fatalf("SignEvent unexpectedly accepted non-positive seq %d", seq)
			}
			if vErr := VerifyEventSignature(pub, ev); vErr == nil {
				t.Fatalf("VerifyEventSignature unexpectedly accepted unsigned event with seq %d", seq)
			}
		} else {
			if err != nil {
				t.Fatalf("SignEvent failed for seq %d: %v", seq, err)
			}
			if err := VerifyEventSignature(pub, ev); err != nil {
				t.Fatalf("VerifyEventSignature failed on freshly signed event: %v", err)
			}
			// Wrong public key must always fail verification.
			if err := VerifyEventSignature(otherPub, ev); err == nil {
				t.Fatalf("VerifyEventSignature unexpectedly accepted wrong public key")
			}
			// Mutated payload must fail verification.
			tampered := ev
			tampered.PayloadJSON = ev.PayloadJSON + "x"
			if err := VerifyEventSignature(pub, tampered); err == nil {
				t.Fatalf("VerifyEventSignature unexpectedly accepted tampered payload")
			}
		}

		// 2. Arbitrary untrusted JSON unmarshal + verify must never panic.
		var untrusted core.SignedEvent
		if err := json.Unmarshal(rawJSON, &untrusted); err == nil {
			_ = VerifyEventSignature(pub, untrusted)
		}
	})
}

func BenchmarkVerifySignedEvent(b *testing.B) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	ev := core.SignedEvent{
		Seq:         1024,
		NodeID:      "prod-node-eu-1",
		EventType:   "MAYDAY_FANOTIFY_ETC_VIGIL",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"path":"/etc/vigil/config.yaml","pid":4242,"exe":"/tmp/rogue","severity":"critical"}`,
		TS:          time.Now().UTC(),
	}
	if err := SignEvent(priv, &ev); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyEventSignature(pub, ev); err != nil {
			b.Fatalf("VerifyEventSignature: %v", err)
		}
	}
}
