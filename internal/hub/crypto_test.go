package hub

import (
	"testing"
	"time"

	"vigil/internal/core"
)

func TestMicrosecondHashTruncationAndVerifySignedChain(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := GenerateKeyPair()

	tsNano := time.Date(2026, 12, 24, 17, 5, 10, 123456789, time.UTC)
	ev1 := core.SignedEvent{
		Seq:         1,
		NodeID:      "pg-node",
		EventType:   "audit",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"a":1}`,
		TS:          tsNano,
	}
	if err := SignEvent(priv, &ev1); err != nil {
		t.Fatalf("SignEvent 1: %v", err)
	}
	if ev1.TS.Nanosecond()%1000 != 0 {
		t.Fatalf("expected SignEvent to truncate TS to microsecond precision, got ns=%d", ev1.TS.Nanosecond())
	}

	// Simulate PostgreSQL TIMESTAMPTZ microsecond round-trip.
	ev1PG := ev1
	ev1PG.TS = ev1.TS.Truncate(time.Microsecond)
	if err := VerifyEventSignature(pub, ev1PG); err != nil {
		t.Fatalf("VerifyEventSignature failed after microsecond round-trip: %v", err)
	}

	ev2 := core.SignedEvent{
		Seq:         2,
		NodeID:      "pg-node",
		EventType:   "audit",
		PrevHash:    ev1.Hash,
		PayloadJSON: `{"a":2}`,
		TS:          tsNano.Add(time.Second),
	}
	if err := SignEvent(priv, &ev2); err != nil {
		t.Fatalf("SignEvent 2: %v", err)
	}

	if err := VerifySignedChain(pub, []core.SignedEvent{ev1PG, ev2}, true); err != nil {
		t.Fatalf("VerifySignedChain valid chain failed: %v", err)
	}
	if err := VerifySignedChain(otherPub, []core.SignedEvent{ev1PG, ev2}, true); err == nil {
		t.Fatal("expected VerifySignedChain to fail with wrong public key")
	}
	if err := VerifySignedChain(pub, []core.SignedEvent{ev2}, true); err == nil {
		t.Fatal("expected VerifySignedChain(requireGenesis=true) to reject chain starting at seq 2")
	}
	if err := VerifySignedChain(pub, []core.SignedEvent{ev2}, false); err != nil {
		t.Fatalf("VerifySignedChain(requireGenesis=false) failed on valid tail: %v", err)
	}
}
