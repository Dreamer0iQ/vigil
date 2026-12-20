package policy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/core"
	"vigil/internal/store"
)

type saveFailingOutageStore struct {
	*outageInjectingStore
}

func (s *saveFailingOutageStore) SaveAction(ctx context.Context, act *core.ActionRecord) error {
	if err := s.err(); err != nil {
		return err
	}
	return s.MemoryStore.SaveAction(ctx, act)
}

func TestJournalRecordAndArmArmsDeadmanTimerDuringDBOutage(t *testing.T) {
	ctx := context.Background()

	// (a) When SaveAction fails during a DB outage, RecordAndArm MUST clean up the disk
	//     snapshot, return (nil, err), and NOT arm a phantom Dead-Man timer (because
	//     tools abort before executing OS actions when RecordAndArm returns an error).
	t.Run("save_failure_cleans_snapshot_and_does_not_arm_phantom_timer", func(t *testing.T) {
		st := &saveFailingOutageStore{
			outageInjectingStore: &outageInjectingStore{MemoryStore: store.NewMemoryStore()},
		}
		defer st.Close()
		st.setFail(errors.New("postgres connection refused"))

		dataDir := t.TempDir()
		j := NewJournal(dataDir, st, 1)
		j.SetUseSystemdRun(false)
		j.SetLocalNodeID("hub-1")
		j.SetDeadmanDuration(35 * time.Millisecond)
		defer j.Close()

		var revertedCount atomic.Int32
		j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
			revertedCount.Add(1)
			return nil
		})

		rec, err := j.RecordAndArm(
			ctx,
			"inc-outage-abort",
			"hub-1",
			"firewall_action",
			"203.0.113.55",
			map[string]any{"op": "block_ip", "ip": "203.0.113.55"},
			map[string]any{"op": "block_ip", "ip": "203.0.113.55"},
			true,
		)
		if err == nil {
			t.Fatal("expected SaveAction error during DB outage, got nil")
		}
		if rec != nil {
			t.Fatalf("expected nil ActionRecord when SaveAction fails, got %+v", rec)
		}

		// Snapshot file must have been removed so neither timers nor RevertExpiredDeadman see it.
		entries, readErr := os.ReadDir(filepath.Join(dataDir, "snapshots"))
		if readErr != nil && !os.IsNotExist(readErr) {
			t.Fatalf("ReadDir snapshots: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("expected 0 orphan snapshot files after SaveAction failure, got %d", len(entries))
		}

		// Wait well past Dead-Man duration and also invoke RevertExpiredDeadman: zero phantom reverts.
		time.Sleep(100 * time.Millisecond)
		if n, rErr := j.RevertExpiredDeadman(ctx); rErr != nil || n != 0 {
			t.Fatalf("RevertExpiredDeadman = (%d, %v), want (0, nil)", n, rErr)
		}
		if n := revertedCount.Load(); n != 0 {
			t.Fatalf("phantom reverter invoked %d times after failed RecordAndArm, want 0", n)
		}
	})

	// (b) An action that SUCCEEDED in RecordAndArm before a DB outage MUST still revert
	//     cleanly from its 0600 disk snapshot when DB fails later.
	t.Run("armed_action_reverts_from_disk_snapshot_on_subsequent_db_outage", func(t *testing.T) {
		st := &saveFailingOutageStore{
			outageInjectingStore: &outageInjectingStore{MemoryStore: store.NewMemoryStore()},
		}
		defer st.Close()

		j := NewJournal(t.TempDir(), st, 1)
		j.SetUseSystemdRun(false)
		j.SetLocalNodeID("hub-1")
		j.SetDeadmanDuration(40 * time.Millisecond)
		defer j.Close()

		var revertedCount atomic.Int32
		revertedCh := make(chan core.ActionRecord, 1)
		j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
			revertedCount.Add(1)
			return nil
		})
		j.SetOnReverted(func(rec core.ActionRecord) {
			select {
			case revertedCh <- rec:
			default:
			}
		})

		rec, err := j.RecordAndArm(
			ctx,
			"inc-outage-later",
			"hub-1",
			"firewall_action",
			"203.0.113.56",
			map[string]any{"op": "block_ip", "ip": "203.0.113.56"},
			map[string]any{"op": "block_ip", "ip": "203.0.113.56"},
			true,
		)
		if err != nil {
			t.Fatalf("RecordAndArm before outage: %v", err)
		}
		if rec == nil || rec.ID == "" {
			t.Fatalf("expected non-nil ActionRecord, got %+v", rec)
		}

		// Now simulate a Postgres outage AFTER the action was armed and applied.
		st.setFail(errors.New("postgres connection refused"))

		select {
		case got := <-revertedCh:
			if got.ID != rec.ID || got.Status != core.ActionStatusAutoReverted {
				t.Fatalf("unexpected auto-reverted record: %+v (want id=%s status=%s)", got, rec.ID, core.ActionStatusAutoReverted)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("in-process Dead-Man timer did not revert armed action from 0600 disk snapshot during DB outage")
		}

		if n := revertedCount.Load(); n != 1 {
			t.Fatalf("reverter invocation count = %d, want 1", n)
		}

		diskRec, err := j.readActionFile(rec.ID)
		if err != nil {
			t.Fatalf("readActionFile: %v", err)
		}
		if diskRec.Status != core.ActionStatusAutoReverted {
			t.Fatalf("disk snapshot status = %q, want %q", diskRec.Status, core.ActionStatusAutoReverted)
		}
	})
}

func TestRedactorKVSecretQuotedSpacesAndEscapes(t *testing.T) {
	r := NewRedactor()

	t.Run("double_and_single_quoted_with_spaces_and_escapes", func(t *testing.T) {
		input := strings.Join([]string{
			`password="my secret \"pass\" phrase" status=ok user="alice smith"`,
			`DB_PASSWORD='correct \'horse\' battery staple' host=10.0.0.5`,
			`api_key="multi word api key 9876" note="benign text"`,
			`password="truncated_secret_9999`,
			`password="my super secret truncated phrase`,
			`token='ab cd ef gh ij kl mn`,
			`status=next_line_preserved`,
		}, "\n")

		out, findings := r.Redact(input)

		for _, leaked := range []string{
			"my secret",
			"phrase",
			"battery staple",
			"multi word api key 9876",
			"truncated_secret_9999",
			"my super secret truncated",
			"ab cd ef gh ij kl mn",
		} {
			if strings.Contains(out, leaked) {
				t.Fatalf("secret substring %q leaked in output:\n%s", leaked, out)
			}
		}
		for _, preserved := range []string{
			`status=ok user="alice smith"`,
			`host=10.0.0.5`,
			`note="benign text"`,
			`status=next_line_preserved`,
		} {
			if !strings.Contains(out, preserved) {
				t.Fatalf("benign substring %q was unexpectedly altered:\n%s", preserved, out)
			}
		}
		wantPW := `password="[REDACTED:kv_secret:` + SecretHash8(`my secret \"pass\" phrase`) + `]"`
		if !strings.Contains(out, wantPW) {
			t.Fatalf("expected %s in output:\n%s", wantPW, out)
		}
		wantDB := `DB_PASSWORD='[REDACTED:kv_secret:` + SecretHash8(`correct \'horse\' battery staple`) + `]'`
		if !strings.Contains(out, wantDB) {
			t.Fatalf("expected %s in output:\n%s", wantDB, out)
		}
		wantUnclosed := `password="[REDACTED:kv_secret:` + SecretHash8(`my super secret truncated phrase`) + `]`
		if !strings.Contains(out, wantUnclosed) {
			t.Fatalf("expected unclosed multi-word secret redacted as %s in output:\n%s", wantUnclosed, out)
		}
		wantUnclosedSingle := `token='[REDACTED:kv_secret:` + SecretHash8(`ab cd ef gh ij kl mn`) + `]`
		if !strings.Contains(out, wantUnclosedSingle) {
			t.Fatalf("expected unclosed single-quoted multi-word secret redacted as %s in output:\n%s", wantUnclosedSingle, out)
		}
		if len(findings) < 6 {
			t.Fatalf("expected >= 6 findings, got %d: %+v", len(findings), findings)
		}

		// Strict idempotency on second pass.
		out2, findings2 := r.Redact(out)
		if out2 != out || len(findings2) != 0 {
			t.Fatalf("second pass not idempotent:\npass1: %s\npass2: %s\nfindings2: %+v", out, out2, findings2)
		}
	})

	t.Run("json_and_escaped_json_quoted_secrets_preserve_valid_json", func(t *testing.T) {
		rawEscapedSnippet := `log line {\"password\":\"my secret pass\",\"user\":\"bob\"}`
		escOut, _ := r.Redact(rawEscapedSnippet)
		if strings.Contains(escOut, "my secret pass") {
			t.Fatalf("escaped JSON secret leaked: %s", escOut)
		}
		if !strings.Contains(escOut, `\"user\":\"bob\"`) {
			t.Fatalf("benign neighbor field altered: %s", escOut)
		}
		if escOut2, _ := r.Redact(escOut); escOut2 != escOut {
			t.Fatalf("escaped JSON snippet not idempotent:\n1: %s\n2: %s", escOut, escOut2)
		}

		secretWithQuotes := `my secret "pass" phrase`
		secretWithTrailingSlash := `secret path value\`
		inner, err := json.Marshal(map[string]string{
			"password":    secretWithQuotes,
			"client_key":  "not-secret-label",
			"auth_token":  secretWithTrailingSlash,
			"description": "normal user description",
		})
		if err != nil {
			t.Fatalf("marshal inner: %v", err)
		}
		outer, err := json.Marshal(map[string]string{
			"nested": string(inner),
		})
		if err != nil {
			t.Fatalf("marshal outer: %v", err)
		}

		out, _ := r.Redact(string(outer))
		for _, leaked := range []string{"my secret", "phrase", "secret path value"} {
			if strings.Contains(out, leaked) {
				t.Fatalf("nested escaped JSON secret %q leaked:\n%s", leaked, out)
			}
		}

		var outerMap map[string]string
		if err := json.Unmarshal([]byte(out), &outerMap); err != nil {
			t.Fatalf("outer JSON corrupted after redaction: %v\n%s", err, out)
		}
		var innerMap map[string]string
		if err := json.Unmarshal([]byte(outerMap["nested"]), &innerMap); err != nil {
			t.Fatalf("inner JSON corrupted after redaction: %v\n%s", err, outerMap["nested"])
		}
		if !strings.HasPrefix(innerMap["password"], "[REDACTED:kv_secret:") {
			t.Fatalf("nested password not redacted: %q", innerMap["password"])
		}
		if !strings.HasPrefix(innerMap["auth_token"], "[REDACTED:kv_secret:") {
			t.Fatalf("nested auth_token not redacted: %q", innerMap["auth_token"])
		}
		if innerMap["description"] != "normal user description" {
			t.Fatalf("benign description altered: %q", innerMap["description"])
		}
		if out2, _ := r.Redact(out); out2 != out {
			t.Fatalf("nested JSON redaction not idempotent:\n1: %s\n2: %s", out, out2)
		}
	})

	t.Run("benign_text_not_redacted", func(t *testing.T) {
		benignLines := []string{
			`error="invalid password" user="alice"`,
			`password_hint="my dog likes running in the park"`,
			`password_policy: "minimum 12 characters required"`,
			`password="" api_key="short"`,
			`password="        " token="   "`,
			`msg="failed to verify password: user alice attempted login from 10.0.0.1"`,
		}
		for _, line := range benignLines {
			out, findings := r.Redact(line)
			if out != line || len(findings) != 0 {
				t.Fatalf("benign line was falsely redacted:\nin:  %s\nout: %s\nfindings: %+v", line, out, findings)
			}
		}
	})

	t.Run("adversarial_long_input_no_backtracking", func(t *testing.T) {
		build := func(reps int) string {
			var sb strings.Builder
			sb.WriteString(`password="`)
			for i := 0; i < reps; i++ {
				sb.WriteString(`a\"`)
			}
			return sb.String()
		}

		// Measure 4x scaling (1k -> 4k repeats) to confirm linear O(n) time without backtracking.
		small := build(1000)
		large := build(4000)

		t0 := time.Now()
		_, _ = r.Redact(small)
		dSmall := time.Since(t0)

		t1 := time.Now()
		out, _ := r.Redact(large)
		dLarge := time.Since(t1)

		if dLarge > 3*time.Second {
			t.Fatalf("redaction of adversarial input (%d bytes) took %v (want < 3s)", len(large), dLarge)
		}
		// Allow generous scheduling slack for tiny dSmall while catching quadratic (>= 16x) blowup.
		if dSmall > 5*time.Millisecond && dLarge > dSmall*10 {
			t.Fatalf("super-linear redaction time: 1k=%v, 4k=%v", dSmall, dLarge)
		}
		out2, _ := r.Redact(out)
		if strings.Contains(out2, "[REDACTED:[REDACTED:") {
			t.Fatalf("nested redaction placeholder produced")
		}
	})

	// Ensure concurrent Redact calls with quoted secrets are race-free.
	t.Run("concurrent_idempotent", func(t *testing.T) {
		sample := `password="my secret \"pass\" phrase" {\"token\":\"another secret value\"}`
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				o1, _ := r.Redact(sample)
				o2, _ := r.Redact(o1)
				if o1 != o2 || strings.Contains(o1, "my secret") || strings.Contains(o1, "another secret") {
					t.Errorf("unexpected concurrent redaction output: o1=%q o2=%q", o1, o2)
				}
			}()
		}
		wg.Wait()
	})
}
