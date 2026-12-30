package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"vigil/internal/core"
)

func TestFileBaselineStorePersistencePermsAndSelfWriteHook(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested-state")
	path := filepath.Join(dir, "baselines.json")
	ctx := context.Background()

	st1 := NewFileBaselineStore(path)
	var selfWrites []string
	var swMu sync.Mutex
	st1.SetOnSelfWrite(func(p string) {
		swMu.Lock()
		selfWrites = append(selfWrites, p)
		swMu.Unlock()
	})

	if _, err := st1.GetBaseline(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("GetBaseline(missing) = %v, want core.ErrNotFound", err)
	}
	if err := st1.DeleteBaseline(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("DeleteBaseline(missing) = %v, want core.ErrNotFound", err)
	}

	if err := st1.SetBaseline(ctx, "persistence:b", `{"/etc/rc.local":"hash-b"}`); err != nil {
		t.Fatalf("SetBaseline b: %v", err)
	}
	if err := st1.SetBaseline(ctx, "persistence:a", `{"/etc/crontab":"hash-a"}`); err != nil {
		t.Fatalf("SetBaseline a: %v", err)
	}
	if err := st1.SetBaseline(ctx, "other:c", `{"k":"v"}`); err != nil {
		t.Fatalf("SetBaseline c: %v", err)
	}

	// Verify 0700 parent directory and 0600 file permissions.
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("baseline dir perm = %o, want 0700", perm)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("baselines.json perm = %o, want 0600", perm)
	}

	// Verify SetOnSelfWrite recorded both target path and temp file writes.
	swMu.Lock()
	sawTarget := false
	sawTemp := false
	for _, p := range selfWrites {
		if p == path {
			sawTarget = true
		} else if filepath.Dir(p) == dir {
			sawTemp = true
		}
	}
	swMu.Unlock()
	if !sawTarget || !sawTemp {
		t.Fatalf("expected SetOnSelfWrite invoked for both target and temp paths, got %v", selfWrites)
	}

	// Simulate restart: load fresh FileBaselineStore from disk.
	st2 := NewFileBaselineStore(path)
	gotA, err := st2.GetBaseline(ctx, "persistence:a")
	if err != nil || gotA.ValueJSON != `{"/etc/crontab":"hash-a"}` {
		t.Fatalf("reloaded persistence:a = (%+v, %v)", gotA, err)
	}
	// Mutating returned pointer must not mutate store state.
	gotA.ValueJSON = "tampered"
	gotA2, _ := st2.GetBaseline(ctx, "persistence:a")
	if gotA2.ValueJSON != `{"/etc/crontab":"hash-a"}` {
		t.Fatalf("GetBaseline did not return defensive copy: %q", gotA2.ValueJSON)
	}

	// ListBaselines must filter by prefix and return keys sorted ascending.
	list, err := st2.ListBaselines(ctx, "persistence:")
	if err != nil {
		t.Fatalf("ListBaselines: %v", err)
	}
	if len(list) != 2 || list[0].Key != "persistence:a" || list[1].Key != "persistence:b" {
		t.Fatalf("ListBaselines(persistence:) = %+v, want [persistence:a persistence:b]", list)
	}
	all, err := st2.ListBaselines(ctx, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("ListBaselines('') = (%d, %v), want 3", len(all), err)
	}

	// DeleteBaseline persists across reload.
	if err := st2.DeleteBaseline(ctx, "persistence:b"); err != nil {
		t.Fatalf("DeleteBaseline: %v", err)
	}
	st3 := NewFileBaselineStore(path)
	if _, err := st3.GetBaseline(ctx, "persistence:b"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected deleted baseline absent after reload, got %v", err)
	}
}

func TestFileBaselineStoreCorruptDiskAndConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "baselines.json")
	if err := os.WriteFile(path, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}

	st := NewFileBaselineStore(path)
	if list, err := st.ListBaselines(ctx, ""); err != nil || len(list) != 0 {
		t.Fatalf("expected fresh empty store on corrupt disk file, got (%+v, %v)", list, err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("k-%d", idx)
			if err := st.SetBaseline(ctx, key, fmt.Sprintf(`{"i":%d}`, idx)); err != nil {
				t.Errorf("SetBaseline(%s): %v", key, err)
			}
			_, _ = st.GetBaseline(ctx, key)
			_, _ = st.ListBaselines(ctx, "k-")
		}(i)
	}
	wg.Wait()

	reloaded := NewFileBaselineStore(path)
	all, err := reloaded.ListBaselines(ctx, "k-")
	if err != nil || len(all) != 8 {
		t.Fatalf("expected 8 persisted concurrent baselines, got (%d, %v)", len(all), err)
	}
}
