package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditPostDeployDirsWebDirsDepthAndFileCap(t *testing.T) {
	// 1. Depth cap: files at depth <= 4 are audited; files deeper than 4 are skipped.
	depthRoot := t.TempDir()

	// depth 0 (root/root.conf)
	if err := os.WriteFile(filepath.Join(depthRoot, "depth0.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// depth 4 (root/d1/d2/d3/d4/depth4.conf)
	dirDepth4 := filepath.Join(depthRoot, "d1", "d2", "d3", "d4")
	if err := os.MkdirAll(dirDepth4, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirDepth4, "depth4.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// depth 5 (root/d1/d2/d3/d4/d5/depth5.conf) — MUST be skipped.
	dirDepth5 := filepath.Join(dirDepth4, "d5")
	if err := os.MkdirAll(dirDepth5, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirDepth5, "depth5.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findings := AuditPostDeployDirs(nil, []string{depthRoot})
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		seen[filepath.Base(f.File)] = true
	}
	if !seen["depth0.conf"] {
		t.Errorf("expected depth0.conf to be audited, got %+v", findings)
	}
	if !seen["depth4.conf"] {
		t.Errorf("expected depth4.conf (depth 4) to be audited, got %+v", findings)
	}
	if seen["depth5.conf"] {
		t.Errorf("expected depth5.conf (depth 5) to be skipped, got %+v", findings)
	}

	// 2. Per-root file cap: 300 files in root1 must cap at 256 audited files,
	// while root2 still gets audited independently.
	root1 := t.TempDir()
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("site-%03d.conf", i)
		if err := os.WriteFile(filepath.Join(root1, name), []byte("autoindex on;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(root2, "second-root.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	capFindings := AuditPostDeployDirs(nil, []string{root1, root2})
	root1Count := 0
	root2Count := 0
	for _, f := range capFindings {
		if filepath.Dir(f.File) == root1 {
			root1Count++
		} else if filepath.Dir(f.File) == root2 {
			root2Count++
		}
	}
	if root1Count != 256 {
		t.Fatalf("root1 audited findings = %d, want exact cap 256", root1Count)
	}
	if root2Count != 1 {
		t.Fatalf("root2 audited findings = %d, want 1 (cap must be per root)", root2Count)
	}
}
