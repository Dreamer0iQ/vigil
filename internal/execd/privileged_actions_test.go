package execd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestPrivilegedRegistryActionsAndUndo(t *testing.T) {
	dataDir := t.TempDir()
	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})
	guard.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		return target, "nginx:alpine", "deadbeef1234", nil
	})
	journal := policy.NewJournal(dataDir, nil, 5)
	journal.SetUseSystemdRun(false)
	defer journal.Close()

	var cmds [][]string
	var signals [][2]int

	reg := NewPrivilegedRegistry(PrivilegedDeps{
		NodeID:  "node-1",
		DataDir: dataDir,
		Guard:   guard,
		Journal: journal,
		LookPath: func(bin string) (string, error) {
			switch bin {
			case "ufw", "apt-get":
				return "/usr/sbin/" + bin, nil
			default:
				return "", errors.New("not found")
			}
		},
		RunCmd: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
			row := append([]string{name}, args...)
			cmds = append(cmds, row)
			return []byte("ok"), nil
		},
		SignalPID: func(pid int, sig int) error {
			signals = append(signals, [2]int{pid, sig})
			return nil
		},
	})

	ctx := context.Background()

	// 1. firewall_action block_ip + undo_action rollback
	res := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-1",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"198.51.100.42"}`,
	}, true)
	if res.IsError {
		t.Fatalf("firewall_action failed: %s", res.Content)
	}
	var fwOut struct {
		ActionID string `json:"action_id"`
		Backend  string `json:"backend"`
	}
	if err := json.Unmarshal([]byte(res.Content), &fwOut); err != nil {
		t.Fatalf("unmarshal firewall result: %v", err)
	}
	if fwOut.Backend != "ufw" || fwOut.ActionID == "" {
		t.Fatalf("unexpected firewall result: %+v", fwOut)
	}

	undoRes := reg.Execute(ctx, core.ToolCall{
		ID:        "undo-1",
		Name:      "undo_action",
		Arguments: `{"action_id":"` + fwOut.ActionID + `"}`,
	}, true)
	if undoRes.IsError {
		t.Fatalf("undo_action failed: %s", undoRes.Content)
	}
	if len(cmds) < 2 || cmds[1][0] != "ufw" || cmds[1][1] != "delete" {
		t.Fatalf("expected ufw delete revert, got cmds=%v", cmds)
	}

	// 2. systemd_action restart
	sysRes := reg.Execute(ctx, core.ToolCall{
		ID:        "sys-1",
		Name:      "systemd_action",
		Arguments: `{"op":"restart","unit":"nginx.service"}`,
	}, true)
	if sysRes.IsError {
		t.Fatalf("systemd_action failed: %s", sysRes.Content)
	}

	// 3. docker_action invalid container rejected, valid accepted
	if badDocker := reg.Execute(ctx, core.ToolCall{
		Name:      "docker_action",
		Arguments: `{"op":"restart","container":"--privileged"}`,
	}, true); !badDocker.IsError {
		t.Fatal("expected invalid docker container name to be rejected")
	}
	if okDocker := reg.Execute(ctx, core.ToolCall{
		Name:      "docker_action",
		Arguments: `{"op":"restart","container":"web_app_1"}`,
	}, true); okDocker.IsError {
		t.Fatalf("valid docker_action failed: %s", okDocker.Content)
	}

	// 4. freeze_process & kill_process
	if frz := reg.Execute(ctx, core.ToolCall{
		Name:      "freeze_process",
		Arguments: `{"pid":42424}`,
	}, true); frz.IsError {
		t.Fatalf("freeze_process failed: %s", frz.Content)
	}
	if kill := reg.Execute(ctx, core.ToolCall{
		Name:      "kill_process",
		Arguments: `{"pid":42425}`,
	}, true); kill.IsError {
		t.Fatalf("kill_process failed: %s", kill.Content)
	}
	if len(signals) != 2 || signals[0][1] != sigStopNum || signals[1][1] != sigKillNum {
		t.Fatalf("unexpected signals: %v", signals)
	}

	// 5. patch_package uses "--" separator and rejects kernel packages
	if pkgRes := reg.Execute(ctx, core.ToolCall{
		Name:      "patch_package",
		Arguments: `{"package":"openssl"}`,
	}, true); pkgRes.IsError {
		t.Fatalf("patch_package failed: %s", pkgRes.Content)
	}
	lastCmd := cmds[len(cmds)-1]
	if lastCmd[0] != "apt-get" || lastCmd[len(lastCmd)-2] != "--" || lastCmd[len(lastCmd)-1] != "openssl" {
		t.Fatalf("expected apt-get ... -- openssl, got %v", lastCmd)
	}

	// 6. save_evidence default allowlist rejects paths outside forensic prefixes & secret files
	for _, bad := range []string{"/etc/passwd", "/root/notes.txt", "/var/lib/vigil/keys/node.key", "/etc/shadow", "/etc/vigil/vigil.env", "/tmp/app.env", "/var/log/server.key"} {
		if secRes := reg.Execute(ctx, core.ToolCall{
			Name:      "save_evidence",
			Arguments: `{"path":"` + bad + `"}`,
		}, true); !secRes.IsError {
			t.Fatalf("save_evidence should reject path %q", bad)
		}
	}

	// 7. clean_cache rejects traversal & non-allowlisted paths
	for _, badPath := range []string{"/etc", "/root/.cache/../.ssh", "/var/lib/postgresql", "/tmp/data"} {
		if ccRes := reg.Execute(ctx, core.ToolCall{
			Name:      "clean_cache",
			Arguments: `{"op":"pkg_cache_clean","target":"` + badPath + `"}`,
		}, true); !ccRes.IsError {
			t.Fatalf("clean_cache should reject path %q", badPath)
		}
	}

	// 8. read-only mode fails closed
	if roRes := reg.Execute(ctx, core.ToolCall{
		Name:      "systemd_action",
		Arguments: `{"op":"restart","unit":"nginx.service"}`,
	}, false); !roRes.IsError || !strings.Contains(roRes.Content, "read-only mode") {
		t.Fatalf("expected read-only mode denial, got %+v", roRes)
	}
}

func TestSaveEvidenceForensicAllowlistSymlinkAndRedaction(t *testing.T) {
	baseTmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	allowedDir := filepath.Join(baseTmp, "allowed-logs")
	outsideDir := filepath.Join(baseTmp, "outside-etc")
	dataDir := filepath.Join(baseTmp, "data")
	for _, d := range []string{allowedDir, outsideDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Write a benign file containing a secret token to verify redaction before writing to disk.
	benignPath := filepath.Join(allowedDir, "app.log")
	if err := os.WriteFile(benignPath, []byte("alert Authorization: Bearer secret_evidence_tok_9876543210\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write an outside secret file (simulating /etc/shadow & arbitrary root file).
	outsideShadow := filepath.Join(outsideDir, "shadow")
	outsideData := filepath.Join(outsideDir, "rootfile.txt")
	if err := os.WriteFile(outsideShadow, []byte("root:$6$hash:0:0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideData, []byte("arbitrary root secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Parent-directory symlink escape: <allowed>/escape -> <outsideDir>
	parentLink := filepath.Join(allowedDir, "escape")
	if err := os.Symlink(outsideDir, parentLink); err != nil {
		t.Fatal(err)
	}
	// Leaf symlink escape: <allowed>/leaf.log -> <outsideDir>/rootfile.txt
	leafLink := filepath.Join(allowedDir, "leaf.log")
	if err := os.Symlink(outsideData, leafLink); err != nil {
		t.Fatal(err)
	}
	// Secret file inside allowed directory.
	envFile := filepath.Join(allowedDir, ".env")
	if err := os.WriteFile(envFile, []byte("DB_PASS=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	guard := policy.NewGuard(config.DefaultConfig())
	reg := NewPrivilegedRegistry(PrivilegedDeps{
		NodeID:                  "node-ev",
		DataDir:                 dataDir,
		Guard:                   guard,
		EvidenceAllowedPrefixes: []string{allowedDir + "/"},
	})
	ctx := context.Background()

	// 1. Benign file succeeds AND persisted evidence file has secrets redacted.
	okRes := reg.Execute(ctx, core.ToolCall{
		Name:      "save_evidence",
		Arguments: `{"path":"` + benignPath + `"}`,
	}, true)
	if okRes.IsError {
		t.Fatalf("expected benign evidence save to succeed, got: %s", okRes.Content)
	}
	var saved struct {
		Saved string `json:"saved"`
	}
	if err := json.Unmarshal([]byte(okRes.Content), &saved); err != nil || saved.Saved == "" {
		t.Fatalf("unexpected save_evidence payload: %s", okRes.Content)
	}
	onDisk, err := os.ReadFile(saved.Saved)
	if err != nil {
		t.Fatalf("read saved evidence: %v", err)
	}
	if strings.Contains(string(onDisk), "secret_evidence_tok_9876543210") {
		t.Fatalf("saved evidence on disk was NOT redacted: %s", string(onDisk))
	}

	// 2. Parent-directory symlink escape (both shadow and non-secret rootfile) MUST be rejected.
	for _, escapePath := range []string{
		filepath.Join(parentLink, "shadow"),
		filepath.Join(parentLink, "rootfile.txt"),
		leafLink,
		outsideData,
		envFile,
	} {
		res := reg.Execute(ctx, core.ToolCall{
			Name:      "save_evidence",
			Arguments: `{"path":"` + escapePath + `"}`,
		}, true)
		if !res.IsError {
			t.Fatalf("save_evidence MUST reject %q, got success: %s", escapePath, res.Content)
		}
	}
}

func TestCleanCacheParentAndLeafSymlinkRejection(t *testing.T) {
	baseTmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	fakeRoot := filepath.Join(baseTmp, "rootfs")
	outsideDir := filepath.Join(baseTmp, "protected-outside")
	if err := os.MkdirAll(filepath.Join(outsideDir, "pip"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outsideDir, ".cache", "pip"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Protected canary files outside the cache boundary that must NEVER be deleted.
	preciousParent := filepath.Join(outsideDir, "pip", "precious.txt")
	preciousAncestor := filepath.Join(outsideDir, ".cache", "pip", "precious_anc.txt")
	preciousLeaf := filepath.Join(outsideDir, "precious_leaf.txt")
	for _, f := range []string{preciousParent, preciousAncestor, preciousLeaf} {
		if err := os.WriteFile(f, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Valid real cache dir: /home/alice/.cache/pip
	alicePip := filepath.Join(fakeRoot, "home", "alice", ".cache", "pip")
	if err := os.MkdirAll(alicePip, 0o700); err != nil {
		t.Fatal(err)
	}
	staleWheel := filepath.Join(alicePip, "old.whl")
	if err := os.WriteFile(staleWheel, []byte("cache"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Parent-directory symlink: /home/bob/.cache -> outsideDir
	bobHome := filepath.Join(fakeRoot, "home", "bob")
	if err := os.MkdirAll(bobHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(bobHome, ".cache")); err != nil {
		t.Fatal(err)
	}

	// 3. Ancestor symlink: /home/dave -> outsideDir
	if err := os.Symlink(outsideDir, filepath.Join(fakeRoot, "home", "dave")); err != nil {
		t.Fatal(err)
	}

	// 4. Leaf symlink: /home/carol/.cache/pip -> outsideDir
	carolCache := filepath.Join(fakeRoot, "home", "carol", ".cache")
	if err := os.MkdirAll(carolCache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(carolCache, "pip")); err != nil {
		t.Fatal(err)
	}

	guard := policy.NewGuard(config.DefaultConfig())
	reg := NewPrivilegedRegistry(PrivilegedDeps{
		NodeID:      "node-cache",
		Guard:       guard,
		CacheFSRoot: fakeRoot,
	})
	ctx := context.Background()

	// Valid real cache cleans stale entries.
	okRes := reg.Execute(ctx, core.ToolCall{
		Name:      "clean_cache",
		Arguments: `{"op":"pkg_cache_clean","target":"/home/alice/.cache/pip"}`,
	}, true)
	if okRes.IsError {
		t.Fatalf("expected valid pkg_cache_clean to succeed, got: %s", okRes.Content)
	}
	if _, err := os.Stat(staleWheel); !os.IsNotExist(err) {
		t.Fatalf("expected stale wheel to be removed, stat err=%v", err)
	}

	// Parent, ancestor, and leaf symlink escapes MUST all be rejected without deleting outside files.
	for _, target := range []string{
		"/home/bob/.cache/pip",
		"/home/dave/.cache/pip",
		"/home/carol/.cache/pip",
	} {
		res := reg.Execute(ctx, core.ToolCall{
			Name:      "clean_cache",
			Arguments: `{"op":"pkg_cache_clean","target":"` + target + `"}`,
		}, true)
		if !res.IsError {
			t.Fatalf("clean_cache MUST reject symlinked target %q, got success: %s", target, res.Content)
		}
	}
	for _, keep := range []string{preciousParent, preciousAncestor, preciousLeaf} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("protected file %q was deleted or missing: %v", keep, err)
		}
	}
}
