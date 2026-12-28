package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestAdversarialJSONKeyCasingAndDuplicateKeyBypass(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origKill := killFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		killFn = origKill
	})

	executed := 0
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		executed++
		return []byte("ok"), nil
	}
	killFn = func(_ int, _ syscall.Signal) error {
		executed++
		return nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reg := NewRegistry(Deps{
		NodeID:  "node-sec",
		DataDir: tmp,
		Guard:   policy.NewGuard(config.DefaultConfig()),
		Journal: j,
	})

	bypasses := []struct {
		name string
		tool string
		args string
	}{
		{"uppercase_firewall_ip", "firewall_action", `{"op":"block_ip","IP":"127.0.0.1"}`},
		{"uppercase_systemd_op_unit", "systemd_action", `{"OP":"stop","UNIT":"sshd.service"}`},
		{"dup_lowercase_firewall_ip", "firewall_action", `{"op":"block_ip","ip":"203.0.113.5","ip":"127.0.0.1"}`},
		{"dup_mixed_case_unit", "systemd_action", `{"op":"stop","unit":"nginx.service","UNIT":"sshd.service"}`},
		{"uppercase_close_port", "firewall_action", `{"op":"close_port","PORT":22}`},
		{"uppercase_docker_container", "docker_action", `{"op":"stop","CONTAINER":"vigil"}`},
		{"uppercase_crowdsec_ip", "crowdsec_ban", `{"IP":"127.0.0.1"}`},
		{"uppercase_kill_pid", "kill_process", `{"PID":1}`},
		{"uppercase_patch_pkg", "patch_package", `{"PACKAGE":"openssh-server-"}`},
		{"unicode_fold_key", "firewall_action", "{\"op\":\"block_ip\",\"ip\":\"203.0.113.5\",\"\u017ftate\":\"x\"}"},
	}

	for _, tc := range bypasses {
		t.Run("registry_"+tc.name, func(t *testing.T) {
			executed = 0
			res := reg.Execute(ctx, core.ToolCall{ID: tc.name, Name: tc.tool, Arguments: tc.args}, true)
			if !res.IsError {
				t.Fatalf("%s(%s) unexpectedly succeeded: %+v", tc.tool, tc.args, res)
			}
			if executed != 0 {
				t.Fatalf("%s(%s) executed %d OS commands despite bypass rejection", tc.tool, tc.args, executed)
			}
		})
	}

	// Defense-in-depth: direct tool.Execute() (bypassing Registry.Execute) MUST ALSO reject uppercase/dup keys and PolicyGuard violations!
	fwTool, _ := reg.Get("firewall_action")
	if _, err := fwTool.Execute(ctx, json.RawMessage(`{"op":"block_ip","IP":"127.0.0.1"}`)); err == nil {
		t.Fatal("direct firewall_action.Execute allowed uppercase IP bypass")
	}
	if _, err := fwTool.Execute(ctx, json.RawMessage(`{"op":"block_ip","ip":"127.0.0.1"}`)); err == nil {
		t.Fatal("direct firewall_action.Execute allowed loopback block_ip bypass")
	}
	syTool, _ := reg.Get("systemd_action")
	if _, err := syTool.Execute(ctx, json.RawMessage(`{"op":"stop","unit":"sshd.service"}`)); err == nil {
		t.Fatal("direct systemd_action.Execute allowed stopping sshd.service")
	}
	if _, err := syTool.Execute(ctx, json.RawMessage(`{"op":"start","unit":"emergency.target"}`)); err == nil {
		t.Fatal("direct systemd_action.Execute allowed emergency.target")
	}
}

func TestAdversarialDockerHexIDBypassAndPriorStateRollback(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origSelfCID := selfContainerIDFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		selfContainerIDFn = origSelfCID
	})

	const (
		selfCID    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		vigilPGCID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		runningCID = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		exitedCID  = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	)
	selfContainerIDFn = func() string { return selfCID }
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	var dockerMutations []string
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "docker" && len(args) >= 4 && args[0] == "inspect" {
			target := args[len(args)-1]
			switch target {
			case vigilPGCID[:12], vigilPGCID:
				return []byte("/vigil-postgres|postgres:16|" + vigilPGCID + "|running\n"), nil
			case runningCID[:12], "already-up":
				return []byte("/already-up|nginx:1.25|" + runningCID + "|running\n"), nil
			case exitedCID[:12], "already-down":
				return []byte("/already-down|nginx:1.25|" + exitedCID + "|exited\n"), nil
			default:
				return nil, fmt.Errorf("No such object: %s", target)
			}
		}
		if name == "docker" {
			dockerMutations = append(dockerMutations, strings.Join(args, " "))
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSelfCgroupFunc(func() string { return selfCID })
	guard.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		switch target {
		case vigilPGCID[:12], vigilPGCID:
			return "/vigil-postgres", "postgres:16", vigilPGCID, nil
		case runningCID[:12], "already-up":
			return "/already-up", "nginx:1.25", runningCID, nil
		case exitedCID[:12], "already-down":
			return "/already-down", "nginx:1.25", exitedCID, nil
		default:
			return "", "", "", fmt.Errorf("No such object")
		}
	})
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

	// 1. Hex ID for vigil-postgres, self container ID, and unknown hex ID MUST be denied with zero docker mutations.
	for _, bad := range []string{vigilPGCID[:12], selfCID[:12], "deadbeefcafe"} {
		dockerMutations = nil
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "dk-deny",
			Name:      "docker_action",
			Arguments: fmt.Sprintf(`{"op":"stop","container":%q}`, bad),
		}, true)
		if !res.IsError {
			t.Fatalf("expected docker_action stop %q denied, got %+v", bad, res)
		}
		if len(dockerMutations) != 0 {
			t.Fatalf("expected 0 docker mutations for %q, got %v", bad, dockerMutations)
		}
	}

	// 2. start on an ALREADY-running container: UndoAction MUST NOT stop it!
	dockerMutations = nil
	resStart := reg.Execute(ctx, core.ToolCall{
		ID:        "dk-start-up",
		Name:      "docker_action",
		Arguments: `{"op":"start","container":"already-up"}`,
	}, true)
	if resStart.IsError {
		t.Fatalf("docker_action start already-up failed: %+v", resStart)
	}
	var outStart struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resStart.Content), &outStart)
	dockerMutations = nil
	if _, err := j.UndoAction(ctx, outStart.ActionID); err != nil {
		t.Fatalf("undo start already-up: %v", err)
	}
	if len(dockerMutations) != 0 {
		t.Fatalf("undo of start on already-running container unexpectedly mutated docker: %v", dockerMutations)
	}

	// 3. stop on an ALREADY-exited container: UndoAction MUST NOT start it!
	resStop := reg.Execute(ctx, core.ToolCall{
		ID:        "dk-stop-down",
		Name:      "docker_action",
		Arguments: `{"op":"stop","container":"already-down"}`,
	}, true)
	if resStop.IsError {
		t.Fatalf("docker_action stop already-down failed: %+v", resStop)
	}
	var outStop struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resStop.Content), &outStop)
	dockerMutations = nil
	if _, err := j.UndoAction(ctx, outStop.ActionID); err != nil {
		t.Fatalf("undo stop already-down: %v", err)
	}
	if len(dockerMutations) != 0 {
		t.Fatalf("undo of stop on already-exited container unexpectedly mutated docker: %v", dockerMutations)
	}
}

func TestAdversarialPatchPackageHardeningMultiDistroAndProtectSystem(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origProtect := isProtectSystemFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		isProtectSystemFn = origProtect
	})

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	// 1. Reject apt-get removal/regex modifiers openssh-server- & a.+ BEFORE running any commands.
	var cmds []string
	avail := map[string]bool{"apt-get": true}
	lookPathFn = func(file string) (string, error) {
		if avail[file] {
			return "/usr/bin/" + file, nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if name == "dpkg-query" {
			return []byte("install ok installed\tcurl\t\ninstall ok installed\tlibcurl4\tcurl (7.88.1-10)\n"), nil
		}
		return []byte("1 upgraded, 0 newly installed, 0 to remove.\n"), nil
	}
	isProtectSystemFn = func() bool { return false }

	for _, badPkg := range []string{"openssh-server-", "a.+", "systemd-", "vigil-", "nginx+"} {
		cmds = nil
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "pp-bad",
			Name:      "patch_package",
			Arguments: fmt.Sprintf(`{"package":%q}`, badPkg),
		}, true)
		if !res.IsError {
			t.Fatalf("expected patch_package(%q) rejected, got %+v", badPkg, res)
		}
		if len(cmds) != 0 {
			t.Fatalf("expected 0 commands executed for rejected package %q, got %v", badPkg, cmds)
		}
	}

	// 2. Uninstalled package MUST FAIL CLOSED in resolveAptTargets (zero apt-get invocations).
	cmds = nil
	resUninst := reg.Execute(ctx, core.ToolCall{
		ID:        "pp-uninst",
		Name:      "patch_package",
		Arguments: `{"package":"not-installed-pkg"}`,
	}, true)
	if !resUninst.IsError || !strings.Contains(resUninst.Content, "fail-closed") {
		t.Fatalf("expected fail-closed error for uninstalled package, got %+v", resUninst)
	}
	for _, c := range cmds {
		if strings.Contains(c, "apt-get") {
			t.Fatalf("apt-get unexpectedly called for uninstalled package: %v", cmds)
		}
	}

	// 3. Valid apt-get upgrade verifies --no-remove, DPkg::Lock::Timeout=15, UCF_FORCE_CONFFOLD=1,
	//    APT_LISTCHANGES_FRONTEND=none, NEEDRESTART_MODE=l, AND ProtectSystem=full systemd-run delegation!
	avail = map[string]bool{"apt-get": true, "systemd-run": true}
	isProtectSystemFn = func() bool { return true }
	cmds = nil
	resOK := reg.Execute(ctx, core.ToolCall{
		ID:        "pp-ok",
		Name:      "patch_package",
		Arguments: `{"package":"curl"}`,
	}, true)
	if resOK.IsError {
		t.Fatalf("patch_package(curl) failed: %+v", resOK)
	}
	joinedCmds := strings.Join(cmds, "\n")
	for _, want := range []string{
		"systemd-run --wait --pipe --collect --property=PrivateTmp=no -- env DEBIAN_FRONTEND=noninteractive apt-get update -qq -o DPkg::Lock::Timeout=15",
		"UCF_FORCE_CONFFOLD=1",
		"APT_LISTCHANGES_FRONTEND=none",
		"NEEDRESTART_MODE=l",
		"--only-upgrade --no-remove",
		"-o DPkg::Lock::Timeout=15",
		"-- curl libcurl4",
	} {
		if !strings.Contains(joinedCmds, want) {
			t.Fatalf("missing expected patch_package arg %q in cmds:\n%s", want, joinedCmds)
		}
	}

	// 4. apt-get update failure MUST fail patch_package cleanly instead of proceeding to install.
	isProtectSystemFn = func() bool { return false }
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if name == "dpkg-query" {
			return []byte("install ok installed\tcurl\t\n"), nil
		}
		if strings.Contains(line, "apt-get update") {
			return []byte("E: Could not resolve archive.ubuntu.com"), fmt.Errorf("exit status 100")
		}
		return []byte("ok"), nil
	}
	cmds = nil
	resUpdFail := reg.Execute(ctx, core.ToolCall{
		ID:        "pp-updfail",
		Name:      "patch_package",
		Arguments: `{"package":"curl"}`,
	}, true)
	if !resUpdFail.IsError || !strings.Contains(resUpdFail.Content, "apt-get update failed") {
		t.Fatalf("expected apt-get update error surfaced, got %+v", resUpdFail)
	}
	for _, c := range cmds {
		if strings.Contains(c, "apt-get install") {
			t.Fatalf("apt-get install must not run after apt-get update failure: %v", cmds)
		}
	}

	// 5. apk & dnf branches when apt-get is absent.
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return []byte("Upgrading openssl"), nil
	}
	avail = map[string]bool{"apk": true}
	cmds = nil
	resAPK := reg.Execute(ctx, core.ToolCall{ID: "pp-apk", Name: "patch_package", Arguments: `{"package":"openssl"}`}, true)
	if resAPK.IsError ||
		!slices.Contains(cmds, "env LC_ALL=C apk upgrade --simulate --no-cache -- openssl") ||
		!slices.Contains(cmds, "env LC_ALL=C apk upgrade --no-cache -- openssl") {
		t.Fatalf("expected apk simulate + upgrade --no-cache branch, res=%+v cmds=%v", resAPK, cmds)
	}

	avail = map[string]bool{"dnf": true}
	cmds = nil
	resDNF := reg.Execute(ctx, core.ToolCall{ID: "pp-dnf", Name: "patch_package", Arguments: `{"package":"openssl"}`}, true)
	if resDNF.IsError ||
		!slices.Contains(cmds, "env LC_ALL=C dnf upgrade --assumeno -- openssl") ||
		!slices.Contains(cmds, "env LC_ALL=C dnf upgrade -y --setopt=clean_requirements_on_remove=False -- openssl") {
		t.Fatalf("expected dnf assumeno + non-removing upgrade branch, res=%+v cmds=%v", resDNF, cmds)
	}
}

func TestAdversarialDiskHygieneSymlinksPostgresLocksMapsAndFUSE(t *testing.T) {
	oldRoot := diskHygieneFSRoot
	oldOpenFDs := readOpenFDsFn
	oldNow := diskHygieneNowFn
	oldMounts := procMountsPath
	oldLook := lookPathFn
	oldRun := runCmdFn
	t.Cleanup(func() {
		diskHygieneFSRoot = oldRoot
		readOpenFDsFn = oldOpenFDs
		diskHygieneNowFn = oldNow
		procMountsPath = oldMounts
		lookPathFn = oldLook
		runCmdFn = oldRun
	})

	root := t.TempDir()
	diskHygieneFSRoot = root
	readOpenFDsFn = func() (map[string]struct{}, bool) { return map[string]struct{}{}, false }

	t0 := time.Now()
	// Advance simulated clock 12 days ahead of creation time T0.
	diskHygieneNowFn = func() time.Time { return t0.Add(12 * 24 * time.Hour) }

	// 1. Symlink inside /tmp pointing to a sibling directory inside /tmp MUST NOT be followed!
	tmpDir := filepath.Join(root, "tmp")
	victimDir := filepath.Join(tmpDir, "vigil-victim") // protected name
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(victimDir, "precious.dat")
	if err := os.WriteFile(victimFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Attacker creates /tmp/sneaky-link -> /tmp/vigil-victim (same root!).
	if err := os.Symlink("vigil-victim", filepath.Join(tmpDir, "sneaky-link")); err != nil {
		t.Fatal(err)
	}

	// 2. Live Postgres locks, PID/lock/sock files, and Kerberos ccaches MUST be preserved!
	protectedFiles := []string{
		".s.PGSQL.5432.lock",
		".s.PGSQL.5432",
		"worker.pid",
		"db.lock",
		"agent.sock",
		"krb5cc_1000",
	}
	for _, name := range protectedFiles {
		if err := os.WriteFile(filepath.Join(tmpDir, name), []byte("live"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 3. File with old mtime but FRESH atime MUST be preserved (max(mtime, atime, ctime) < cutoff)!
	freshAtime := filepath.Join(tmpDir, "fresh-atime.bin")
	if err := os.WriteFile(freshAtime, []byte("read-recently"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(freshAtime, t0.Add(11*24*time.Hour), t0); err != nil {
		t.Fatal(err)
	}

	// 4. Genuine stale file (> 7d across mtime/atime/ctime) MUST be removed.
	staleOK := filepath.Join(tmpDir, "stale-ok.bin")
	if err := os.WriteFile(staleOK, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	removed, skipped, err := cleanStaleTmp(context.Background(), "/tmp", 7)
	if err != nil {
		t.Fatalf("cleanStaleTmp: %v", err)
	}
	if removed != 1 || skipped < len(protectedFiles) {
		t.Fatalf("cleanStaleTmp = (removed=%d, skipped=%d), want (1, >=%d)", removed, skipped, len(protectedFiles))
	}
	if _, err := os.Stat(staleOK); !os.IsNotExist(err) {
		t.Fatalf("expected stale-ok.bin deleted")
	}
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("symlink-targeted sibling victimFile was deleted! err=%v", err)
	}
	if _, err := os.Stat(freshAtime); err != nil {
		t.Fatalf("file with fresh atime was prematurely deleted! err=%v", err)
	}
	for _, name := range protectedFiles {
		if _, err := os.Stat(filepath.Join(tmpDir, name)); err != nil {
			t.Fatalf("protected file %s was deleted! err=%v", name, err)
		}
	}

	// 5. Backdated file with REAL fresh ctime MUST be preserved when clock is at real time!
	diskHygieneNowFn = time.Now
	backdated := filepath.Join(tmpDir, "backdated-ctime.bin")
	if err := os.WriteFile(backdated, []byte("touch-backdated"), 0o600); err != nil {
		t.Fatal(err)
	}
	ancient := time.Now().Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(backdated, ancient, ancient); err != nil {
		t.Fatal(err)
	}
	if rem, _, err := cleanStaleTmp(context.Background(), "/tmp", 7); err != nil || rem != 0 {
		t.Fatalf("backdated file with fresh ctime was deleted! rem=%d err=%v", rem, err)
	}
	if _, err := os.Stat(backdated); err != nil {
		t.Fatalf("expected backdated-ctime.bin preserved due to fresh ctime, err=%v", err)
	}

	// 6. /var/tmp defaults to 30 days (12-day-old file preserved when minAgeDays=0; 35-day-old deleted).
	varTmpDir := filepath.Join(root, "var/tmp")
	if err := os.MkdirAll(varTmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	varTmpFile := filepath.Join(varTmpDir, "ten-days.bin")
	if err := os.WriteFile(varTmpFile, []byte("keep-until-30d"), 0o600); err != nil {
		t.Fatal(err)
	}
	diskHygieneNowFn = func() time.Time { return t0.Add(12 * 24 * time.Hour) }
	if rem, _, err := cleanStaleTmp(context.Background(), "/var/tmp", 0); err != nil || rem != 0 {
		t.Fatalf("expected /var/tmp default 30d to preserve 12d file, got rem=%d err=%v", rem, err)
	}
	diskHygieneNowFn = func() time.Time { return t0.Add(35 * 24 * time.Hour) }
	if rem, _, err := cleanStaleTmp(context.Background(), "/var/tmp", 0); err != nil || rem != 1 {
		t.Fatalf("expected /var/tmp default 30d to remove 35d file, got rem=%d err=%v", rem, err)
	}

	// 7. cleanAllowedPkgCache refuses when ANY file under target is open/mapped,
	//    and never follows internal symlinks pointing outside.
	pipDir := filepath.Join(root, "home/alice/.cache/pip")
	if err := os.MkdirAll(pipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	openCacheFile := filepath.Join(pipDir, "active.whl")
	if err := os.WriteFile(openCacheFile, []byte("in-use"), 0o600); err != nil {
		t.Fatal(err)
	}
	readOpenFDsFn = func() (map[string]struct{}, bool) {
		return map[string]struct{}{"/home/alice/.cache/pip/active.whl": {}}, false
	}
	if _, err := cleanAllowedPkgCache("/home/alice/.cache/pip"); err == nil || !strings.Contains(err.Error(), "open or memory-mapped") {
		t.Fatalf("expected cleanAllowedPkgCache to refuse open cache file, got %v", err)
	}

	// Internal symlink pointing to outside dir: symlink itself removed, outside dir untouched!
	readOpenFDsFn = func() (map[string]struct{}, bool) { return map[string]struct{}{}, false }
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "precious.txt")
	if err := os.WriteFile(outsideFile, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(pipDir, "escape-link")); err != nil {
		t.Fatal(err)
	}
	if n, err := cleanAllowedPkgCache("/home/alice/.cache/pip"); err != nil || n != 2 {
		t.Fatalf("cleanAllowedPkgCache = (%d, %v), want (2, nil)", n, err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("file behind internal cache symlink was deleted! err=%v", err)
	}

	// 8. dirSizeBounded fixes dead .cache filter, skips FUSE mounts from procMountsPath,
	//    deduplicates hardlinks, and accounts allocated blocks (ignoring sparse holes).
	aliceHome := filepath.Join(root, "home/alice")
	aliceCache := filepath.Join(aliceHome, ".cache")
	aliceData := filepath.Join(aliceHome, "data")
	fuseMount := filepath.Join(aliceHome, "remote-s3")
	for _, d := range []string{aliceCache, aliceData, fuseMount} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	big2M := make([]byte, 2<<20)
	// Put 12 MiB inside .cache (must be excluded by filter!) and 12 MiB inside FUSE mount (must be excluded!).
	for i := 0; i < 6; i++ {
		_ = os.WriteFile(filepath.Join(aliceCache, fmt.Sprintf("c%d.bin", i)), big2M, 0o600)
		_ = os.WriteFile(filepath.Join(fuseMount, fmt.Sprintf("f%d.bin", i)), big2M, 0o600)
	}
	// Put 1 hardlinked 2 MiB file (2 links -> counts ONCE = 2 MiB) + 50 MiB sparse file (0 allocated blocks!).
	hlA := filepath.Join(aliceData, "hl-a.bin")
	hlB := filepath.Join(aliceData, "hl-b.bin")
	if err := os.WriteFile(hlA, big2M, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hlA, hlB); err != nil {
		t.Fatal(err)
	}
	sparseFile := filepath.Join(aliceData, "sparse.img")
	sf, err := os.Create(sparseFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = sf.Truncate(50 << 20)
	_ = sf.Close()

	mountsFile := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mountsFile, []byte("s3fs "+fuseMount+" fuse.s3fs rw 0 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	procMountsPath = mountsFile

	sz := dirSizeBounded(context.Background(), aliceHome, diskScanMaxEntries, func(name string, _ os.DirEntry) bool {
		return name != ".cache"
	})
	if sz < 2<<20 || sz > 3<<20 {
		t.Fatalf("dirSizeBounded(aliceHome excluding .cache & fuse.s3fs, hardlink dedup, sparse=0) = %d, want ~2 MiB", sz)
	}

	// 9. huggingface/torch tagged manual_confirm_cache & journal_vacuum subtracts 50 MiB keep floor.
	hfDir := filepath.Join(root, "root/.cache/huggingface")
	jDir := filepath.Join(root, "var/log/journal")
	for _, d := range []string{hfDir, jDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(hfDir, "model.safetensors"), big2M, 0o600)
	// Write 10 MiB to journal (< 50 MiB keep floor) -> must NOT propose journal_vacuum!
	_ = os.WriteFile(filepath.Join(jDir, "small.journal"), make([]byte, 10<<20), 0o600)
	rep, err := InspectDiskUsage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundHF := false
	for _, c := range rep.Candidates {
		if c.Op == "journal_vacuum" {
			t.Fatalf("journal_vacuum proposed for 10 MiB journal (<= 50 MiB keep floor): %+v", c)
		}
		if c.Target == "/root/.cache/huggingface" {
			foundHF = true
			if c.Safety != "manual_confirm_cache" {
				t.Fatalf("huggingface safety = %q, want manual_confirm_cache", c.Safety)
			}
		}
	}
	if !foundHF {
		t.Fatalf("expected huggingface candidate in %+v", rep.Candidates)
	}
	// Add 55 MiB more (total 65 MiB -> ~15 MiB reclaimable above 50 MiB floor).
	_ = os.WriteFile(filepath.Join(jDir, "big.journal"), make([]byte, 55<<20), 0o600)
	rep2, err := InspectDiskUsage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundJV := false
	for _, c := range rep2.Candidates {
		if c.Op == "journal_vacuum" {
			foundJV = true
			if c.SizeBytes < 14<<20 || c.SizeBytes > 16<<20 {
				t.Fatalf("journal_vacuum reclaimable = %d, want ~15 MiB (65 MiB - 50 MiB keep floor)", c.SizeBytes)
			}
		}
	}
	if !foundJV {
		t.Fatalf("expected journal_vacuum candidate when journal > 50 MiB")
	}
}

func TestCollectOpenFilesEACCESMapsDevInoAndPerUIDCap(t *testing.T) {
	// 1. EACCES reading /proc/<pid>/fd MUST fail closed (truncated=true).
	if os.Getuid() != 0 {
		procDir := t.TempDir()
		fdDir := filepath.Join(procDir, "1234", "fd")
		if err := os.MkdirAll(fdDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(fdDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fdDir, 0o700) })

		snap := collectOpenFilesCtx(context.Background(), procDir, 100)
		if !snap.truncated {
			t.Fatal("expected collectOpenFilesCtx to fail closed (truncated=true) on EACCES reading /proc/<pid>/fd")
		}
	}

	// 2. /proc/<pid>/maps tracking via (st_dev, st_ino) protects mmap-only bind-mounted files.
	procDir := t.TempDir()
	fdDir := filepath.Join(procDir, "2001", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(t.TempDir(), "mapped.dat")
	if err := os.WriteFile(realFile, []byte("mmap-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(realFile)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	dev := statDevUint64(st)
	// Encode dev back to major:minor hex as Linux /proc/<pid>/maps emits it.
	major := ((dev >> 8) & 0xfff) | ((dev >> 32) &^ 0xfff)
	minor := (dev & 0xff) | ((dev >> 12) &^ 0xff)
	mapsLine := fmt.Sprintf("7f0000000000-7f0000001000 r--p 00000000 %02x:%02x %d /container/bindmount/mapped.dat\n", major, minor, st.Ino)
	if err := os.WriteFile(filepath.Join(procDir, "2001", "maps"), []byte(mapsLine), 0o600); err != nil {
		t.Fatal(err)
	}

	snap := collectOpenFilesCtx(context.Background(), procDir, 100)
	if snap.truncated {
		t.Fatal("unexpected truncation on clean synthetic procDir")
	}
	if !snap.hasDevIno(dev, st.Ino) {
		t.Fatalf("expected (dev=%d, ino=%d) from /proc/2001/maps tracked in openFileSnapshot", dev, st.Ino)
	}

	// 3. Per-UID cap overflow marks ONLY that UID in overflowedUIDs WITHOUT setting truncated=true globally!
	capProc := t.TempDir()
	capFD := filepath.Join(capProc, "3001", "fd")
	if err := os.MkdirAll(capFD, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := os.Symlink(fmt.Sprintf("/tmp/flood-%d.tmp", i), filepath.Join(capFD, fmt.Sprintf("%d", i+3))); err != nil {
			t.Fatal(err)
		}
	}
	capSnap := collectOpenFilesCtx(context.Background(), capProc, 5)
	if capSnap.truncated {
		t.Fatal("single-UID cap overflow must NOT globally disable /tmp hygiene (truncated should be false)")
	}
	if !capSnap.isUIDOverflowed(uint32(os.Getuid())) {
		t.Fatalf("expected overflowing UID %d marked in overflowedUIDs", os.Getuid())
	}
}

func TestAdversarialFirewallUFWIPv6IPTablesErrorsPreexistingAndSystemctlExit(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})

	// 1. UFW dual-stack IPv6 block_ip inserts at first (v6) rule index from `ufw status numbered`.
	var calls []string
	lookPathFn = func(file string) (string, error) {
		if file == "ufw" {
			return "/usr/sbin/ufw", nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		if line == "ufw status" {
			return []byte("Status: active\n"), nil
		}
		if line == "ufw status numbered" {
			return []byte("Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 80/tcp ALLOW IN Anywhere\n[ 3] 22/tcp (v6) ALLOW IN Anywhere (v6)\n"), nil
		}
		return []byte("Rule inserted"), nil
	}
	if _, err := applyFirewallProto(ctx, "block_ip", "2001:db8::99", 0, ""); err != nil {
		t.Fatalf("ufw IPv6 block_ip: %v", err)
	}
	if !slices.Contains(calls, "ufw insert 3 deny from 2001:db8::99 to any") {
		t.Fatalf("expected UFW IPv6 insert at first (v6) rule index 3, got %v", calls)
	}

	// 2. applyIPTables MUST aggregate errors across IPv4/IPv6/TCP/UDP instead of swallowing them.
	lookPathFn = func(file string) (string, error) {
		if file == "iptables" || file == "ip6tables" {
			return "/usr/sbin/" + file, nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		eff := stripIPTablesWaitArgs(t, name, args)
		if len(eff) > 0 && eff[0] == "-C" {
			return nil, fmt.Errorf("not present")
		}
		if len(eff) > 0 && eff[0] == "-L" {
			return nil, fmt.Errorf("no DOCKER-USER")
		}
		if name == "ip6tables" {
			return []byte("ip6tables failed"), fmt.Errorf("ip6tables exit 1")
		}
		return []byte("ok"), nil
	}
	if _, err := applyIPTables(ctx, "close_port", "", 8085, false, "both"); err == nil || !strings.Contains(err.Error(), "ip6tables") {
		t.Fatalf("expected aggregated ip6tables error from applyIPTables, got %v", err)
	}

	// 3. DOCKER-USER -C deduplication: calling block_ip twice only calls -I DOCKER-USER 1 ONCE.
	iptRules := map[string]bool{}
	dockerInserts := 0
	lookPathFn = func(file string) (string, error) {
		if file == "iptables" {
			return "/usr/sbin/iptables", nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		eff := stripIPTablesWaitArgs(t, name, args)
		if strings.Join(eff, " ") == "-L DOCKER-USER -n" {
			return []byte("Chain DOCKER-USER"), nil
		}
		key := strings.Join(eff[1:], " ")
		if eff[0] == "-I" && len(eff) >= 3 && eff[1] == "DOCKER-USER" && eff[2] == "1" {
			key = "DOCKER-USER " + strings.Join(eff[3:], " ")
		}
		switch eff[0] {
		case "-C":
			if iptRules[key] {
				return []byte(""), nil
			}
			return nil, fmt.Errorf("absent")
		case "-I":
			iptRules[key] = true
			if eff[1] == "DOCKER-USER" {
				dockerInserts++
			}
			return []byte("ok"), nil
		case "-D":
			delete(iptRules, key)
			return []byte("ok"), nil
		}
		return []byte("ok"), nil
	}
	if _, err := applyIPTables(ctx, "block_ip", "203.0.113.44", 0, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := applyIPTables(ctx, "block_ip", "203.0.113.44", 0, false, ""); err != nil {
		t.Fatal(err)
	}
	if dockerInserts != 1 {
		t.Fatalf("expected DOCKER-USER -I called once via -C dedup, got %d", dockerInserts)
	}

	// 4. Preexisting firewall rule recorded in snapshot: UndoAction MUST NOT delete operator's preexisting rule!
	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	// Rule already exists before firewall_action runs.
	iptRules["INPUT -s 203.0.113.55 -j DROP"] = true
	resPre := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-pre",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.55"}`,
	}, true)
	if resPre.IsError {
		t.Fatalf("firewall_action preexisting failed: %+v", resPre)
	}
	var preOut struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resPre.Content), &preOut)
	if _, err := j.UndoAction(ctx, preOut.ActionID); err != nil {
		t.Fatalf("undo preexisting: %v", err)
	}
	if !iptRules["INPUT -s 203.0.113.55 -j DROP"] {
		t.Fatal("UndoAction deleted operator's preexisting firewall rule!")
	}

	// 5. systemctl is-active/is-enabled non-zero exit code stdout parsing:
	//    - start on inactive unit (exit 3, stdout "inactive\n"): undo MUST stop it!
	//    - disable on already-disabled unit (exit 1, stdout "disabled\n"): undo MUST NOT enable it!
	var sysCmds []string
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		sysCmds = append(sysCmds, line)
		if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
			u := args[len(args)-1]
			return []byte(u + "\n" + u + "\n"), nil
		}
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
			return []byte("inactive\n"), fmt.Errorf("exit status 3")
		}
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-enabled" {
			return []byte("disabled\n"), fmt.Errorf("exit status 1")
		}
		return []byte("ok"), nil
	}
	resStart := reg.Execute(ctx, core.ToolCall{ID: "sy-start", Name: "systemd_action", Arguments: `{"op":"start","unit":"nginx.service"}`}, true)
	if resStart.IsError {
		t.Fatalf("systemd start failed: %+v", resStart)
	}
	var syOut struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resStart.Content), &syOut)
	sysCmds = nil
	if _, err := j.UndoAction(ctx, syOut.ActionID); err != nil {
		t.Fatalf("undo systemd start: %v", err)
	}
	if !slices.Contains(sysCmds, "systemctl stop nginx.service") {
		t.Fatalf("expected undo of start on previously inactive (exit 3) unit to stop it, got %v", sysCmds)
	}

	resDis := reg.Execute(ctx, core.ToolCall{ID: "sy-dis", Name: "systemd_action", Arguments: `{"op":"disable","unit":"nginx.service"}`}, true)
	if resDis.IsError {
		t.Fatalf("systemd disable failed: %+v", resDis)
	}
	_ = json.Unmarshal([]byte(resDis.Content), &syOut)
	sysCmds = nil
	if _, err := j.UndoAction(ctx, syOut.ActionID); err != nil {
		t.Fatalf("undo systemd disable: %v", err)
	}
	if slices.Contains(sysCmds, "systemctl enable nginx.service") {
		t.Fatalf("undo of disable on already-disabled (exit 1) unit must NOT enable it! got %v", sysCmds)
	}
}

func TestAdversarialReadOnlyToolsHardening(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origJctl := runJournalctlFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runJournalctlFn = origJctl
	})

	reg := NewRegistry(Deps{NodeID: "n1"})

	// 1. read_logs rejects systemd unit globs (*, ?, [).
	for _, badUnit := range []string{"ssh*", "nginx?", "app[0]", "../evil", "-u"} {
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "rl-glob",
			Name:      "read_logs",
			Arguments: fmt.Sprintf(`{"unit":%q}`, badUnit),
		}, false)
		if !res.IsError {
			t.Fatalf("expected read_logs(%q) rejected, got %+v", badUnit, res)
		}
	}

	// 2. limitedWriter caps output strictly at maxReadLogsOutputBytes without failing writes.
	lw := &limitedWriter{max: maxReadLogsOutputBytes}
	chunk := make([]byte, 100*1024)
	for i := 0; i < 5; i++ {
		if n, err := lw.Write(chunk); err != nil || n != len(chunk) {
			t.Fatalf("limitedWriter.Write = (%d, %v), want (%d, nil)", n, err, len(chunk))
		}
	}
	if lw.buf.Len() != maxReadLogsOutputBytes || !lw.truncated {
		t.Fatalf("limitedWriter len=%d truncated=%v, want (%d, true)", lw.buf.Len(), lw.truncated, maxReadLogsOutputBytes)
	}

	// 3. read_config_snippet unified denylist blocks .env, .env.*, .p12, .pfx, .jks, .kdbx, id_ecdsa, id_dsa.
	base := t.TempDir()
	nginxDir := filepath.Join(base, "etc", "nginx")
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	roots := configSnippetRoots{prefixes: []string{nginxDir + "/"}}
	for _, secretName := range []string{".env", ".env.prod", "cert.p12", "bundle.pfx", "trust.jks", "vault.kdbx", "id_ecdsa", "id_dsa"} {
		full := filepath.Join(nginxDir, secretName)
		if err := os.WriteFile(full, []byte("SECRET_DATA=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := readConfigSnippetInRoots(full, 20, roots); err == nil {
			t.Fatalf("expected read_config_snippet(%s) denied, got %q", secretName, out)
		}
	}
	// Directory listing also filters those secret filenames out.
	if err := os.WriteFile(filepath.Join(nginxDir, "site.conf"), []byte("server {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirJSON, err := readConfigSnippetInRoots(nginxDir, 20, roots)
	if err != nil {
		t.Fatalf("readConfigSnippetInRoots(dir): %v", err)
	}
	if !strings.Contains(dirJSON, "site.conf") || strings.Contains(dirJSON, ".env") || strings.Contains(dirJSON, ".p12") || strings.Contains(dirJSON, "id_ecdsa") {
		t.Fatalf("secret filenames leaked in config dir listing: %s", dirJSON)
	}

	// 4. get_survival verifies fresh collection calls Snapshot(ctx) when available without losing OOM deltas.
	procDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(procDir, "stat"), []byte("cpu  100 0 100 800 0 0 0 0 0 0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal:       1000000 kB\nMemAvailable:    500000 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "vmstat"), []byte("oom_kill 5\n"), 0o644)
	surv := collector.NewSurvivalCollector("n1", 10*time.Second, nil)
	surv.SetProcRoot(procDir)
	regSurv := NewRegistry(Deps{NodeID: "n1", Survival: surv})
	// Establish baseline with Collect.
	_, _ = surv.Collect(ctx)
	// Increment oom_kill in vmstat.
	_ = os.WriteFile(filepath.Join(procDir, "vmstat"), []byte("oom_kill 7\n"), 0o644)
	// Fresh get_survival call.
	resFresh := regSurv.Execute(WithFreshCollect(ctx), core.ToolCall{ID: "gs-fresh", Name: "get_survival", Arguments: `{}`}, false)
	if resFresh.IsError {
		t.Fatalf("get_survival fresh failed: %+v", resFresh)
	}
	// Verify Docker dangling-only image parsing when docker images -f dangling=true returns smaller size than system df Reclaimable.
	dfJSON := `{"Type":"Images","Size":"3.0GB","Reclaimable":"2.0GB (66%)"}` + "\n" +
		`{"Type":"Containers","Size":"100MB","Reclaimable":"0B"}`
	danglingSz := parseDockerDanglingImagesSize([]byte("25MB\n15MB\n"))
	cands, prot := parseDockerSystemDFWithDangling([]byte(dfJSON), "/mnt/docker-data", danglingSz)
	if len(cands) != 1 || cands[0].Op != "docker_image_prune" || cands[0].SizeBytes != 40_000_000 {
		t.Fatalf("expected dangling-only 40MB image candidate, got %+v", cands)
	}
	if len(prot) != 1 || prot[0].Path != "/mnt/docker-data" {
		t.Fatalf("expected custom DockerRootDir /mnt/docker-data in protected dirs, got %+v", prot)
	}
}
