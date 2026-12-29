package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestResolveAptTargetsSourceToBinary(t *testing.T) {
	oldRunCmd := runCmdFn
	defer func() { runCmdFn = oldRunCmd }()
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		return []byte(strings.Join([]string{
			"install ok installed\tlibc6\tglibc (2.35-0ubuntu3)",
			"install ok installed\tlibc-bin\tglibc",
			"install ok installed\topenssl\t",
			"install ok installed\tlibssl3\topenssl (3.0.2-0ubuntu1)",
			"hold ok installed\tnginx\t",
		}, "\n") + "\n"), nil
	}
	gotSrc, err := resolveAptTargets(context.Background(), "glibc")
	if err != nil || !slices.Equal(gotSrc, []string{"libc6", "libc-bin"}) {
		t.Fatalf("resolveAptTargets(glibc) = (%v, %v), want ([libc6 libc-bin], nil)", gotSrc, err)
	}
	gotOpenSSL, err := resolveAptTargets(context.Background(), "openssl")
	if err != nil || !slices.Equal(gotOpenSSL, []string{"openssl", "libssl3"}) {
		t.Fatalf("resolveAptTargets(openssl) = (%v, %v), want ([openssl libssl3], nil)", gotOpenSSL, err)
	}
	gotBin, err := resolveAptTargets(context.Background(), "libc6")
	if err != nil || !slices.Equal(gotBin, []string{"libc6"}) {
		t.Fatalf("resolveAptTargets(libc6) = (%v, %v), want ([libc6], nil)", gotBin, err)
	}
	// Held packages (hold ok installed) MUST also resolve cleanly.
	gotHeld, err := resolveAptTargets(context.Background(), "nginx")
	if err != nil || !slices.Equal(gotHeld, []string{"nginx"}) {
		t.Fatalf("resolveAptTargets(held nginx) = (%v, %v), want ([nginx], nil)", gotHeld, err)
	}
	// Uninstalled / unknown package MUST FAIL CLOSED (never fall back to raw []string{pkg}).
	if gotUnk, err := resolveAptTargets(context.Background(), "not-installed-pkg"); err == nil || len(gotUnk) != 0 {
		t.Fatalf("expected fail-closed error for uninstalled package, got (%v, %v)", gotUnk, err)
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

func TestPatchPackageDefaultTimeoutFiveMinutes(t *testing.T) {
	if defaultPatchPackageTimeout != 5*time.Minute {
		t.Fatalf("defaultPatchPackageTimeout = %v, want 5m", defaultPatchPackageTimeout)
	}
	origLook := lookPathFn
	origRun := runCmdFn
	origPS := isProtectSystemFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		isProtectSystemFn = origPS
	})

	isProtectSystemFn = func() bool { return false }
	lookPathFn = func(file string) (string, error) {
		if file == "apk" {
			return "/sbin/apk", nil
		}
		return "", os.ErrNotExist
	}
	var upgradeRemaining time.Duration
	runCmdFn = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		isRealAPKUpgrade := (name == "apk" && len(args) > 0 && args[0] == "upgrade" && !slices.Contains(args, "--simulate")) ||
			(name == "env" && slices.Contains(args, "apk") && slices.Contains(args, "upgrade") && !slices.Contains(args, "--simulate"))
		if isRealAPKUpgrade {
			dl, ok := ctx.Deadline()
			if !ok {
				return nil, fmt.Errorf("missing deadline")
			}
			upgradeRemaining = time.Until(dl)
			return []byte("OK: 1 upgraded"), nil
		}
		if name == "env" && slices.Contains(args, "--simulate") {
			return []byte("(1/1) Upgrading openssl (3.0 -> 3.0.1)\n"), nil
		}
		return []byte("openssl-3.0"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "pp-timeout",
		Name:      "patch_package",
		Arguments: `{"package":"openssl"}`,
	}, true)
	if res.IsError {
		t.Fatalf("patch_package failed: %+v", res)
	}
	if upgradeRemaining < 4*time.Minute+30*time.Second || upgradeRemaining > 5*time.Minute+5*time.Second {
		t.Fatalf("patch_package default deadline remaining = %v, want ~5m", upgradeRemaining)
	}
}

func TestCheckPackagePatchResolvesSourcePackagesAndBatches(t *testing.T) {
	oldLook := lookPathFn
	oldRun := runCmdFn
	defer func() {
		lookPathFn = oldLook
		runCmdFn = oldRun
	}()

	lookPathFn = func(file string) (string, error) {
		if file == "apt-cache" {
			return "/usr/bin/apt-cache", nil
		}
		return "", os.ErrNotExist
	}

	var aptCacheCalls [][]string
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "dpkg-query":
			return []byte(strings.Join([]string{
				"install ok installed\tlibbrotli1\tbrotli (1.0.9-2build6)",
				"install ok installed\tlibc6\tglibc (2.35-0ubuntu3.18)",
				"install ok installed\tnginx\t",
			}, "\n") + "\n"), nil
		case "apt-cache":
			aptCacheCalls = append(aptCacheCalls, append([]string(nil), args...))
			return []byte("libbrotli1:\n  Installed: 1.0.9-2build6\n  Candidate: 1.0.9-2ubuntu0.1\nlibc6:\n  Installed: 2.35-0ubuntu3.18\n  Candidate: 2.35-0ubuntu3.18\nnginx:\n  Installed: 1.18.0-6ubuntu14.22\n  Candidate: 1.18.0-6ubuntu14.24\n"), nil
		default:
			return nil, os.ErrNotExist
		}
	}

	reg := NewRegistry(Deps{NodeID: "n1"})
	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "cpp-batch",
		Name:      "check_package_patch",
		Arguments: `{"packages":["brotli","glibc","nginx"]}`,
	}, false)
	if res.IsError {
		t.Fatalf("check_package_patch batch error: %+v", res)
	}
	if len(aptCacheCalls) != 1 {
		t.Fatalf("expected 1 batched apt-cache policy call, got %d (%v)", len(aptCacheCalls), aptCacheCalls)
	}
	joinedArgs := strings.Join(aptCacheCalls[0], " ")
	if joinedArgs != "policy -- libbrotli1 libc6 nginx" {
		t.Fatalf("apt-cache args = %q, want %q", joinedArgs, "policy -- libbrotli1 libc6 nginx")
	}
	if !strings.Contains(res.Content, "brotli->libbrotli1") || !strings.Contains(res.Content, "1.0.9-2ubuntu0.1") {
		t.Fatalf("expected source->binary mapping and candidate version, got: %s", res.Content)
	}
}

func TestSimulatePackagePatchDryRunAndSafeguards(t *testing.T) {
	oldLook := lookPathFn
	oldRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = oldLook
		runCmdFn = oldRun
	})

	var avail map[string]bool
	lookPathFn = func(file string) (string, error) {
		if avail[file] {
			return "/usr/bin/" + file, nil
		}
		return "", fmt.Errorf("%s not found", file)
	}

	reg := NewRegistry(Deps{NodeID: "n1"})

	// 1. Safe Ubuntu source->binary simulation (brotli -> libbrotli1, brotli).
	avail = map[string]bool{"apt-get": true, "apt-cache": true}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		switch {
		case name == "dpkg-query":
			return []byte("install ok installed\tlibbrotli1\tbrotli\ninstall ok installed\tbrotli\tbrotli\n"), nil
		case strings.Contains(joined, "apt-cache policy"):
			return []byte("libbrotli1:\n  Installed: 1.0.9-2build6\n  Candidate: 1.0.9-2ubuntu0.1\nbrotli:\n  Installed: 1.0.9-2build6\n  Candidate: 1.0.9-2ubuntu0.1\n"), nil
		case strings.Contains(joined, "apt-get install --simulate --only-upgrade --no-remove"):
			return []byte("Inst libbrotli1 [1.0.9-2build6] (1.0.9-2ubuntu0.1 Ubuntu:22.04/jammy-security [amd64])\nInst brotli [1.0.9-2build6] (1.0.9-2ubuntu0.1 Ubuntu:22.04/jammy-security [amd64])\nConf libbrotli1 (1.0.9-2ubuntu0.1)\nConf brotli (1.0.9-2ubuntu0.1)\n"), nil
		case strings.Contains(joined, "apt-cache rdepends"):
			return []byte("libbrotli1\nReverse Depends:\n  nginx-core\n"), nil
		}
		return nil, fmt.Errorf("unexpected cmd %s", joined)
	}

	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "sim-brotli",
		Name:      "simulate_package_patch",
		Arguments: `{"package":"brotli","target_version":"1.0.9-2ubuntu0.1"}`,
	}, false)
	if res.IsError {
		t.Fatalf("simulate_package_patch(brotli) error: %+v", res)
	}
	var simBrotli core.VulnPatchSimulation
	if err := json.Unmarshal([]byte(res.Content), &simBrotli); err != nil {
		t.Fatal(err)
	}
	if !simBrotli.CanPatch || simBrotli.MajorVersionJump || simBrotli.PackageManager != "apt-get" {
		t.Fatalf("unexpected brotli simulation: %+v", simBrotli)
	}
	if !slices.Contains(simBrotli.UpgradedPackages, "libbrotli1") || !slices.Contains(simBrotli.UpgradedPackages, "brotli") {
		t.Fatalf("expected resolved upgraded packages libbrotli1+brotli, got %v", simBrotli.UpgradedPackages)
	}
	if !slices.Contains(simBrotli.ReverseDeps, "nginx-core") {
		t.Fatalf("expected nginx-core in ReverseDeps, got %v", simBrotli.ReverseDeps)
	}

	// 2. Kernel packages are blocked fail-closed (RequiresReboot=true, 0 commands executed).
	cmdRan := false
	runCmdFn = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		cmdRan = true
		return nil, nil
	}
	resKernel := reg.Execute(context.Background(), core.ToolCall{
		ID:        "sim-kernel",
		Name:      "simulate_package_patch",
		Arguments: `{"package":"linux"}`,
	}, false)
	if resKernel.IsError || cmdRan {
		t.Fatalf("expected kernel blocked cleanly without shelling out, res=%+v cmdRan=%v", resKernel, cmdRan)
	}
	var simKernel core.VulnPatchSimulation
	_ = json.Unmarshal([]byte(resKernel.Content), &simKernel)
	if simKernel.CanPatch || !simKernel.IsKernel || !simKernel.RequiresReboot {
		t.Fatalf("expected kernel refusal flags, got %+v", simKernel)
	}

	// 3. Removal proposal MUST fail closed (CanPatch=false, RemovedPackages populated).
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		switch {
		case name == "dpkg-query":
			return []byte("install ok installed\tlibssl3\topenssl\n"), nil
		case strings.Contains(joined, "apt-cache policy"):
			return []byte("libssl3:\n  Installed: 3.0.2-0ubuntu1\n  Candidate: 3.0.2-0ubuntu1.18\n"), nil
		case strings.Contains(joined, "apt-get install --simulate"):
			return []byte("Inst libssl3 [3.0.2-0ubuntu1] (3.0.2-0ubuntu1.18)\nRemv openssh-server\n"), nil
		}
		return []byte(""), nil
	}
	resRemv := reg.Execute(context.Background(), core.ToolCall{
		ID:        "sim-remv",
		Name:      "simulate_package_patch",
		Arguments: `{"package":"openssl","service":"sshd,nginx"}`,
	}, false)
	var simRemv core.VulnPatchSimulation
	_ = json.Unmarshal([]byte(resRemv.Content), &simRemv)
	if simRemv.CanPatch || !slices.Contains(simRemv.RemovedPackages, "openssh-server") {
		t.Fatalf("expected removal conflict to block patching, got %+v", simRemv)
	}
	if !simRemv.RequiresRestart || !slices.Contains(simRemv.AffectedServices, "nginx") {
		t.Fatalf("expected restart blast radius recorded even on blocked simulation, got %+v", simRemv)
	}

	// 4. Non-OS package (e.g. python-certifi missing from dpkg-query) fails closed.
	runCmdFn = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "dpkg-query" {
			return []byte("install ok installed\tcurl\t\n"), nil
		}
		return nil, nil
	}
	resNonOS := reg.Execute(context.Background(), core.ToolCall{
		ID:        "sim-py",
		Name:      "simulate_package_patch",
		Arguments: `{"package":"python-certifi"}`,
	}, false)
	var simNonOS core.VulnPatchSimulation
	_ = json.Unmarshal([]byte(resNonOS.Content), &simNonOS)
	if simNonOS.CanPatch || !strings.Contains(simNonOS.BlockReason, "not installed or managed") {
		t.Fatalf("expected non-OS package rejected, got %+v", simNonOS)
	}

	// 5. Stale apt cache (0 upgraded while targetVersion newer) marks CacheMayBeStale=true & CanPatch=true.
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		switch {
		case name == "dpkg-query":
			return []byte("install ok installed\texpat\t\n"), nil
		case strings.Contains(joined, "apt-cache policy"):
			return []byte("expat:\n  Installed: 2.4.7-1ubuntu0.9\n  Candidate: 2.4.7-1ubuntu0.9\n"), nil
		case strings.Contains(joined, "apt-get install --simulate"):
			return []byte("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"), nil
		}
		return []byte(""), nil
	}
	resStale := reg.Execute(context.Background(), core.ToolCall{
		ID:        "sim-stale",
		Name:      "simulate_package_patch",
		Arguments: `{"package":"expat","service":"nginx","target_version":"2.4.7-1ubuntu0.10"}`,
	}, false)
	var simStale core.VulnPatchSimulation
	_ = json.Unmarshal([]byte(resStale.Content), &simStale)
	if !simStale.CanPatch || !simStale.CacheMayBeStale {
		t.Fatalf("expected stale cache flagged patchable so apply refreshes apt-get update, got %+v", simStale)
	}
}

func TestV053AuditPatchPackageKernelLocaleTOCTOUAndDistroRemovals(t *testing.T) {
	oldLook := lookPathFn
	oldRun := runCmdFn
	oldProtect := isProtectSystemFn
	t.Cleanup(func() {
		lookPathFn = oldLook
		runCmdFn = oldRun
		isProtectSystemFn = oldProtect
	})
	isProtectSystemFn = func() bool { return false }

	var avail map[string]bool
	lookPathFn = func(file string) (string, error) {
		if avail[file] {
			return "/usr/bin/" + file, nil
		}
		return "", fmt.Errorf("%s not found", file)
	}

	reg := NewRegistry(Deps{NodeID: "n1"})

	// 1. Kernel packages are refused fail-closed directly in patch_package (even with Guard == nil).
	ranAny := false
	runCmdFn = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		ranAny = true
		return nil, nil
	}
	avail = map[string]bool{"apt-get": true}
	resKern := reg.Execute(context.Background(), core.ToolCall{
		ID:        "pp-kern",
		Name:      "patch_package",
		Arguments: `{"package":"linux-image-6.8.0-generic"}`,
	}, true)
	if !resKern.IsError || !strings.Contains(resKern.Content, "kernel package") || ranAny {
		t.Fatalf("expected kernel package refused without shelling out, res=%+v ran=%v", resKern, ranAny)
	}

	// 2. LC_ALL=C passed in simulate_package_patch + post-update apt simulate Remv blocks real apt install!
	var cmds []string
	avail = map[string]bool{"apt-get": true, "apt-cache": true}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		cmds = append(cmds, joined)
		switch {
		case name == "dpkg-query":
			return []byte("install ok installed\tcurl\t\n"), nil
		case strings.Contains(joined, "apt-get install --simulate"):
			return []byte("Inst curl [7.88] (7.89)\nRemv openssh-server\n"), nil
		}
		return []byte(""), nil
	}
	resTOCTOU := reg.Execute(context.Background(), core.ToolCall{
		ID:        "pp-toctou",
		Name:      "patch_package",
		Arguments: `{"package":"curl"}`,
	}, true)
	if !resTOCTOU.IsError || !strings.Contains(resTOCTOU.Content, "dry-run refused") {
		t.Fatalf("expected post-update Remv simulation to abort install, got %+v", resTOCTOU)
	}
	for _, c := range cmds {
		if strings.Contains(c, "apt-get install -y") {
			t.Fatalf("real apt-get install -y ran despite post-update Remv simulation: %v", cmds)
		}
	}

	// 3. apk Deleting in --simulate and dnf Removing: in --assumeno block real upgrades!
	avail = map[string]bool{"apk": true}
	cmds = nil
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		cmds = append(cmds, joined)
		if strings.Contains(joined, "--simulate") {
			return []byte("(1/2) Deleting openssh\n"), nil
		}
		return []byte("OK"), nil
	}
	resAPK := reg.Execute(context.Background(), core.ToolCall{ID: "pp-apk-rem", Name: "patch_package", Arguments: `{"package":"openssl"}`}, true)
	if !resAPK.IsError || len(cmds) != 2 {
		t.Fatalf("expected apk Deleting in --simulate to stop before real upgrade, res=%+v cmds=%v", resAPK, cmds)
	}

	avail = map[string]bool{"dnf": true}
	cmds = nil
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		cmds = append(cmds, joined)
		if strings.Contains(joined, "--assumeno") {
			return []byte("Removing:\n openssh-server x86_64\n"), fmt.Errorf("exit status 1")
		}
		return []byte("OK"), nil
	}
	resDNF := reg.Execute(context.Background(), core.ToolCall{ID: "pp-dnf-rem", Name: "patch_package", Arguments: `{"package":"openssl"}`}, true)
	if !resDNF.IsError || len(cmds) != 2 {
		t.Fatalf("expected dnf Removing in --assumeno to stop before real upgrade, res=%+v cmds=%v", resDNF, cmds)
	}
}

func TestRPMSimulateHasRemovalOrErrorUnified(t *testing.T) {
	badOutputs := []struct {
		name string
		out  string
		err  error
	}{
		{"removing", "Removing:\n openssh-server x86_64\nOperation aborted.\n", fmt.Errorf("exit status 1")},
		{"removing_dependent", "  Removing dependent packages:\n  httpd x86_64\nOperation aborted.\n", fmt.Errorf("exit status 1")},
		{"removing_unused", "Removing unused dependencies:\n libfoo x86_64\nOperation aborted.\n", fmt.Errorf("exit status 1")},
		{"replacing", "Replacing:\n openssl-legacy x86_64\nOperation aborted.\n", fmt.Errorf("exit status 1")},
		{"downgrading", "Downgrading:\n openssl x86_64\nOperation aborted.\n", fmt.Errorf("exit status 1")},
		{"error_line", "Error: Transaction test error\nOperation aborted.\n", fmt.Errorf("exit status 1")},
		{"problem_line", "Problem: cannot install the best update candidate\n", fmt.Errorf("exit status 1")},
		{"conflicting_requests", "nothing provides libfoo needed by bar (conflicting requests)\n", fmt.Errorf("exit status 1")},
		{"non_abort_err", "Unable to reach mirror\n", fmt.Errorf("exit status 1")},
	}
	for _, tc := range badOutputs {
		if !rpmSimulateHasRemovalOrError(tc.out, tc.err) {
			t.Errorf("rpmSimulateHasRemovalOrError(%s) = false, want true", tc.name)
		}
	}

	if rpmSimulateHasRemovalOrError("Upgrading:\n openssl x86_64\nOperation aborted.\n", fmt.Errorf("exit status 1")) {
		t.Errorf("expected clean --assumeno upgrade abort to return false")
	}
	if rpmSimulateHasRemovalOrError("Nothing to do.\nComplete!\n", nil) {
		t.Errorf("expected Nothing to do with nil err to return false")
	}

	// Verify BOTH simulate_package_patch AND patch_package block every RPM removal/replace/downgrade variant.
	oldLook := lookPathFn
	oldRun := runCmdFn
	oldProtect := isProtectSystemFn
	t.Cleanup(func() {
		lookPathFn = oldLook
		runCmdFn = oldRun
		isProtectSystemFn = oldProtect
	})
	isProtectSystemFn = func() bool { return false }
	lookPathFn = func(file string) (string, error) {
		if file == "dnf" {
			return "/usr/bin/dnf", nil
		}
		return "", os.ErrNotExist
	}
	restoreBoot := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
		return []byte("/usr/bin/openssl\n"), nil
	})
	defer restoreBoot()

	reg := NewRegistry(Deps{NodeID: "n1"})
	for _, header := range []string{
		"Removing dependent packages:\n httpd x86_64\nOperation aborted.\n",
		"Removing unused dependencies:\n libfoo x86_64\nOperation aborted.\n",
		"Replacing:\n openssl-old x86_64\nOperation aborted.\n",
		"Downgrading:\n openssl x86_64\nOperation aborted.\n",
	} {
		var cmds []string
		runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
			joined := name + " " + strings.Join(args, " ")
			cmds = append(cmds, joined)
			if strings.Contains(joined, "--assumeno") {
				return []byte(header), fmt.Errorf("exit status 1")
			}
			return []byte("openssl-3.0"), nil
		}

		simRes := reg.Execute(context.Background(), core.ToolCall{
			ID:        "sim-rpm",
			Name:      "simulate_package_patch",
			Arguments: `{"package":"openssl"}`,
		}, false)
		if simRes.IsError {
			t.Fatalf("simulate_package_patch unexpected tool error: %+v", simRes)
		}
		var sim core.VulnPatchSimulation
		if err := json.Unmarshal([]byte(simRes.Content), &sim); err != nil {
			t.Fatal(err)
		}
		if sim.CanPatch {
			t.Fatalf("simulate_package_patch allowed unsafe RPM plan %q: %+v", header, sim)
		}

		cmds = nil
		patchRes := reg.Execute(context.Background(), core.ToolCall{
			ID:        "patch-rpm",
			Name:      "patch_package",
			Arguments: `{"package":"openssl"}`,
		}, true)
		if !patchRes.IsError {
			t.Fatalf("patch_package allowed unsafe RPM plan %q: %+v", header, patchRes)
		}
		for _, c := range cmds {
			if strings.Contains(c, "upgrade -y") {
				t.Fatalf("real dnf upgrade -y executed despite unsafe header %q: %v", header, cmds)
			}
		}
	}
}

func TestPatchAndSimulateBlockPackagesOwningBootFiles(t *testing.T) {
	oldLook := lookPathFn
	oldRun := runCmdFn
	oldProtect := isProtectSystemFn
	t.Cleanup(func() {
		lookPathFn = oldLook
		runCmdFn = oldRun
		isProtectSystemFn = oldProtect
	})
	isProtectSystemFn = func() bool { return false }

	cases := []struct {
		mgr        string
		bootOutput string
		safeOutput string
	}{
		{"apt-get", "/.\n/boot/vmlinuz-custom-6.8\n", "/.\n/usr/bin/custom-vendor-pkg\n"},
		{"apk", "custom-vendor-pkg-1.0-r0 contains:\nboot/vmlinuz-custom\n", "custom-vendor-pkg-1.0-r0 contains:\nusr/bin/custom-vendor-pkg\n"},
		{"dnf", "/boot/initramfs-custom.img\n", "/usr/bin/custom-vendor-pkg\n"},
	}

	reg := NewRegistry(Deps{NodeID: "n1"})

	for _, tc := range cases {
		t.Run(tc.mgr, func(t *testing.T) {
			lookPathFn = func(file string) (string, error) {
				if file == tc.mgr || (tc.mgr == "apt-get" && file == "apt-cache") {
					return "/usr/bin/" + file, nil
				}
				return "", os.ErrNotExist
			}

			var cmds []string
			runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
				joined := name + " " + strings.Join(args, " ")
				cmds = append(cmds, joined)
				switch {
				case name == "dpkg-query":
					return []byte("install ok installed\tcustom-vendor-pkg\t\n"), nil
				case strings.Contains(joined, "apt-get install --simulate"):
					return []byte("Inst custom-vendor-pkg [1.0] (1.1)\n"), nil
				case strings.Contains(joined, "apk upgrade --simulate"):
					return []byte("Upgrading custom-vendor-pkg (1.0 -> 1.1)\n"), nil
				case strings.Contains(joined, "dnf upgrade --assumeno"):
					return []byte("Upgrading:\n custom-vendor-pkg x86_64\nOperation aborted.\n"), fmt.Errorf("exit status 1")
				}
				return []byte("1 upgraded"), nil
			}

			// 1. Package owning /boot/* files is treated as kernel/reboot-required in BOTH simulate & patch.
			restoreBoot := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return []byte(tc.bootOutput), nil
			})
			defer restoreBoot()

			simRes := reg.Execute(context.Background(), core.ToolCall{
				ID:        "sim-boot",
				Name:      "simulate_package_patch",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, false)
			if simRes.IsError {
				t.Fatalf("simulate_package_patch returned tool error: %+v", simRes)
			}
			var sim core.VulnPatchSimulation
			if err := json.Unmarshal([]byte(simRes.Content), &sim); err != nil {
				t.Fatal(err)
			}
			if sim.CanPatch || !sim.IsKernel || !sim.RequiresReboot || !strings.Contains(sim.BlockReason, "/boot/") {
				t.Fatalf("expected /boot/ owner blocked as kernel/reboot-required, got %+v", sim)
			}

			cmds = nil
			patchRes := reg.Execute(context.Background(), core.ToolCall{
				ID:        "patch-boot",
				Name:      "patch_package",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, true)
			if !patchRes.IsError || !strings.Contains(patchRes.Content, "/boot/") {
				t.Fatalf("expected patch_package to refuse /boot/ owner, got %+v", patchRes)
			}
			for _, c := range cmds {
				if strings.Contains(c, "install -y") || strings.Contains(c, "upgrade -y") || strings.Contains(c, "upgrade --no-cache") {
					t.Fatalf("upgrade ran despite /boot/ file ownership: %v", cmds)
				}
			}

			// 2. Positive control: non-/boot/ package is allowed to proceed.
			restoreSafe := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return []byte(tc.safeOutput), nil
			})
			defer restoreSafe()

			simSafeRes := reg.Execute(context.Background(), core.ToolCall{
				ID:        "sim-safe",
				Name:      "simulate_package_patch",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, false)
			var simSafe core.VulnPatchSimulation
			if err := json.Unmarshal([]byte(simSafeRes.Content), &simSafe); err != nil {
				t.Fatal(err)
			}
			if !simSafe.CanPatch || simSafe.IsKernel || simSafe.RequiresReboot {
				t.Fatalf("expected non-/boot/ package patchable, got %+v", simSafe)
			}
		})
	}
}
