package actions

import (
	"context"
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
	gotSrc, err := ResolveAptTargets(context.Background(), "glibc")
	if err != nil || !slices.Equal(gotSrc, []string{"libc6", "libc-bin"}) {
		t.Fatalf("ResolveAptTargets(glibc) = (%v, %v), want ([libc6 libc-bin], nil)", gotSrc, err)
	}
	gotOpenSSL, err := ResolveAptTargets(context.Background(), "openssl")
	if err != nil || !slices.Equal(gotOpenSSL, []string{"openssl", "libssl3"}) {
		t.Fatalf("ResolveAptTargets(openssl) = (%v, %v), want ([openssl libssl3], nil)", gotOpenSSL, err)
	}
	gotBin, err := ResolveAptTargets(context.Background(), "libc6")
	if err != nil || !slices.Equal(gotBin, []string{"libc6"}) {
		t.Fatalf("ResolveAptTargets(libc6) = (%v, %v), want ([libc6], nil)", gotBin, err)
	}
	gotHeld, err := ResolveAptTargets(context.Background(), "nginx")
	if err != nil || !slices.Equal(gotHeld, []string{"nginx"}) {
		t.Fatalf("ResolveAptTargets(held nginx) = (%v, %v), want ([nginx], nil)", gotHeld, err)
	}
	if gotUnk, err := ResolveAptTargets(context.Background(), "not-installed-pkg"); err == nil || len(gotUnk) != 0 {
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
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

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
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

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

	reg := newTestRegistry(Deps{NodeID: "n1"})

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
		if !RPMSimulateHasRemovalOrError(tc.out, tc.err) {
			t.Errorf("RPMSimulateHasRemovalOrError(%s) = false, want true", tc.name)
		}
	}

	if RPMSimulateHasRemovalOrError("Upgrading:\n openssl x86_64\nOperation aborted.\n", fmt.Errorf("exit status 1")) {
		t.Errorf("expected clean --assumeno upgrade abort to return false")
	}
	if RPMSimulateHasRemovalOrError("Nothing to do.\nComplete!\n", nil) {
		t.Errorf("expected Nothing to do with nil err to return false")
	}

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

	reg := newTestRegistry(Deps{NodeID: "n1"})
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

func TestPatchPackageBlocksBootFileOwnersAndCanceledContext(t *testing.T) {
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

	reg := newTestRegistry(Deps{NodeID: "n1", Guard: policy.NewGuard(config.DefaultConfig())})

	for _, tc := range cases {
		t.Run(tc.mgr, func(t *testing.T) {
			lookPathFn = func(file string) (string, error) {
				if file == tc.mgr {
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

			// 1. /boot/ owner refused before any real upgrade runs.
			restoreBoot := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return []byte(tc.bootOutput), nil
			})
			patchRes := reg.Execute(context.Background(), core.ToolCall{
				ID:        "patch-boot",
				Name:      "patch_package",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, true)
			restoreBoot()
			if !patchRes.IsError || !strings.Contains(patchRes.Content, "/boot/") {
				t.Fatalf("expected patch_package to refuse /boot/ owner, got %+v", patchRes)
			}
			for _, c := range cmds {
				if strings.Contains(c, "install -y") || strings.Contains(c, "upgrade -y") || strings.Contains(c, "upgrade --no-cache") {
					t.Fatalf("upgrade ran despite /boot/ file ownership: %v", cmds)
				}
			}

			// 2. Non-/boot/ package succeeds cleanly.
			cmds = nil
			restoreSafe := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return []byte(tc.safeOutput), nil
			})
			safeRes := reg.Execute(context.Background(), core.ToolCall{
				ID:        "patch-safe",
				Name:      "patch_package",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, true)
			restoreSafe()
			if safeRes.IsError {
				t.Fatalf("expected non-/boot/ package to succeed, got %+v", safeRes)
			}

			// 3. Canceled context during /boot/ check fails closed before upgrade.
			cmds = nil
			cctx, cancel := context.WithCancel(context.Background())
			cancel()
			restoreCancel := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return nil, context.Canceled
			})
			cancelRes := reg.Execute(cctx, core.ToolCall{
				ID:        "patch-cancel",
				Name:      "patch_package",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, true)
			restoreCancel()
			if !cancelRes.IsError || !strings.Contains(cancelRes.Content, "/boot/") {
				t.Fatalf("expected canceled /boot/ check to fail closed, got %+v", cancelRes)
			}
			for _, c := range cmds {
				if strings.Contains(c, "install -y") || strings.Contains(c, "upgrade -y") || strings.Contains(c, "upgrade --no-cache") {
					t.Fatalf("upgrade ran despite canceled /boot/ check: %v", cmds)
				}
			}
		})
	}
}
