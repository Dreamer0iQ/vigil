package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"vigil/internal/core"
)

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
