package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"vigil/internal/actions"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestCheckPackagePatchResolvesSourcePackagesAndBatches(t *testing.T) {
	var aptCacheCalls [][]string
	restore := actions.SetCmdHooks(
		func(file string) (string, error) {
			if file == "apt-cache" {
				return "/usr/bin/apt-cache", nil
			}
			return "", os.ErrNotExist
		},
		func(_ context.Context, name string, args ...string) ([]byte, error) {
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
		},
	)
	t.Cleanup(restore)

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
	var avail map[string]bool
	var runFn func(context.Context, string, ...string) ([]byte, error)
	restore := actions.SetCmdHooks(
		func(file string) (string, error) {
			if avail[file] {
				return "/usr/bin/" + file, nil
			}
			return "", fmt.Errorf("%s not found", file)
		},
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return runFn(ctx, name, args...)
		},
	)
	t.Cleanup(restore)

	reg := NewRegistry(Deps{NodeID: "n1"})

	// 1. Safe Ubuntu source->binary simulation (brotli -> libbrotli1, brotli).
	avail = map[string]bool{"apt-get": true, "apt-cache": true}
	runFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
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
	runFn = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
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
	runFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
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
	runFn = func(_ context.Context, name string, _ ...string) ([]byte, error) {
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
	runFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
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

func TestSimulateBlocksUnsafeRPMPlansAndBootFileOwners(t *testing.T) {
	var avail map[string]bool
	var runFn func(context.Context, string, ...string) ([]byte, error)
	restore := actions.SetCmdHooks(
		func(file string) (string, error) {
			if avail[file] {
				return "/usr/bin/" + file, nil
			}
			return "", os.ErrNotExist
		},
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return runFn(ctx, name, args...)
		},
	)
	t.Cleanup(restore)

	reg := NewRegistry(Deps{NodeID: "n1"})

	// 1. Unsafe RPM plans blocked in simulate_package_patch.
	avail = map[string]bool{"dnf": true}
	restoreSafeBoot := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
		return []byte("/usr/bin/openssl\n"), nil
	})
	for _, header := range []string{
		"Removing dependent packages:\n httpd x86_64\nOperation aborted.\n",
		"Removing unused dependencies:\n libfoo x86_64\nOperation aborted.\n",
		"Replacing:\n openssl-old x86_64\nOperation aborted.\n",
		"Downgrading:\n openssl x86_64\nOperation aborted.\n",
	} {
		runFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
			joined := name + " " + strings.Join(args, " ")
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
	}
	restoreSafeBoot()

	// 2. Packages owning /boot/* files are marked kernel/reboot-required across apt-get, apk, and dnf.
	cases := []struct {
		mgr        string
		bootOutput string
		safeOutput string
	}{
		{"apt-get", "/.\n/boot/vmlinuz-custom-6.8\n", "/.\n/usr/bin/custom-vendor-pkg\n"},
		{"apk", "custom-vendor-pkg-1.0-r0 contains:\nboot/vmlinuz-custom\n", "custom-vendor-pkg-1.0-r0 contains:\nusr/bin/custom-vendor-pkg\n"},
		{"dnf", "/boot/initramfs-custom.img\n", "/usr/bin/custom-vendor-pkg\n"},
	}
	for _, tc := range cases {
		t.Run(tc.mgr, func(t *testing.T) {
			avail = map[string]bool{tc.mgr: true}
			if tc.mgr == "apt-get" {
				avail["apt-cache"] = true
			}
			runFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
				joined := name + " " + strings.Join(args, " ")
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

			restoreBoot := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return []byte(tc.bootOutput), nil
			})
			simRes := reg.Execute(context.Background(), core.ToolCall{
				ID:        "sim-boot",
				Name:      "simulate_package_patch",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, false)
			restoreBoot()
			if simRes.IsError {
				t.Fatalf("simulate_package_patch error: %+v", simRes)
			}
			var sim core.VulnPatchSimulation
			if err := json.Unmarshal([]byte(simRes.Content), &sim); err != nil {
				t.Fatal(err)
			}
			if sim.CanPatch || !sim.IsKernel || !sim.RequiresReboot || !strings.Contains(sim.BlockReason, "/boot/") {
				t.Fatalf("expected /boot/ owner blocked as kernel/reboot-required, got %+v", sim)
			}

			restoreSafe := policy.SetBootFilesRunner(func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return []byte(tc.safeOutput), nil
			})
			simSafeRes := reg.Execute(context.Background(), core.ToolCall{
				ID:        "sim-safe",
				Name:      "simulate_package_patch",
				Arguments: `{"package":"custom-vendor-pkg"}`,
			}, false)
			restoreSafe()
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
