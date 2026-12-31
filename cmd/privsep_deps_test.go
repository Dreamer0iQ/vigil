package cmd_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func listTransitiveDeps(t *testing.T, goos, goarch, pkg string) map[string]struct{} {
	t.Helper()
	cmd := exec.Command("go", "list", "-f", `{{join .Deps "\n"}}`, pkg)
	cmd.Env = append(os.Environ(),
		"GOOS="+goos,
		"GOARCH="+goarch,
		"CGO_ENABLED=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list (%s/%s) %s failed: %v\n%s", goos, goarch, pkg, err, string(out))
	}
	deps := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p != "" {
			deps[p] = struct{}{}
		}
	}
	return deps
}

func assertNoForbiddenDeps(t *testing.T, goos, goarch, pkg string, forbidden []string) {
	t.Helper()
	deps := listTransitiveDeps(t, goos, goarch, pkg)
	var violations []string
	for _, bad := range forbidden {
		for dep := range deps {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				violations = append(violations, dep)
			}
		}
	}
	if len(violations) > 0 {
		t.Errorf("%s (%s/%s) has forbidden transitive dependency imports: %v", pkg, goos, goarch, violations)
	}
}

func TestPrivilegeSeparationDependencyIsolation(t *testing.T) {
	t.Run("cmd/vigil-execd has zero HTTP/collector/control-plane/store/UI imports", func(t *testing.T) {
		forbidden := []string{
			"vigil/internal/collector",
			"vigil/internal/web",
			"vigil/internal/telegram",
			"vigil/internal/agent",
			"vigil/internal/llm",
			"vigil/internal/cloud",
			"vigil/internal/tui",
			"vigil/internal/hub",
			"vigil/internal/store",
			"vigil/internal/app",
			"net/http",
		}
		assertNoForbiddenDeps(t, "linux", "amd64", "vigil/cmd/vigil-execd", forbidden)
		assertNoForbiddenDeps(t, "linux", "amd64", "vigil/internal/execd", forbidden)
		assertNoForbiddenDeps(t, "linux", "amd64", "vigil/internal/actions", forbidden)
	})

	t.Run("cmd/vigil-agent has zero control-plane/LLM/UI/store imports", func(t *testing.T) {
		forbidden := []string{
			"vigil/internal/web",
			"vigil/internal/telegram",
			"vigil/internal/agent",
			"vigil/internal/llm",
			"vigil/internal/cloud",
			"vigil/internal/tui",
			"vigil/internal/app",
			"vigil/internal/store",
		}
		assertNoForbiddenDeps(t, "linux", "amd64", "vigil/cmd/vigil-agent", forbidden)
	})

	t.Run("cmd/vigil-cli and internal/cli have zero daemon/collector/store/hub/llm/execd imports across all OSes", func(t *testing.T) {
		forbidden := []string{
			"vigil/internal/collector",
			"vigil/internal/store",
			"vigil/internal/hub",
			"vigil/internal/web",
			"vigil/internal/telegram",
			"vigil/internal/agent",
			"vigil/internal/llm",
			"vigil/internal/cloud",
			"vigil/internal/execd",
			"vigil/internal/app",
		}
		for _, target := range [][2]string{
			{"linux", "amd64"},
			{"darwin", "arm64"},
			{"windows", "amd64"},
		} {
			assertNoForbiddenDeps(t, target[0], target[1], "vigil/internal/cli", forbidden)
			assertNoForbiddenDeps(t, target[0], target[1], "vigil/cmd/vigil-cli", forbidden)
		}
	})
}
