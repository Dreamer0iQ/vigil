package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"vigil/internal/collector"
	"vigil/internal/core"
)

func TestCompactMustJSONAndListServicesPriorityAndFilter(t *testing.T) {
	raw := mustJSON(map[string]any{"a": 1, "b": true})
	if strings.Contains(raw, "\n") || strings.Contains(raw, ": ") {
		t.Fatalf("expected compact JSON from mustJSON, got %q", raw)
	}

	svcs := make([]core.ServiceStatus, 0, 160)
	for i := 0; i < 150; i++ {
		svcs = append(svcs, core.ServiceStatus{
			Name:     "aaa-inactive-" + padInt4(i) + ".service",
			Kind:     core.ServiceKindSystemd,
			State:    "inactive",
			SubState: "dead",
			Active:   false,
			Healthy:  true,
		})
	}
	svcs = append(svcs,
		core.ServiceStatus{
			Name:     "exited-oneshot.service",
			Kind:     core.ServiceKindSystemd,
			State:    "active",
			SubState: "exited",
			Active:   true,
			Healthy:  true,
		},
		core.ServiceStatus{
			Name:     "zzz-nginx.service",
			Kind:     core.ServiceKindSystemd,
			State:    "active",
			SubState: "running",
			Active:   true,
			Healthy:  true,
		},
		core.ServiceStatus{
			Name:     "zzz-broken.service",
			Kind:     core.ServiceKindSystemd,
			State:    "failed",
			SubState: "failed",
			Active:   false,
			Healthy:  false,
		},
		core.ServiceStatus{
			Name:     "auditon-web",
			Kind:     core.ServiceKindDocker,
			State:    "running",
			SubState: "Up 3 days",
			Active:   true,
			Healthy:  true,
			Image:    "auditon:latest",
		},
	)

	out := formatCompactServices(core.DeployNormal, svcs, false, "")
	if len(out) > maxCompactToolOutputBytes {
		t.Fatalf("list_services output %d bytes exceeds compact budget %d", len(out), maxCompactToolOutputBytes)
	}
	var env compactServicesEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("unmarshal compactServicesEnvelope: %v (%s)", err, out)
	}
	if env.InactiveSystemdCount != 151 {
		t.Fatalf("inactive_systemd_count = %d, want 151", env.InactiveSystemdCount)
	}
	if len(env.Services) != 3 {
		t.Fatalf("len(services) = %d, want 3 (failed, docker, active systemd); got %+v", len(env.Services), env.Services)
	}
	if env.Services[0].Name != "zzz-broken.service" || env.Services[1].Name != "auditon-web" || env.Services[2].Name != "zzz-nginx.service" {
		t.Fatalf("unexpected priority order: %+v", env.Services)
	}
	if strings.Contains(out, "started_at") || strings.Contains(out, "updated_at") {
		t.Fatalf("expected timestamps omitted from compact list_services: %s", out)
	}

	// Filter substring returns matching service even if inactive.
	filteredOut := formatCompactServices(core.DeployNormal, svcs, false, "inactive-0042")
	var filtEnv compactServicesEnvelope
	if err := json.Unmarshal([]byte(filteredOut), &filtEnv); err != nil {
		t.Fatalf("unmarshal filtered: %v", err)
	}
	if len(filtEnv.Services) != 1 || filtEnv.Services[0].Name != "aaa-inactive-0042.service" {
		t.Fatalf("unexpected filter result: %+v", filtEnv.Services)
	}
}

func TestReadLogsCaseInsensitiveGrep(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "auth.log")
	content := strings.Join([]string{
		"Dec 24 10:00:01 host sshd[1]: Failed password for root from 203.0.113.10",
		"Dec 24 10:00:02 host cron[2]: session opened",
		"Dec 24 10:00:03 host sshd[3]: ACCEPTED publickey for vigil from 34.141.168.240",
		"Dec 24 10:00:04 host sshd[4]: Accepted password for admin from 203.0.113.10",
	}, "\n") + "\n"
	if err := os.WriteFile(logFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := readTailLinesFilteredInRoot(dir, "auth.log", 10, "accepted")
	if err != nil {
		t.Fatalf("readTailLinesFilteredInRoot: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "ACCEPTED publickey") || !strings.Contains(lines[1], "Accepted password") {
		t.Fatalf("unexpected grep output: %q", got)
	}

	noMatch, err := readTailLinesFilteredInRoot(dir, "auth.log", 10, "nonexistent-needle")
	if err != nil {
		t.Fatalf("readTailLinesFilteredInRoot(noMatch): %v", err)
	}
	if !strings.Contains(noMatch, "no log lines matching") {
		t.Fatalf("expected helpful no-match message, got %q", noMatch)
	}
}

func TestNetConnectionsDefaultExternalEstablishedAndStateCounts(t *testing.T) {
	rows := []collector.TCPConn{
		{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 5432, RemoteAddr: "127.0.0.1", RemotePort: 40001, State: "01", PID: 100},
		{Proto: "tcp", LocalAddr: "31.77.132.78", LocalPort: 443, RemoteAddr: "198.51.100.7", RemotePort: 51234, State: "01", PID: 200},
		{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 80, RemoteAddr: "0.0.0.0", RemotePort: 0, State: "0A", PID: 200},
		{Proto: "tcp", LocalAddr: "31.77.132.78", LocalPort: 80, RemoteAddr: "198.51.100.8", RemotePort: 52000, State: "06", PID: 0},
		{Proto: "tcp", LocalAddr: "31.77.132.78", LocalPort: 443, RemoteAddr: "198.51.100.9", RemotePort: 53000, State: "03", PID: 0},
	}

	defJSON := formatNetConnections(rows, "", false)
	var defEnv netConnectionsEnvelope
	if err := json.Unmarshal([]byte(defJSON), &defEnv); err != nil {
		t.Fatalf("unmarshal default net_connections: %v", err)
	}
	if defEnv.Filter != "external_established" || defEnv.TotalConnections != 5 {
		t.Fatalf("unexpected metadata: %+v", defEnv)
	}
	if defEnv.StateCounts["01"] != 2 || defEnv.StateCounts["0A"] != 1 || defEnv.StateCounts["06"] != 1 || defEnv.StateCounts["03"] != 1 {
		t.Fatalf("unexpected state_counts: %+v", defEnv.StateCounts)
	}
	if len(defEnv.Connections) != 1 || defEnv.Connections[0].RemoteAddr != "198.51.100.7" {
		t.Fatalf("expected only external ESTABLISHED connection, got %+v", defEnv.Connections)
	}

	allJSON := formatNetConnections(rows, "", true)
	var allEnv netConnectionsEnvelope
	if err := json.Unmarshal([]byte(allJSON), &allEnv); err != nil {
		t.Fatalf("unmarshal include_all: %v", err)
	}
	if len(allEnv.Connections) != 5 || allEnv.Filter != "all" {
		t.Fatalf("expected all 5 connections with include_all=true, got %+v", allEnv)
	}
}

func TestLoopbackProbeHostNormalization(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "127.0.0.1", true},
		{"0.0.0.0", "127.0.0.1", true},
		{"::", "::1", true},
		{"[::]", "::1", true},
		{"localhost", "localhost", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"::1", "::1", true},
		{"8.8.8.8", "", false},
		{"10.0.0.1", "", false},
	}
	for _, tc := range cases {
		got, ok := normalizeLoopbackProbeHost(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("normalizeLoopbackProbeHost(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	reg := NewRegistry(Deps{NodeID: "n1"})
	// 0.0.0.0 must normalize to 127.0.0.1 instead of failing with restricted-to-loopback error.
	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "cp-any",
		Name:      "check_proxy",
		Arguments: `{"host":"0.0.0.0","port":1}`,
	}, false)
	if res.IsError || !strings.Contains(res.Content, `"host":"127.0.0.1"`) {
		t.Fatalf("expected check_proxy(0.0.0.0) normalized to 127.0.0.1, got %+v", res)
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

func TestReadConfigSnippetDirListingAndENOENTHints(t *testing.T) {
	base := t.TempDir()
	nginxDir := filepath.Join(base, "etc", "nginx")
	sitesEnabled := filepath.Join(nginxDir, "sites-enabled")
	if err := os.MkdirAll(sitesEnabled, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sitesEnabled, "auditon.conf"), []byte("server {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sitesEnabled, "tls.key"), []byte("SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sitesEnabled, ".htpasswd"), []byte("u:h\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	roots := configSnippetRoots{
		prefixes: []string{nginxDir + "/"},
	}

	// 1. Directory listing returns safe entries and filters denied secret names.
	dirOut, err := readConfigSnippetInRoots(sitesEnabled, 40, roots)
	if err != nil {
		t.Fatalf("readConfigSnippetInRoots(dir): %v", err)
	}
	var parsed struct {
		Dir     string   `json:"dir"`
		Entries []string `json:"entries"`
	}
	if err := json.Unmarshal([]byte(dirOut), &parsed); err != nil {
		t.Fatalf("unmarshal dir listing: %v (%s)", err, dirOut)
	}
	if len(parsed.Entries) != 1 || parsed.Entries[0] != "auditon.conf" {
		t.Fatalf("expected only [auditon.conf] (secret files filtered), got %+v", parsed.Entries)
	}

	// 2. ENOENT on missing file includes safe sibling hints from parent directory.
	_, err = readConfigSnippetInRoots(filepath.Join(sitesEnabled, "default"), 40, roots)
	if err == nil {
		t.Fatal("expected ENOENT error for missing default file")
	}
	if !strings.Contains(err.Error(), "auditon.conf") || strings.Contains(err.Error(), "tls.key") || strings.Contains(err.Error(), ".htpasswd") {
		t.Fatalf("unexpected ENOENT hint error: %v", err)
	}
}

func TestDiskHygieneProtectedDataDirsDockerDFAndGNUDFAlignment(t *testing.T) {
	// 1. parseDockerSystemDF extracts both reclaimable cache candidates and active protected /var/lib/docker bytes.
	dfJSON := strings.Join([]string{
		`{"Type":"Images","Size":"2.81GB","Reclaimable":"78.41MB (2%)"}`,
		`{"Type":"Containers","Size":"120MB","Reclaimable":"0B (0%)"}`,
		`{"Type":"Local Volumes","Size":"1.5GB","Reclaimable":"0B (0%)"}`,
		`{"Type":"Build Cache","Size":"159.2MB","Reclaimable":"159.2MB"}`,
	}, "\n")
	cands, prot := parseDockerSystemDF([]byte(dfJSON))
	if len(cands) != 2 {
		t.Fatalf("expected 2 reclaimable candidates, got %+v", cands)
	}
	if len(prot) != 1 || prot[0].Path != "/var/lib/docker" || prot[0].SizeBytes < 4_000_000_000 {
		t.Fatalf("expected /var/lib/docker >= 4GB in protected dirs, got %+v", prot)
	}

	// 2. Canceled context aborts dirSizeBounded & collectOpenFDPathsCtx immediately (fail-closed).
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if sz := dirSizeBounded(canceledCtx, t.TempDir(), 1000, nil); sz != 0 {
		t.Fatalf("expected 0 from canceled dirSizeBounded, got %d", sz)
	}
	if _, trunc := collectOpenFDPathsCtx(canceledCtx, "/proc", 100); !trunc {
		t.Fatal("expected collectOpenFDPathsCtx to fail closed (truncated=true) on canceled ctx")
	}

	// 3. GNU df alignment: used = (Blocks - Bfree) * Bsize, pct = used / (used + Bavail) * 100.
	oldStatfs := statfsFn
	defer func() { statfsFn = oldStatfs }()
	statfsFn = func(_ string, st *syscall.Statfs_t) error {
		st.Bsize = 4096
		st.Blocks = 2557911 // ~10.477 GB
		st.Bfree = 144803   // ~593 MB (incl 5% root reserved)
		st.Bavail = 22767   // ~93.25 MB usable free
		return nil
	}
	fsInfo := readRootFSInfo("/")
	// used = (2557911 - 144803) * 4096 = 9,884,090,368; avail = 93,253,632; used/(used+avail) = 99.065% -> 99.1%
	if fsInfo.UsedPct < 99.0 || fsInfo.UsedPct > 99.2 {
		t.Fatalf("readRootFSInfo UsedPct = %.1f%%, want ~99.1%% (GNU df aligned)", fsInfo.UsedPct)
	}
}
