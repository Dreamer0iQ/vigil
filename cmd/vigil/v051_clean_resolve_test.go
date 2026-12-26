package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"vigil/internal/core"
	"vigil/internal/remote"
)

func TestV051_ParseCleanEvidenceSafeCacheTargetsPipeDedup(t *testing.T) {
	inc := &core.Incident{
		ID:         "inc-clean-pipe",
		NodeID:     "de-hub",
		CanResolve: true,
		Evidence: `{
			"safe_cache_targets": [
				"docker_builder_prune|docker:build_cache",
				"cache:legacy_entry"
			]
		}`,
	}

	rep := ParseCleanEvidence(inc, "de-hub")
	if len(rep.Candidates) != 2 {
		t.Fatalf("expected 2 initial candidates, got %d: %+v", len(rep.Candidates), rep.Candidates)
	}
	if rep.Candidates[0].Category != "docker_builder_prune" || rep.Candidates[0].Target != "docker:build_cache" {
		t.Fatalf("pipe-delimited safe_cache_target parsed incorrectly: %+v", rep.Candidates[0])
	}
	if rep.Candidates[1].Category != "cache" || rep.Candidates[1].Target != "legacy_entry" {
		t.Fatalf("legacy colon-delimited safe_cache_target parsed incorrectly: %+v", rep.Candidates[1])
	}

	// Merging raw inspect_disk_usage output MUST update the existing docker_builder_prune row in place
	// rather than keeping a duplicate 0 MB ghost candidate.
	inspectOutput := `{
		"filesystem": {"mount": "/", "used_pct": 99.8, "free_bytes": 22020096},
		"candidates": [
			{
				"op": "docker_builder_prune",
				"target": "docker:build_cache",
				"size_bytes": 159383552,
				"safety": "safe_docker_cache",
				"description": "Unused Docker Buildx/builder cache (active containers and volumes untouched)."
			}
		],
		"reclaimable_total_bytes": 159383552
	}`
	mergeCleanJSON(rep, inspectOutput)

	if len(rep.Candidates) != 2 {
		t.Fatalf("expected deduped 2 candidates after inspect merge (no ghost 0 MB duplicate), got %d: %+v", len(rep.Candidates), rep.Candidates)
	}
	if rep.Candidates[0].Category != "docker_builder_prune" || rep.Candidates[0].Target != "docker:build_cache" || rep.Candidates[0].ReclaimableMB < 150 {
		t.Fatalf("expected enriched ~152 MB docker_builder_prune candidate at idx 0, got %+v", rep.Candidates[0])
	}
	for i, c := range rep.Candidates {
		if c.Target == "build_cache" || strings.Contains(c.Category, "|") {
			t.Fatalf("unexpected ghost split candidate[%d]: %+v", i, c)
		}
	}
}

func TestV051_RemoteBackendResolveIncidentOpenReturnsError(t *testing.T) {
	const apiToken = "v051-resolve-outcome-token"

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/incidents/{id}/resolve", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+apiToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		id := r.PathValue("id")
		switch id {
		case "inc-open-verify":
			_ = json.NewEncoder(w).Encode(core.Incident{
				ID:      id,
				Status:  core.IncidentStatusOpen,
				Summary: "Disk 99% full.\n[verification unconfirmed: protected data still uses 99%]",
			})
		case "inc-open-plain":
			_ = json.NewEncoder(w).Encode(core.Incident{
				ID:      id,
				Status:  core.IncidentStatusOpen,
				Summary: "Disk 99% full.",
			})
		default:
			_ = json.NewEncoder(w).Encode(core.Incident{
				ID:      id,
				Status:  core.IncidentStatusResolved,
				Summary: "Cleaned 152 MB.",
			})
		}
	})
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientBlock, err := ssh.MarshalPrivateKey(clientPriv, "test-client")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(clientBlock), 0o600); err != nil {
		t.Fatal(err)
	}

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	sshCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key")
		},
	}
	sshCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				handleMockSSHConn(c, sshCfg, httpSrv.URL, apiToken)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	khPath := filepath.Join(t.TempDir(), "known_hosts")
	prof := remote.RemoteProfile{
		Name:         "test-hub",
		SSHUser:      "vigil",
		SSHHost:      host,
		SSHPort:      port,
		IdentityFile: keyPath,
		HostKeyFP:    ssh.FingerprintSHA256(hostSigner.PublicKey()),
		RemoteURL:    httpSrv.URL,
		TokenMode:    remote.TokenModeCached,
		AuthToken:    apiToken,
	}
	cli, err := remote.NewClient(ctx, prof, remote.DialOptions{
		KnownHostsPath:     khPath,
		TrustHostKeyFn:     func(string, string, string) (bool, error) { return true, nil },
		DisableSSHAgent:    true,
		DisableDefaultKeys: true,
		Timeout:            5 * time.Second,
		KeepAliveInterval:  -1,
	})
	if err != nil {
		t.Fatalf("remote.Connect: %v", err)
	}
	defer cli.Close()

	backend := newRemoteBackend(cli)

	if _, err := backend.ResolveIncident(ctx, "inc-open-verify"); err == nil || !strings.Contains(err.Error(), "verification unconfirmed") {
		t.Fatalf("expected error with verification unconfirmed for still-open incident, got err=%v", err)
	}
	if _, err := backend.ResolveIncident(ctx, "inc-open-plain"); err == nil || !strings.Contains(err.Error(), "remained open") {
		t.Fatalf("expected error for still-open incident without bracketed note, got err=%v", err)
	}
	if out, err := backend.ResolveIncident(ctx, "inc-resolved"); err != nil || !strings.Contains(out, "resolved") {
		t.Fatalf("expected nil error for resolved incident, got out=%q err=%v", out, err)
	}
}
