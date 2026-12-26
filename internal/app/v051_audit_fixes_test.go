package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/updater"
	"vigil/internal/web"
)

func TestV051IPv6ContainmentAndAutoBanFallback(t *testing.T) {
	ctx := context.Background()

	newGuardWithOwner := func(ownerIP string) *policy.Guard {
		g := policy.NewGuard(config.DefaultConfig())
		g.SetActiveSSHIPsFunc(func() []string { return nil })
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
		g.SetTailscaleActiveFunc(func() bool { return false })
		if ownerIP != "" {
			g.WhitelistOwnerIP(ownerIP, time.Hour, "test owner")
		}
		return g
	}

	t.Run("tryAutoBanSSHBrute_single_ipv6_and_slash64_cidr", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			id      string
			fp      string
			rawIP   string
			srcIP   string
			wantBan string
		}{
			{
				name:    "single_concrete_ipv6",
				id:      "inc-v6-single",
				fp:      "ssh_brute:vps-1:2001:db8:aaaa:1::/64",
				rawIP:   "2001:db8:aaaa:1::77",
				srcIP:   "2001:db8:aaaa:1::77",
				wantBan: "2001:db8:aaaa:1::77",
			},
			{
				name:    "rotating_ipv6_slash64_cidr",
				id:      "inc-v6-cidr",
				fp:      "ssh_brute:vps-1:2001:db8:bbbb:2::/64",
				rawIP:   "2001:db8:bbbb:2::/64",
				srcIP:   "2001:db8:bbbb:2::11",
				wantBan: "2001:db8:bbbb:2::/64",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mem := store.NewMemoryStore()
				cfg := config.DefaultConfig()
				cfg.NodeName = "vps-1"
				var banned string
				reg := newV050BanTools(func(_ context.Context, args json.RawMessage) (string, error) {
					var m map[string]any
					_ = json.Unmarshal(args, &m)
					banned, _ = m["ip"].(string)
					return `{"ok":true}`, nil
				}, nil)
				a := &App{
					cfg: cfg,
					sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: newGuardWithOwner("")},
					routedEngine: &hubRoutingEngine{
						baseTools: reg,
						localNode: "vps-1",
						store:     mem,
					},
				}
				ev, _ := json.Marshal(map[string]any{"ip": tc.rawIP, "source_ip": tc.srcIP, "failures": 25})
				inc := &core.Incident{
					ID:          tc.id,
					NodeID:      "vps-1",
					Source:      "ddos_logs",
					Title:       "SSH brute-force",
					Severity:    core.SeverityHigh,
					Status:      core.IncidentStatusOpen,
					Fingerprint: tc.fp,
					Evidence:    string(ev),
					CreatedAt:   time.Now().UTC(),
					UpdatedAt:   time.Now().UTC(),
				}
				_ = mem.SaveIncident(ctx, inc)

				a.triageDeterministic(ctx, inc)

				stored, _ := mem.GetIncident(ctx, tc.id)
				if stored.Status != core.IncidentStatusContained {
					t.Fatalf("status = %q, want contained", stored.Status)
				}
				if banned != tc.wantBan {
					t.Fatalf("banned = %q, want %q", banned, tc.wantBan)
				}
			})
		}
	})

	t.Run("tryAutoBanSSHBrute_falls_back_to_concrete_source_ip_when_slash64_contains_owner", func(t *testing.T) {
		mem := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.NodeName = "vps-1"
		// Owner lives at ::1 inside the same /64 as attacker ::99.
		guard := newGuardWithOwner("2001:db8:cccc:3::1")

		var csCalls []string
		reg := newV050BanTools(func(_ context.Context, args json.RawMessage) (string, error) {
			var m map[string]any
			_ = json.Unmarshal(args, &m)
			ip, _ := m["ip"].(string)
			csCalls = append(csCalls, ip)
			return `{"ok":true}`, nil
		}, nil)

		a := &App{
			cfg: cfg,
			sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: guard},
			routedEngine: &hubRoutingEngine{
				baseTools: reg,
				localNode: "vps-1",
				store:     mem,
			},
		}

		inc := &core.Incident{
			ID:          "inc-v6-fallback",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:2001:db8:cccc:3::/64",
			Evidence:    `{"ip":"2001:db8:cccc:3::/64","source_ip":"2001:db8:cccc:3::99","source_ips":["2001:db8:cccc:3::1","2001:db8:cccc:3::99"],"failures":25}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		_ = mem.SaveIncident(ctx, inc)

		a.triageDeterministic(ctx, inc)

		stored, _ := mem.GetIncident(ctx, inc.ID)
		if stored.Status != core.IncidentStatusContained {
			t.Fatalf("expected fallback ban to concrete source_ip, status=%q", stored.Status)
		}
		if len(csCalls) != 1 || csCalls[0] != "2001:db8:cccc:3::99" {
			t.Fatalf("expected single ban call on concrete fallback IP, got %v", csCalls)
		}

		// When source_ip ITSELF is the owner IP, auto-ban must fail closed and leave incident open!
		incOwnerSrc := &core.Incident{
			ID:          "inc-v6-owner-src",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:2001:db8:cccc:3::/64",
			Evidence:    `{"ip":"2001:db8:cccc:3::/64","source_ip":"2001:db8:cccc:3::1","failures":25}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		_ = mem.SaveIncident(ctx, incOwnerSrc)
		csCalls = nil
		a.triageDeterministic(ctx, incOwnerSrc)
		storedOwner, _ := mem.GetIncident(ctx, incOwnerSrc.ID)
		if storedOwner.Status != core.IncidentStatusOpen || len(csCalls) != 0 {
			t.Fatalf("owner concrete source_ip must never be banned: status=%q calls=%v", storedOwner.Status, csCalls)
		}
	})

	t.Run("BuildRemoteActionRequest_accepts_ipv6_single_and_slash64", func(t *testing.T) {
		for _, tc := range []struct {
			fp     string
			ev     string
			wantIP string
		}{
			{
				fp:     "ssh_brute:edge-1:2001:db8:dddd:4::/64",
				ev:     `{"ip":"2001:db8:dddd:4::12"}`,
				wantIP: "2001:db8:dddd:4::12",
			},
			{
				fp:     "http_flood:edge-1:2001:db8:eeee:5::/64",
				ev:     `{"ip":"2001:db8:eeee:5::/64","source_ip":"2001:db8:eeee:5::1"}`,
				wantIP: "2001:db8:eeee:5::/64",
			},
			{
				fp:     "ssh_brute:edge-1:2001:db8:ffff:6::/64",
				ev:     `{}`,
				wantIP: "2001:db8:ffff:6::/64",
			},
		} {
			inc := &core.Incident{
				ID:          "inc-rem-" + tc.wantIP,
				NodeID:      "edge-1",
				Source:      "ddos_logs",
				Fingerprint: tc.fp,
				Evidence:    tc.ev,
			}
			req, st, err := BuildRemoteActionRequest(inc, core.ActionContain)
			if err != nil {
				t.Fatalf("BuildRemoteActionRequest(%s): %v", tc.fp, err)
			}
			if st != core.IncidentStatusContained || req.Action != "firewall_action" || req.Params["ip"] != tc.wantIP {
				t.Fatalf("BuildRemoteActionRequest(%s) = (%+v, %q), want ip=%q", tc.fp, req, st, tc.wantIP)
			}
		}

		// PolicyGuard error still stops fallback without swallowing error.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !isPolicyBlockError(errors.New("policy denied: " + policy.ErrAntiLockout.Error())) {
				t.Error("expected isPolicyBlockError true")
			}
		}()
		wg.Wait()
	})
}

func TestV051ListenDropsDeterministicTriage(t *testing.T) {
	// Even though Title mentions SYN_RECV=0, survival:*:listen_drops MUST triage as VerdictMisconfig + ActionNone,
	// NOT VerdictAttack syn_flood.
	inc := &core.Incident{
		ID:          "inc-listen-drops-1",
		NodeID:      "edge-1",
		Source:      "survival",
		Title:       "TCP listen queue drops on edge-1 (ListenDrops=+150, ListenOverflows=+150, SYN_RECV=0)",
		Severity:    core.SeverityWarn,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "survival:edge-1:listen_drops",
		Evidence:    `{"resource":"listen_drops","syn_recv":0,"listen_drops_delta":150}`,
	}
	applyDeterministicTriage(inc)
	if inc.Verdict != core.VerdictMisconfig || inc.RecommendedAction != core.ActionNone || inc.CanResolve {
		t.Fatalf("listen_drops triage = (%q, %q, canResolve=%v), want (misconfig, none, false)", inc.Verdict, inc.RecommendedAction, inc.CanResolve)
	}
	if inc.Severity != core.SeverityWarn {
		t.Fatalf("severity = %q, want warn", inc.Severity)
	}
	if inc.ProposedPlan == "" || inc.Summary == "" {
		t.Fatalf("expected non-empty summary and proposed plan: summary=%q plan=%q", inc.Summary, inc.ProposedPlan)
	}
}

func TestV051AppAnalyzeIncidentRaceReturnsConflictWithoutEvent(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	now := time.Now().UTC()
	_ = mem.SaveIncident(ctx, &core.Incident{
		ID: "inc-app-race-1", NodeID: "edge-1", Source: "ddos_logs",
		Title: "SSH brute", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen,
		Summary: "resolving summary", CreatedAt: now, UpdatedAt: now,
	})

	cfg := config.DefaultConfig()
	cfg.Provider.APIKey = "sk-test"

	eng := &v050TestAgentEngine{
		triageFn: func(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
			// Simulate concurrent ClaimIncidentForResolve winning before triage persists.
			if claimed, err := mem.ClaimIncidentForResolve(ctx, inc.ID); err != nil || !claimed {
				t.Fatalf("ClaimIncidentForResolve = (%v, %v)", claimed, err)
			}
			_, _ = mem.SaveResolvingSummary(ctx, inc.ID, "resolving summary", now.Add(time.Second))
			cp := *inc
			cp.Summary = "STALE TRIAGE"
			return &cp, nil
		},
	}

	a := &App{
		cfg:          cfg,
		sub:          &Subsystems{Config: cfg, Store: mem, Bus: evBus},
		routedEngine: &hubRoutingEngine{inner: eng, store: mem, bus: evBus},
	}
	_, err := a.AnalyzeIncident(ctx, "inc-app-race-1")
	if !errors.Is(err, web.ErrIncidentNotAnalyzable) {
		t.Fatalf("expected ErrIncidentNotAnalyzable on mid-flight resolve race, got %v", err)
	}
	got, _ := mem.GetIncident(ctx, "inc-app-race-1")
	if got.Summary != "resolving summary" || got.Status != core.IncidentStatusResolving {
		t.Fatalf("stale App.AnalyzeIncident mutated resolving incident: %+v", got)
	}
	select {
	case ev := <-subCh:
		t.Fatalf("expected no incident_updated event after lost CAS, got %+v", ev)
	default:
	}
}

func TestV051PassiveUpdateNotificationAndOverviewStatus(t *testing.T) {
	ctx := context.Background()
	origVer := BuildVersion()
	SetBuildVersion("v0.5.0")
	t.Cleanup(func() { SetBuildVersion(origVer) })

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", srv.URL+"/Dreamer0iQ/vigil/releases/tag/v0.5.1")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	cli := updater.NewClient()
	cli.BaseURL = srv.URL
	cli.AllowTestURL = true

	mem := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.Telegram.Lang = "ru"

	var sent []string
	a := &App{
		cfg: cfg,
		sub: &Subsystems{Config: cfg, Store: mem},
		tgTextFn: func(_ context.Context, text string) error {
			sent = append(sent, text)
			return nil
		},
	}

	// 1st run sends Russian Telegram notification and persists notified_update_version baseline.
	a.checkAndNotifyUpdate(ctx, cli)
	if len(sent) != 1 || !strings.Contains(sent[0], "v0.5.1") || !strings.Contains(sent[0], "sudo vigil upd") {
		t.Fatalf("unexpected Telegram update notification: %v", sent)
	}
	cur, latest, avail := a.UpdateStatus()
	if cur != "v0.5.0" || latest != "v0.5.1" || !avail {
		t.Fatalf("UpdateStatus = (%q, %q, %v), want (v0.5.0, v0.5.1, true)", cur, latest, avail)
	}

	// 2nd run for same latest version does NOT duplicate Telegram message.
	a.checkAndNotifyUpdate(ctx, cli)
	if len(sent) != 1 {
		t.Fatalf("expected deduplicated notification count 1, got %d (%v)", len(sent), sent)
	}

	// dev build suppresses UpdateStatus update_available.
	SetBuildVersion("dev")
	_, _, availDev := a.UpdateStatus()
	if availDev {
		t.Fatal("dev build must not advertise update_available")
	}
}
