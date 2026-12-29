package telegram

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
)

func TestCommandsAndFreeTextChat(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	store := newFakeStore()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	today := now.Format("2006-01-02")

	store.spend[today] = &core.DailySpend{
		Date:         today,
		TotalUSD:     0.425,
		TokensIn:     10000,
		TokensOut:    2000,
		CachedTokens: 6500,
		Calls:        12,
	}
	store.vulns = []core.VulnFinding{
		{ID: "v1", CVE: "CVE-2026-1111", KEV: true, CVSS: 9.8, Pkg: "openssl", Version: "3.0.1", Service: "nginx", Exposed: true, Status: core.VulnStatusOpen},
		{ID: "v2", CVE: "CVE-2026-2222", KEV: false, CVSS: 5.5, Pkg: "curl", Version: "8.0.0", Service: "cron", Exposed: false, Status: core.VulnStatusQuarantined},
	}
	agent := &fakeAgent{
		huntResult: &core.Incident{ID: "hunt-1", NodeID: "prod-1", Title: "Clean hunt", Severity: core.SeverityInfo, Status: core.IncidentStatusOpen},
		askReply:   "Everything looks healthy <ok>.",
	}
	hub := &fakeHub{token: "join-tok-xyz"}
	cbs := Callbacks{
		OnGetSurvival: func(_ context.Context) (*core.SurvivalMetrics, error) {
			return &core.SurvivalMetrics{
				NodeID:         "prod-1",
				Status:         core.SurvivalOK,
				PSI:            core.PSISet{CPU: core.PSIStats{SomeAvg10: 1.2}, Mem: core.PSIStats{SomeAvg10: 0.4}, IO: core.PSIStats{SomeAvg10: 2.1}},
				CPUPct:         23.5,
				Load1:          0.85,
				NProc:          4,
				StealPct:       0.3,
				MemTotalBytes:  8 << 30,
				MemAvailBytes:  5 << 30,
				DiskTotalBytes: 100 << 30,
				DiskFreeBytes:  60 << 30,
				DiskPct:        40,
				InodesPct:      12,
				ConntrackCount: 150,
				ConntrackMax:   65536,
				TopCPU:         []core.ProcessUsage{{PID: 123, Name: "nginx", CPUPct: 12.1}},
			}, nil
		},
	}

	bot := newTestBot(t, srv, store, agent, hub, cbs, now)

	sendCmd := func(text string) string {
		srv.resetCalls()
		bot.HandleUpdate(context.Background(), Update{
			UpdateID: 1,
			Message:  privateMsg(1001, 1, text),
		})
		sends := srv.getCalls("sendMessage")
		if len(sends) != 1 {
			t.Fatalf("command %q: expected 1 sendMessage, got %d", text, len(sends))
		}
		out, _ := sends[0].Body["text"].(string)
		return out
	}

	// /status
	out := sendCmd("/status")
	if !strings.Contains(out, "PSI avg10") || !strings.Contains(out, "nginx") || !strings.Contains(out, "Conntrack: 150 / 65536") {
		t.Fatalf("unexpected /status output: %s", out)
	}

	// /hunt
	out = sendCmd("/hunt")
	if agent.huntNode != "prod-1" || !strings.Contains(out, "Clean hunt") {
		t.Fatalf("unexpected /hunt result node=%q out=%s", agent.huntNode, out)
	}

	// /addnode
	out = sendCmd("/addnode edge-1")
	if hub.lastName != "edge-1" ||
		!strings.Contains(out, "--join https://hub.example.com:8443 --token join-tok-xyz --node-name edge-1 --hub-fp SHA256:test-hub-fp") ||
		!strings.Contains(out, "Dreamer0iQ/vigil/main/scripts/install.sh") {
		t.Fatalf("unexpected /addnode output: %s", out)
	}

	// /cost
	out = sendCmd("/cost")
	if !strings.Contains(out, "$0.4250") || !strings.Contains(out, "$2.50") || !strings.Contains(out, "65.0%") {
		t.Fatalf("unexpected /cost output: %s", out)
	}

	// /vulns
	out = sendCmd("/vulns")
	if !strings.Contains(out, "CVE-2026-1111") || !strings.Contains(out, "exposed: 1") {
		t.Fatalf("unexpected /vulns output: %s", out)
	}

	// /ask
	out = sendCmd("/ask why is cpu high?")
	if !strings.Contains(out, "&lt;ok&gt;") {
		t.Fatalf("expected HTML-escaped /ask response, got: %s", out)
	}

	// Free-text chat routed to AskChat
	_ = sendCmd("what happened overnight?")
	if len(agent.askPrompts) != 2 || agent.askPrompts[1] != "what happened overnight?" {
		t.Fatalf("expected free text to route to AskChat, got prompts=%v", agent.askPrompts)
	}

	// /stop
	out = sendCmd("/stop")
	if !agent.canceled || !agent.IsPaused() || !strings.Contains(strings.ToLower(out), "paused") {
		t.Fatalf("expected /stop to cancel and pause agent: canceled=%v paused=%v out=%s", agent.canceled, agent.IsPaused(), out)
	}

	// Daily digest
	srv.resetCalls()
	if err := bot.SendDailyDigest(context.Background()); err != nil {
		t.Fatalf("SendDailyDigest failed: %v", err)
	}
	if sends := srv.getCalls("sendMessage"); len(sends) != 1 || !strings.Contains(sends[0].Body["text"].(string), "Daily Digest") {
		t.Fatalf("expected daily digest message, got %v", sends)
	}
}

func TestHuntCommandAttachesInlineKeyboard(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	st := newFakeStore()
	huntInc := &core.Incident{
		ID:                "inc-hunt-crit",
		NodeID:            "prod-1",
		Title:             "Backdoor detected",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionContain,
		Status:            core.IncidentStatusOpen,
	}
	_ = st.SaveIncident(context.Background(), huntInc)
	agent := &fakeAgent{huntResult: huntInc}
	bot := newTestBot(t, srv, st, agent, nil, Callbacks{}, time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC))

	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message:  privateMsg(1001, 1, "/hunt"),
	})

	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 sendMessage for /hunt, got %d", len(sends))
	}
	rm, ok := sends[0].Body["reply_markup"].(map[string]any)
	if !ok || rm["inline_keyboard"] == nil {
		t.Fatalf("expected /hunt finding to include inline keyboard reply_markup, got %#v", sends[0].Body["reply_markup"])
	}
	persisted, _ := st.GetIncident(context.Background(), "inc-hunt-crit")
	if persisted.TGMessageID == 0 {
		t.Fatal("expected /hunt to persist TGMessageID for in-place follow-up edits")
	}
}

type fakeBudgetRouter struct {
	mu     sync.RWMutex
	budget float64
}

func (f *fakeBudgetRouter) Status(_ context.Context) core.ProviderStatus {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return core.ProviderStatus{DailyBudgetUSD: f.budget}
}

func TestDynamicDailyBudgetFromRouterStatus(t *testing.T) {
	srv := newMockTGServer(t, "tok-budget")
	st := newFakeStore()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	today := now.Format("2006-01-02")
	st.spend[today] = &core.DailySpend{Date: today, TotalUSD: 1.25, Calls: 5, TokensIn: 1000, CachedTokens: 500, TokensOut: 200}

	liveRouter := &fakeBudgetRouter{budget: 7.50}
	bot := New(Options{
		Config:      config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}},
		Client:      NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		Store:       st,
		Router:      liveRouter,
		DailyBudget: 2.00, // stale startup value
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:         func() time.Time { return now },
	})

	bot.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, "/cost")})
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 || !strings.Contains(sends[0].Body["text"].(string), "$7.50") {
		t.Fatalf("expected /cost to show live router budget $7.50, got %+v", sends)
	}

	// Simulate live hot-reload of daily budget and verify digest reflects new value immediately.
	liveRouter.mu.Lock()
	liveRouter.budget = 12.00
	liveRouter.mu.Unlock()

	srv.resetCalls()
	if err := bot.SendDailyDigest(context.Background()); err != nil {
		t.Fatalf("SendDailyDigest: %v", err)
	}
	sends = srv.getCalls("sendMessage")
	if len(sends) != 1 || !strings.Contains(sends[0].Body["text"].(string), "$12.00") {
		t.Fatalf("expected SendDailyDigest to show hot-reloaded budget $12.00, got %+v", sends)
	}
}

func TestMultiNodeHuntAskAndPerChatHistoryIsolation(t *testing.T) {
	// 1) Multi-node /hunt [node] and /ask [@node] <question>
	srv := newMockTGServer(t, "tok-multi")
	st := newFakeStore()
	fa := &fakeAgent{
		huntResult: &core.Incident{ID: "hunt-msk", NodeID: "msk-node-1", Title: "Hunt ok", Severity: core.SeverityInfo, Status: core.IncidentStatusOpen},
		askReply:   "disk is 91% full on /var/log",
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	bot := newTestBot(t, srv, st, fa, nil, Callbacks{}, now)

	// /hunt msk-node-1 routes to msk-node-1
	bot.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, "/hunt msk-node-1")})
	if fa.huntNode != "msk-node-1" {
		t.Fatalf("/hunt msk-node-1 routed to %q, want msk-node-1", fa.huntNode)
	}
	// /hunt @eu-node-2 also strips optional @ prefix
	bot.HandleUpdate(context.Background(), Update{UpdateID: 2, Message: privateMsg(1001, 2, "/hunt @eu-node-2")})
	if fa.huntNode != "eu-node-2" {
		t.Fatalf("/hunt @eu-node-2 routed to %q, want eu-node-2", fa.huntNode)
	}
	// /hunt without arg defaults to b.nodeID ("prod-1")
	bot.HandleUpdate(context.Background(), Update{UpdateID: 3, Message: privateMsg(1001, 3, "/hunt")})
	if fa.huntNode != "prod-1" {
		t.Fatalf("/hunt default routed to %q, want prod-1", fa.huntNode)
	}

	// /ask @msk-node-1 why is disk full?
	bot.HandleUpdate(context.Background(), Update{UpdateID: 4, Message: privateMsg(1001, 4, "/ask @msk-node-1 why is disk full?")})
	// /ask without @node defaults to b.nodeID ("prod-1")
	bot.HandleUpdate(context.Background(), Update{UpdateID: 5, Message: privateMsg(1001, 5, "/ask check cpu")})
	// /ask @msk-node-1 without question returns usage hint without calling AskChat
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{UpdateID: 6, Message: privateMsg(1001, 6, "/ask @msk-node-1")})
	usageSends := srv.getCalls("sendMessage")
	if len(usageSends) != 1 || !strings.Contains(usageSends[0].Body["text"].(string), "Usage:") {
		t.Fatalf("expected usage hint for /ask @node without question, got %+v", usageSends)
	}

	if len(fa.askNodes) != 2 || fa.askNodes[0] != "msk-node-1" || fa.askNodes[1] != "prod-1" {
		t.Fatalf("askNodes = %v, want [msk-node-1 prod-1]", fa.askNodes)
	}
	if len(fa.askPrompts) != 2 || fa.askPrompts[0] != "why is disk full?" || fa.askPrompts[1] != "check cpu" {
		t.Fatalf("askPrompts = %v, want [why is disk full?, check cpu]", fa.askPrompts)
	}

	// 2) End-to-end per-chat /ask history isolation via real agent.Engine + agent.WithChatScope.
	var mu sync.Mutex
	var llmCalls [][]map[string]any
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rawMsgs, _ := body["messages"].([]any)
		msgs := make([]map[string]any, 0, len(rawMsgs))
		for _, item := range rawMsgs {
			if m, ok := item.(map[string]any); ok {
				msgs = append(msgs, m)
			}
		}
		mu.Lock()
		llmCalls = append(llmCalls, msgs)
		idx := len(llmCalls)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ans-%d"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`, idx)
	}))
	defer llmSrv.Close()

	memStore := store.NewMemoryStore()
	defer memStore.Close()
	router := llm.NewRouter(config.ProviderConfig{Preset: "custom", BaseURL: llmSrv.URL, Model: "m"}, memStore)
	realEng := agent.New(router, nil, memStore, bus.New())

	srvChat := newMockTGServer(t, "tok-chat-iso")
	botIso := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srvChat.tokenStr,
			AllowedChatIDs: []int64{1001, 2002},
		},
		Client: NewClient(srvChat.tokenStr, WithBaseURL(srvChat.server.URL)),
		Store:  memStore,
		Agent:  realEng,
		NodeID: "prod-1",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	// Chat 1001 asks on @msk-node-1
	botIso.HandleUpdate(context.Background(), Update{UpdateID: 10, Message: privateMsg(1001, 1, "/ask @msk-node-1 secret-alpha")})
	// Chat 2002 asks on the SAME @msk-node-1 — must NOT see Chat 1001's history
	botIso.HandleUpdate(context.Background(), Update{UpdateID: 11, Message: privateMsg(2002, 2, "/ask @msk-node-1 question-beta")})
	// Chat 1001 follows up on @msk-node-1 — MUST see its own history
	botIso.HandleUpdate(context.Background(), Update{UpdateID: 12, Message: privateMsg(1001, 3, "/ask @msk-node-1 followup-alpha")})

	mu.Lock()
	defer mu.Unlock()
	if len(llmCalls) != 3 {
		t.Fatalf("expected 3 LLM calls, got %d", len(llmCalls))
	}
	if len(llmCalls[1]) != 2 {
		t.Fatalf("chat 2002 should have isolated history (2 msgs), got %d: %+v", len(llmCalls[1]), llmCalls[1])
	}
	if len(llmCalls[2]) != 4 {
		t.Fatalf("chat 1001 follow-up should keep its own history (4 msgs), got %d: %+v", len(llmCalls[2]), llmCalls[2])
	}
}

func TestRussianStatusZeroLeakedEnglishLabels(t *testing.T) {
	srv := newMockTGServer(t, "tok-ru-status")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	bot := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srv.tokenStr,
			AllowedChatIDs: []int64{1001},
			Lang:           "ru",
		},
		Client: NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		NodeID: "msk-1",
		Callbacks: Callbacks{
			OnGetSurvival: func(context.Context) (*core.SurvivalMetrics, error) {
				return &core.SurvivalMetrics{
					NodeID:          "msk-1",
					Status:          core.SurvivalPressure,
					CPUPct:          64.2,
					Load1:           2.1,
					Load5:           1.8,
					Load15:          1.5,
					NProc:           4,
					MemTotalBytes:   8 * 1024 * 1024 * 1024,
					MemAvailBytes:   1536 * 1024 * 1024,
					MemLeakMBPerMin: 12.5,
					ETAOMMMin:       45,
					DiskPct:         88.5,
					DiskFreeBytes:   10 * 1024 * 1024 * 1024,
					DiskETAFullDays: 3.5,
					InodesPct:       41.2,
					ConntrackCount:  1200,
					ConntrackMax:    65536,
					FileNR:          4096,
					FileMax:         100000,
				}, nil
			},
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	bot.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, "/status")})
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 sendMessage for /status, got %d", len(sends))
	}
	text, _ := sends[0].Body["text"].(string)

	for _, want := range []string{"Статус узла:", "Свободно ОЗУ:", "ГБ", "утечка +12.5 МБ/мин", "до OOM ~45 мин", "Диск:", "свободно 10.0 ГБ", "до заполнения ~3.5 дн", "Иноды: 41.2%", "Файлы:"} {
		if !strings.Contains(text, want) {
			t.Errorf("Russian /status missing localized %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{"leak", "ETA OOM", "Inodes", " GB"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("Russian /status leaked English label %q:\n%s", forbidden, text)
		}
	}
}

type fakeHubWithTLS struct {
	fakeHub
	tlsFP string
}

func (f *fakeHubWithTLS) TLSFingerprint() string { return f.tlsFP }

func writeTestCACert(t *testing.T, path string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vigil-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

func TestAddNodeParityWithSudoAndTLSFingerprint(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")

	runAddNode := func(opts Options) string {
		srv.resetCalls()
		opts.Config = config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}}
		opts.Client = NewClient(srv.tokenStr, WithBaseURL(srv.server.URL))
		opts.HubURL = "wss://hub.example.com:8443"
		opts.HubFingerprint = "SHA256:hub-ed25519-fp"
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		if opts.Hub == nil {
			opts.Hub = &fakeHub{token: "join-tok-42"}
		}
		b := New(opts)
		b.HandleUpdate(context.Background(), Update{
			UpdateID: 1,
			Message:  privateMsg(1001, 1, "/addnode prod-eu-1"),
		})
		sends := srv.getCalls("sendMessage")
		if len(sends) != 1 {
			t.Fatalf("expected 1 sendMessage, got %d", len(sends))
		}
		text, _ := sends[0].Body["text"].(string)
		return text
	}

	const wantPrefix = "curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sudo sh -s -- --join wss://hub.example.com:8443 --token join-tok-42 --node-name prod-eu-1 --hub-fp SHA256:hub-ed25519-fp"

	t.Run("explicit_HubTLSFingerprint_option", func(t *testing.T) {
		out := runAddNode(Options{
			HubTLSFingerprint: "SHA256:ca-pin-explicit",
		})
		want := wantPrefix + " --tls-fp SHA256:ca-pin-explicit"
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output:\n%s", want, out)
		}
	})

	t.Run("ca_crt_file_and_dir_and_tls_crt_sibling", func(t *testing.T) {
		dir := t.TempDir()
		caPath := filepath.Join(dir, "ca.crt")
		tlsPath := filepath.Join(dir, "tls.crt")
		wantFP := writeTestCACert(t, caPath)
		// Write a distinct leaf cert to tls.crt to verify sibling ca.crt is preferred.
		_ = writeTestCACert(t, tlsPath)

		for _, tc := range []struct {
			name string
			path string
		}{
			{"direct_ca_crt", caPath},
			{"tls_dir", dir},
			{"tls_crt_prefers_sibling_ca_crt", tlsPath},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := runAddNode(Options{HubTLSCertPath: tc.path})
				want := wantPrefix + " --tls-fp " + wantFP
				if !strings.Contains(out, want) {
					t.Fatalf("expected %q in output:\n%s", want, out)
				}
			})
		}
	})

	t.Run("callback_and_hub_interface_fallback", func(t *testing.T) {
		outCB := runAddNode(Options{
			Callbacks: Callbacks{
				OnGetHubTLSFingerprint: func() string { return "SHA256:from-callback" },
			},
		})
		if !strings.Contains(outCB, wantPrefix+" --tls-fp SHA256:from-callback") {
			t.Fatalf("callback TLS FP missing:\n%s", outCB)
		}

		outHub := runAddNode(Options{
			Hub: &fakeHubWithTLS{
				fakeHub: fakeHub{token: "join-tok-42"},
				tlsFP:   "SHA256:from-hub-iface",
			},
		})
		if !strings.Contains(outHub, wantPrefix+" --tls-fp SHA256:from-hub-iface") {
			t.Fatalf("hub interface TLS FP missing:\n%s", outHub)
		}
	})

	t.Run("omits_tls_fp_when_unavailable_but_keeps_sudo", func(t *testing.T) {
		out := runAddNode(Options{})
		if !strings.Contains(out, wantPrefix) {
			t.Fatalf("expected sudo sh -s -- join command:\n%s", out)
		}
		if strings.Contains(out, "--tls-fp") {
			t.Fatalf("unexpected --tls-fp when no CA pin is configured:\n%s", out)
		}
	})
}

func TestBotAutoCommandAuthorizedLocalizedAndHelp(t *testing.T) {
	var (
		mu       sync.Mutex
		sentText []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			if txt, ok := body["text"].(string); ok {
				sentText = append(sentText, txt)
			}
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
	}))
	defer srv.Close()

	enabled := false
	setCalls := 0
	var history []bool
	aiMode := "balanced"
	var aiModeHistory []string

	newBot := func(lang string) *Bot {
		return New(Options{
			Config: config.TelegramConfig{BotToken: "tok-auto", AllowedChatIDs: []int64{1001}, Lang: lang},
			Client: NewClient("tok-auto", WithBaseURL(srv.URL)),
			NodeID: "hub-de-1",
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Callbacks: Callbacks{
				OnGetAutonomousMode: func() bool { return enabled },
				OnSetAutonomousMode: func(_ context.Context, next bool) error {
					setCalls++
					enabled = next
					history = append(history, next)
					return nil
				},
				OnGetAIMode: func() string { return aiMode },
				OnSetAIMode: func(_ context.Context, mode string) error {
					aiMode = mode
					aiModeHistory = append(aiModeHistory, mode)
					return nil
				},
			},
		})
	}

	ctx := context.Background()
	botEN := newBot("en")

	// Unauthorized chat ignored.
	botEN.HandleUpdate(ctx, Update{
		UpdateID: 1,
		Message:  privateMsg(9999, 1, "/auto on"),
	})
	if setCalls != 0 || len(sentText) != 0 {
		t.Fatalf("unauthorized /auto call must be ignored cleanly")
	}

	// Status OFF.
	botEN.HandleUpdate(ctx, Update{
		UpdateID: 2,
		Message:  privateMsg(1001, 2, "/auto status"),
	})
	// Turn ON.
	botEN.HandleUpdate(ctx, Update{
		UpdateID: 3,
		Message:  privateMsg(1001, 3, "/auto on"),
	})
	// RU status + /help.
	botRU := newBot("ru")
	botRU.HandleUpdate(ctx, Update{
		UpdateID: 4,
		Message:  privateMsg(1001, 4, "/autonomous"),
	})
	botRU.HandleUpdate(ctx, Update{
		UpdateID: 5,
		Message:  privateMsg(1001, 5, "/auto off"),
	})
	botRU.HandleUpdate(ctx, Update{
		UpdateID: 6,
		Message:  privateMsg(1001, 6, "/help"),
	})

	mu.Lock()
	defer mu.Unlock()
	if len(sentText) != 5 {
		t.Fatalf("expected 5 sent messages, got %d: %+v", len(sentText), sentText)
	}
	if !strings.Contains(sentText[0], "OFF (Supervised)") {
		t.Fatalf("expected EN status OFF, got %q", sentText[0])
	}
	if !strings.Contains(sentText[1], "ENABLED") || len(history) != 2 || !history[0] {
		t.Fatalf("expected EN /auto on to enable mode, sent=%q history=%v", sentText[1], history)
	}
	if !strings.Contains(sentText[2], "ВКЛ") {
		t.Fatalf("expected RU status ON, got %q", sentText[2])
	}
	if !strings.Contains(sentText[3], "ВЫКЛЮЧЁН") || enabled || setCalls != 2 || history[1] {
		t.Fatalf("expected RU /auto off to disable mode, sent=%q enabled=%v calls=%d history=%v", sentText[3], enabled, setCalls, history)
	}
	if !strings.Contains(sentText[4], "/auto [status|on|off]") {
		t.Fatalf("expected /help to document /auto command, got %q", sentText[4])
	}
	if !strings.Contains(sentText[4], "/mode [status|eco|balanced|deep]") {
		t.Fatalf("expected /help to document /mode command, got %q", sentText[4])
	}

	// Test /mode EN + RU + invalid usage.
	mu.Unlock()
	botEN.HandleUpdate(ctx, Update{UpdateID: 7, Message: privateMsg(1001, 7, "/mode status")})
	botEN.HandleUpdate(ctx, Update{UpdateID: 8, Message: privateMsg(1001, 8, "/mode eco")})
	botRU.HandleUpdate(ctx, Update{UpdateID: 9, Message: privateMsg(1001, 9, "/aimode deep")})
	botEN.HandleUpdate(ctx, Update{UpdateID: 10, Message: privateMsg(1001, 10, "/mode turbo")})
	mu.Lock()
	if len(sentText) != 9 {
		t.Fatalf("expected 9 total sent messages, got %d: %+v", len(sentText), sentText)
	}
	if !strings.Contains(sentText[5], "BALANCED") || !strings.Contains(sentText[6], "ECO") || !strings.Contains(sentText[7], "DEEP") || !strings.Contains(sentText[8], "/mode [status|eco|balanced|deep]") {
		t.Fatalf("unexpected /mode replies: %+v", sentText[5:])
	}
	if len(aiModeHistory) != 2 || aiModeHistory[0] != "eco" || aiModeHistory[1] != "deep" {
		t.Fatalf("aiModeHistory = %v, want [eco deep]", aiModeHistory)
	}
}

func TestInstallScriptURLForVersion(t *testing.T) {
	cases := []struct {
		name string
		ver  string
		want string
	}{
		{"empty", "", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"dev", "dev", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"whitespace_dev", "  dev  ", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"pinned_release", "v0.5.4", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v0.5.4/scripts/install.sh"},
		{"pinned_prerelease", "v1.2.3-rc.1", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v1.2.3-rc.1/scripts/install.sh"},
		{"invalid_no_v", "0.5.4", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"invalid_branch", "main", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"invalid_injection", "v0.5.4;id", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := installScriptURLForVersion(tc.ver); got != tc.want {
				t.Fatalf("installScriptURLForVersion(%q) = %q, want %q", tc.ver, got, tc.want)
			}
		})
	}
}

func TestAddNodePinsBuildVersionURL(t *testing.T) {
	srv := newMockTGServer(t, "tok-addnode-ver")
	for _, tc := range []struct {
		name    string
		version string
		wantURL string
	}{
		{"pinned_semver", "v0.5.4", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v0.5.4/scripts/install.sh"},
		{"pinned_prerelease", "v0.6.0-rc.2", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/v0.6.0-rc.2/scripts/install.sh"},
		{"dev_fallback", "dev", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"empty_fallback", "", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
		{"invalid_fallback", "v0.5.4-bad/ref", "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv.resetCalls()
			b := New(Options{
				Config:         config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}},
				Client:         NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
				Hub:            &fakeHub{token: "join-tok-99"},
				HubURL:         "wss://hub.example.com:8443",
				HubFingerprint: "SHA256:hub-ed25519-fp",
				BuildVersion:   tc.version,
				Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
			})
			b.HandleUpdate(context.Background(), Update{
				UpdateID: 1,
				Message:  privateMsg(1001, 1, "/addnode edge-pin"),
			})
			sends := srv.getCalls("sendMessage")
			if len(sends) != 1 {
				t.Fatalf("expected 1 sendMessage, got %d", len(sends))
			}
			text, _ := sends[0].Body["text"].(string)
			wantPrefix := "curl -fsSL " + tc.wantURL + " | sudo sh -s --"
			if !strings.Contains(text, wantPrefix) {
				t.Fatalf("expected %q in /addnode reply:\n%s", wantPrefix, text)
			}
		})
	}
}
