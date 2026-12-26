package collector

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestV051IPv6ContainmentConcreteVsRotatingSlash64(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	newTestGuard := func() *policy.Guard {
		g := policy.NewGuard(config.DefaultConfig())
		g.SetActiveSSHIPsFunc(func() []string { return nil })
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
		g.SetTailscaleActiveFunc(func() bool { return false })
		return g
	}

	t.Run("ssh_brute_single_ipv6_reports_concrete_ip_rotating_reports_slash64", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, newTestGuard(), nil, nil)

		// 1. Single IPv6 attacker: 20 failures from 1 address -> RawData["ip"] is concrete IP, Fingerprint uses /64.
		var singleLines []string
		for i := 0; i < 20; i++ {
			singleLines = append(singleLines, fmt.Sprintf("Dec 26 12:00:%02d edge-1 sshd[100]: Failed publickey for root from 2001:db8:1111:2222::55 port %d ssh2: ED25519 SHA256:bad", i%60, 40000+i))
		}
		sigs, _ := dc.AnalyzeSSHLogLines(singleLines, t0)
		if len(sigs) != 1 {
			t.Fatalf("expected 1 ssh_brute signal for single IPv6, got %+v", sigs)
		}
		s := sigs[0]
		if s.Fingerprint != "ssh_brute:edge-1:2001:db8:1111:2222::/64" {
			t.Fatalf("fingerprint = %q, want ssh_brute:edge-1:2001:db8:1111:2222::/64", s.Fingerprint)
		}
		if s.RawData["ip"] != "2001:db8:1111:2222::55" {
			t.Fatalf("single IPv6 attacker should report concrete RawData[ip]=2001:db8:1111:2222::55, got %v", s.RawData["ip"])
		}
		if s.RawData["cidr"] != "2001:db8:1111:2222::/64" || s.RawData["distinct_source_ips"] != 1 {
			t.Fatalf("expected cidr metadata with distinct_source_ips=1, got %+v", s.RawData)
		}

		// 2. Rotating IPv6 addresses in a second /64 -> RawData["ip"] becomes /64 CIDR while keeping concrete source_ip/source_ips.
		var rotLines []string
		for i := 0; i < 20; i++ {
			ip := fmt.Sprintf("2001:db8:3333:4444::%x", (i%4)+1)
			rotLines = append(rotLines, fmt.Sprintf("Dec 26 12:00:%02d edge-1 sshd[101]: Failed password for admin from %s port %d ssh2", i%60, ip, 50000+i))
		}
		rotSigs, _ := dc.AnalyzeSSHLogLines(rotLines, t0.Add(time.Second))
		if len(rotSigs) != 1 {
			t.Fatalf("expected 1 ssh_brute signal for rotating IPv6 /64, got %+v", rotSigs)
		}
		rs := rotSigs[0]
		if rs.Fingerprint != "ssh_brute:edge-1:2001:db8:3333:4444::/64" {
			t.Fatalf("fingerprint = %q", rs.Fingerprint)
		}
		if rs.RawData["ip"] != "2001:db8:3333:4444::/64" {
			t.Fatalf("rotating IPv6 /64 attacker should report RawData[ip]=2001:db8:3333:4444::/64, got %v", rs.RawData["ip"])
		}
		if rs.RawData["distinct_source_ips"] != 4 {
			t.Fatalf("distinct_source_ips = %v, want 4", rs.RawData["distinct_source_ips"])
		}
		srcIP, _ := rs.RawData["source_ip"].(string)
		if !strings.HasPrefix(srcIP, "2001:db8:3333:4444::") || strings.Contains(srcIP, "/") {
			t.Fatalf("expected concrete source_ip inside /64, got %q", srcIP)
		}
		srcList, ok := rs.RawData["source_ips"].([]string)
		if !ok || len(srcList) != 4 {
			t.Fatalf("expected source_ips len=4, got %#v", rs.RawData["source_ips"])
		}
	})

	t.Run("http_flood_single_ipv6_vs_rotating_slash64", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, newTestGuard(), nil, nil)

		var lines []string
		for i := 0; i < 130; i++ {
			lines = append(lines, fmt.Sprintf(`2001:db8:7777:8888::1 - - [26/Dec/2026:12:00:%02d +0000] "GET /api/a HTTP/1.1" 200 128`, i%10))
		}
		for i := 0; i < 130; i++ {
			lines = append(lines, fmt.Sprintf(`2001:db8:9999:aaaa::%x - - [26/Dec/2026:12:00:%02d +0000] "GET /api/b HTTP/1.1" 200 128`, (i%3)+1, i%10))
		}
		sigs := dc.AnalyzeAccessLogLines(lines, t0.Add(9*time.Second))
		byFP := map[string]core.Signal{}
		for _, s := range sigs {
			byFP[s.Fingerprint] = s
		}
		single, ok1 := byFP["http_flood:edge-1:2001:db8:7777:8888::/64"]
		rot, ok2 := byFP["http_flood:edge-1:2001:db8:9999:aaaa::/64"]
		if !ok1 || !ok2 {
			t.Fatalf("expected both IPv6 http_flood signals, got %+v", sigs)
		}
		if single.RawData["ip"] != "2001:db8:7777:8888::1" {
			t.Fatalf("single IPv6 http_flood RawData[ip] = %v, want 2001:db8:7777:8888::1", single.RawData["ip"])
		}
		if rot.RawData["ip"] != "2001:db8:9999:aaaa::/64" || rot.RawData["distinct_source_ips"] != 3 {
			t.Fatalf("rotating IPv6 /64 http_flood unexpected RawData: %+v", rot.RawData)
		}
	})
}

func TestV051L7HTTPFloodTimestampAndBatchWindowing(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 15, 0, time.UTC)

	t.Run("steady_8_rps_single_ip_across_15s_batch_does_not_false_positive", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// 8 req/s over 15s = 120 requests evenly spread [12:00:00 .. 12:00:14].
		// Max requests in any 10s window = 80 (< 120 threshold) -> MUST produce 0 alerts!
		var lines []string
		for s := 0; s < 15; s++ {
			ts := time.Date(2026, 12, 26, 12, 0, s, 0, time.UTC).Format("02/Jan/2006:15:04:05 -0700")
			for r := 0; r < 8; r++ {
				lines = append(lines, fmt.Sprintf(`198.51.100.42 - - [%s] "GET /api/item?r=%d HTTP/1.1" 200 512`, ts, s*8+r))
			}
		}
		if sigs := dc.AnalyzeAccessLogLines(lines, t0); len(sigs) != 0 {
			t.Fatalf("steady 8 req/s over 15s batch must NOT trigger http_flood, got %+v", sigs)
		}
	})

	t.Run("steady_67_rps_multi_ip_across_15s_batch_does_not_false_positive", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// 67 req/s across 10 IPs over 15s = 1005 requests evenly spread across 15s (~670 req/10s peak < 1000).
		var lines []string
		for i := 0; i < 1005; i++ {
			sec := i / 67
			ip := fmt.Sprintf("198.51.100.%d", (i%10)+1)
			ts := time.Date(2026, 12, 26, 12, 0, sec, 0, time.UTC).Format("02/Jan/2006:15:04:05 -0700")
			lines = append(lines, fmt.Sprintf(`%s - - [%s] "GET /static/app.js HTTP/1.1" 200 256`, ip, ts))
		}
		if sigs := dc.AnalyzeAccessLogLines(lines, t0); len(sigs) != 0 {
			t.Fatalf("steady 67 req/s (1005 req / 15s, 0%% errors) must NOT trigger Critical global http_flood, got %+v", sigs)
		}
	})

	t.Run("caddy_json_ts_steady_no_alert_and_genuine_8s_burst_fires", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// 1. Caddy JSON steady 8 req/s over 15s = 120 reqs -> 0 alerts.
		var steady []string
		for s := 0; s < 15; s++ {
			epoch := time.Date(2026, 12, 26, 12, 0, s, 0, time.UTC).Unix()
			for r := 0; r < 8; r++ {
				steady = append(steady, fmt.Sprintf(`{"ts":%d.%03d,"request":{"client_ip":"198.51.100.88","uri":"/api/feed"},"status":200,"size":128}`, epoch, r*100))
			}
		}
		if sigs := dc.AnalyzeAccessLogLines(steady, t0); len(sigs) != 0 {
			t.Fatalf("steady Caddy 8 req/s over 15s must produce 0 alerts, got %+v", sigs)
		}

		// 2. Genuine 8s burst of 130 requests inside a 15s poll MUST still fire SeverityHigh!
		dcBurst := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		var burst []string
		for i := 0; i < 130; i++ {
			epoch := time.Date(2026, 12, 26, 12, 0, 5+(i%8), 0, time.UTC).Unix()
			burst = append(burst, fmt.Sprintf(`{"ts":%d.500,"request":{"client_ip":"198.51.100.89","uri":"/api/login"},"status":503,"size":64}`, epoch))
		}
		sigs := dcBurst.AnalyzeAccessLogLines(burst, t0)
		if len(sigs) != 1 || sigs[0].Fingerprint != "http_flood:edge-1:198.51.100.89" || sigs[0].RawData["hits"] != 130 {
			t.Fatalf("genuine 8s burst inside 15s poll must fire http_flood, got %+v", sigs)
		}
	})

	t.Run("untimestamped_logs_scale_threshold_by_elapsed_poll_window", func(t *testing.T) {
		dc := NewDDOSLogsCollector("edge-1", 15*time.Second, nil, nil, nil)
		// Establish baseline poll at t0-15s with untimestamped line.
		baseLine := `{"request":{"client_ip":"198.51.100.5","uri":"/health"},"status":200,"size":32}`
		if sigs := dc.AnalyzeAccessLogLines([]string{baseLine}, t0.Add(-15*time.Second)); len(sigs) != 0 {
			t.Fatalf("unexpected baseline signals: %+v", sigs)
		}

		// 120 untimestamped lines in a 15s poll (= 8 req/s) -> scaled threshold is 180 -> 0 alerts!
		var steadyUntimed []string
		for i := 0; i < 120; i++ {
			steadyUntimed = append(steadyUntimed, `{"request":{"client_ip":"198.51.100.60","uri":"/api/ping"},"status":200,"size":32}`)
		}
		if sigs := dc.AnalyzeAccessLogLines(steadyUntimed, t0); len(sigs) != 0 {
			t.Fatalf("120 untimestamped reqs over 15s poll (8 req/s) should scale and produce 0 alerts, got %+v", sigs)
		}

		// 190 untimestamped lines in the next 15s poll (>= 180 scaled threshold) -> fires!
		var spikeUntimed []string
		for i := 0; i < 190; i++ {
			spikeUntimed = append(spikeUntimed, `{"request":{"client_ip":"198.51.100.61","uri":"/api/flood"},"status":503,"size":32}`)
		}
		sigs := dc.AnalyzeAccessLogLines(spikeUntimed, t0.Add(15*time.Second))
		if len(sigs) != 1 || sigs[0].Fingerprint != "http_flood:edge-1:198.51.100.61" || sigs[0].RawData["window_sec"] != 15 {
			t.Fatalf("190 untimestamped reqs over 15s poll must fire scaled alert, got %+v", sigs)
		}
	})
}

func TestV051SurvivalListenDropsVsSYNFlood(t *testing.T) {
	ts := time.Date(2026, 12, 26, 12, 30, 0, 0, time.UTC)

	t.Run("ordinary_listen_drops_with_zero_syn_recv_emits_listen_drops_not_syn_flood", func(t *testing.T) {
		sig := buildSurvivalSYNFloodSignal("edge-1", ts, survivalSYNFloodStats{
			synRecv:              0,
			listenDropsDelta:     150,
			listenOverflowsDelta: 150,
			syncookiesSentDelta:  0,
			listenDropsTotal:     500,
			listenOverflowsTotal: 500,
		})
		if sig == nil || sig.Fingerprint != "survival:edge-1:listen_drops" || sig.Severity != core.SeverityWarn || sig.ForceImmediate {
			t.Fatalf("expected SeverityWarn listen_drops (non-ForceImmediate), got %+v", sig)
		}
		if sig.RawData["resource"] != "listen_drops" {
			t.Fatalf("resource = %v, want listen_drops", sig.RawData["resource"])
		}

		// Severe backlog (>= 500) upgrades to SeverityHigh listen_drops (still not ForceImmediate syn_flood).
		sevSig := buildSurvivalSYNFloodSignal("edge-1", ts, survivalSYNFloodStats{
			synRecv:          0,
			listenDropsDelta: 600,
		})
		if sevSig == nil || sevSig.Fingerprint != "survival:edge-1:listen_drops" || sevSig.Severity != core.SeverityHigh || sevSig.ForceImmediate {
			t.Fatalf("expected SeverityHigh listen_drops on >=500 delta, got %+v", sevSig)
		}
	})

	t.Run("syncookies_spike_with_listen_drops_promotes_to_syn_flood", func(t *testing.T) {
		sig := buildSurvivalSYNFloodSignal("edge-1", ts, survivalSYNFloodStats{
			synRecv:             10,
			listenDropsDelta:    120,
			syncookiesSentDelta: 60,
			syncookiesSentTotal: 60,
		})
		if sig == nil || sig.Fingerprint != "survival:edge-1:syn_flood" || sig.Severity != core.SeverityHigh {
			t.Fatalf("expected SeverityHigh syn_flood when SyncookiesSent=+60 & ListenDrops=+120, got %+v", sig)
		}
		if sig.RawData["syncookies_sent_delta"] != uint64(60) {
			t.Fatalf("expected syncookies_sent_delta=60 in RawData, got %+v", sig.RawData)
		}
	})
}
