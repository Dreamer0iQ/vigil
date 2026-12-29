package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/cloud/internal/common"
	"vigil/internal/config"
	"vigil/internal/core"
)

func TestWebhookStrictSnapshotHeaderOrderRedactionAndRetry(t *testing.T) {
	const (
		secret    = "webhook-hmac-top-secret"
		headerKey = "super-secret-api-header-value"
	)

	var mu sync.Mutex
	var actions []string
	var gotSig, gotTS, gotCT, gotCustom string
	var gotBody []byte
	var snapResp string
	var retryHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p webhookPayload
		if err := json.Unmarshal(b, &p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		actions = append(actions, p.Action)
		gotSig = r.Header.Get("X-Vigil-Signature-256")
		gotTS = r.Header.Get("X-Vigil-Timestamp")
		gotCT = r.Header.Get("Content-Type")
		gotCustom = r.Header.Get("X-API-Key")
		curSnap := snapResp
		gotBody = b
		mu.Unlock()

		switch r.URL.Path {
		case "/err":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("leaked secret=" + secret + " hdr=" + headerKey))
		case "/retry":
			if retryHits.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("slow down"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusOK)
			if p.Action == "snapshot" {
				_, _ = w.Write([]byte(curSnap))
			} else {
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		}
	}))
	defer srv.Close()

	// WebhookHeaders attempts to spoof reserved headers — reserved headers MUST win!
	ctrl, err := New(config.CloudConfig{
		Provider:      "webhook",
		WebhookURL:    srv.URL + "/hook",
		WebhookSecret: secret,
		WebhookHeaders: map[string]string{
			"X-API-Key":             headerKey,
			"X-Vigil-Timestamp":     "1",
			"X-Vigil-Signature-256": "sha256=forged",
			"Content-Type":          "text/plain",
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ctrl.client.Timeout != common.DefaultWebhookHTTPTimeout {
		t.Fatalf("webhook default timeout = %v, want %v", ctrl.client.Timeout, common.DefaultWebhookHTTPTimeout)
	}

	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "edge-1"}
	if err := ctrl.FirewallLock(ctx, node); err != nil {
		t.Fatalf("FirewallLock: %v", err)
	}

	mu.Lock()
	if gotCustom != headerKey {
		mu.Unlock()
		t.Fatalf("X-API-Key = %q, want %q", gotCustom, headerKey)
	}
	if gotCT != "application/json" {
		mu.Unlock()
		t.Fatalf("Content-Type overwritten by WebhookHeaders: %q", gotCT)
	}
	if gotTS == "1" {
		mu.Unlock()
		t.Fatal("X-Vigil-Timestamp was overwritten by WebhookHeaders!")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(gotTS))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		mu.Unlock()
		t.Fatalf("X-Vigil-Signature-256 = %q, want %q", gotSig, wantSig)
	}
	mu.Unlock()

	// Snapshot strict validation: reject invalid JSON, {"ok":false}, and missing snapshot_id/id.
	for _, badBody := range []string{
		"not-json",
		`{"ok":false,"snapshot_id":"snap-1"}`,
		`{"ok":true}`,
		`{"snapshot_id":"   "}`,
	} {
		mu.Lock()
		snapResp = badBody
		mu.Unlock()
		if id, err := ctrl.Snapshot(ctx, node); err == nil {
			t.Fatalf("Snapshot(%s) succeeded with fabricated id=%q, want error", badBody, id)
		}
	}

	// Valid snapshot_id and id responses succeed.
	mu.Lock()
	snapResp = `{"ok":true,"snapshot_id":"wh-snap-42"}`
	mu.Unlock()
	if id, err := ctrl.Snapshot(ctx, node); err != nil || id != "wh-snap-42" {
		t.Fatalf("Snapshot(snapshot_id) = (%q, %v), want (wh-snap-42, nil)", id, err)
	}
	mu.Lock()
	snapResp = `{"id":"wh-id-99"}`
	mu.Unlock()
	if id, err := ctrl.Snapshot(ctx, node); err != nil || id != "wh-id-99" {
		t.Fatalf("Snapshot(id) = (%q, %v), want (wh-id-99, nil)", id, err)
	}

	// Error body MUST redact BOTH WebhookSecret AND WebhookHeaders values!
	ctrlErr, err := New(config.CloudConfig{
		Provider:       "webhook",
		WebhookURL:     srv.URL + "/err",
		WebhookSecret:  secret,
		WebhookHeaders: map[string]string{"X-API-Key": headerKey},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = ctrlErr.PowerOff(ctx, node)
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), headerKey) {
		t.Fatalf("expected WebhookSecret and WebhookHeaders redacted from error, got: %v", err)
	}

	// URL error must strip secret path/query tokens via netguard.SanitizeURLError.
	ctrlURLSecret, err := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: "http://127.0.0.1:1/secret-hook-path?token=leaked-query-token",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = ctrlURLSecret.PowerOff(ctx, node)
	if err == nil || strings.Contains(err.Error(), "secret-hook-path") || strings.Contains(err.Error(), "leaked-query-token") {
		t.Fatalf("URL path/query token leaked in *url.Error: %v", err)
	}

	// 429 retry succeeds on second attempt.
	ctrlRetry, err := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: srv.URL + "/retry",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctrlRetry.retryBaseBackoff = 5 * time.Millisecond
	ctxFast, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := ctrlRetry.PowerOff(ctxFast, node); err != nil {
		t.Fatalf("webhook 429 retry failed: %v", err)
	}
	if retryHits.Load() != 2 {
		t.Fatalf("retryHits = %d, want 2", retryHits.Load())
	}
}

func TestHigh14WebhookDeterministicIdempotencyKeyAcrossRetries(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()
		if hits.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("try again"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	ctrl, err := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: srv.URL + "/kill",
		WebhookHeaders: map[string]string{
			"Idempotency-Key": "spoofed-by-user",
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctrl.retryBaseBackoff = 2 * time.Millisecond

	if err := ctrl.PowerOff(context.Background(), core.NodeInfo{ID: "n1", Name: "edge-1"}); err != nil {
		t.Fatalf("PowerOff retry failed: %v", err)
	}
	mu.Lock()
	if len(keys) != 3 {
		mu.Unlock()
		t.Fatalf("expected 3 attempts, got %d (%v)", len(keys), keys)
	}
	firstKey := keys[0]
	if firstKey == "" || firstKey == "spoofed-by-user" || !strings.HasPrefix(firstKey, "vigil-") {
		mu.Unlock()
		t.Fatalf("unexpected Idempotency-Key: %q", firstKey)
	}
	if keys[1] != firstKey || keys[2] != firstKey {
		mu.Unlock()
		t.Fatalf("Idempotency-Key changed across retries: %v", keys)
	}
	mu.Unlock()

	// A subsequent distinct invocation should carry a fresh key.
	time.Sleep(time.Millisecond)
	if err := ctrl.PowerOff(context.Background(), core.NodeInfo{ID: "n1", Name: "edge-1"}); err != nil {
		t.Fatalf("second PowerOff failed: %v", err)
	}
	mu.Lock()
	lastKey := keys[len(keys)-1]
	mu.Unlock()
	if lastKey == firstKey || lastKey == "" {
		t.Fatalf("expected distinct Idempotency-Key on new invocation, got %q vs %q", lastKey, firstKey)
	}
}
