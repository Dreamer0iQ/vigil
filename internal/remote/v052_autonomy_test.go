package remote

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestV052ClientAutonomyGetAndSet(t *testing.T) {
	cur := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/autonomy":
			_ = json.NewEncoder(w).Encode(map[string]any{"autonomous_mode": cur})
		case r.Method == http.MethodPost && r.URL.Path == "/api/autonomy":
			var body map[string]bool
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			cur = body["autonomous_mode"]
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "autonomous_mode": cur})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &Client{baseURL: srv.URL, httpCli: srv.Client()}
	ctx := context.Background()

	got, err := c.GetAutonomousMode(ctx)
	if err != nil || got {
		t.Fatalf("GetAutonomousMode = (%v, %v), want (false, nil)", got, err)
	}
	setOn, err := c.SetAutonomousMode(ctx, true)
	if err != nil || !setOn {
		t.Fatalf("SetAutonomousMode(true) = (%v, %v), want (true, nil)", setOn, err)
	}
	got2, err := c.GetAutonomousMode(ctx)
	if err != nil || !got2 {
		t.Fatalf("GetAutonomousMode after set = (%v, %v), want (true, nil)", got2, err)
	}
}

func TestV052ClientAIModeGetAndSet(t *testing.T) {
	cur := "balanced"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/ai-mode":
			_ = json.NewEncoder(w).Encode(map[string]any{"ai_mode": cur})
		case r.Method == http.MethodPost && r.URL.Path == "/api/ai-mode":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			cur = body["ai_mode"]
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "ai_mode": cur})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &Client{baseURL: srv.URL, httpCli: srv.Client()}
	ctx := context.Background()

	if got, err := c.GetAIMode(ctx); err != nil || got != "balanced" {
		t.Fatalf("GetAIMode = (%q, %v), want (balanced, nil)", got, err)
	}
	if set, err := c.SetAIMode(ctx, "ECO"); err != nil || set != "eco" {
		t.Fatalf("SetAIMode(ECO) = (%q, %v), want (eco, nil)", set, err)
	}
}
