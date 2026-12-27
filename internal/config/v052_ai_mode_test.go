package config

import (
	"testing"

	"vigil/internal/core"
)

func TestV052AIModeDefaultsNormalizationAndValidation(t *testing.T) {
	def := DefaultConfig()
	if def.Provider.AIMode != core.AIModeBalanced {
		t.Fatalf("DefaultConfig().Provider.AIMode = %q, want %q", def.Provider.AIMode, core.AIModeBalanced)
	}
	if got := def.Provider.EffectiveAIMode(); got != core.AIModeBalanced {
		t.Fatalf("EffectiveAIMode() = %q, want %q", got, core.AIModeBalanced)
	}

	for _, tc := range []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"eco", core.AIModeEco, true},
		{" BALANCED ", core.AIModeBalanced, true},
		{"Deep", core.AIModeDeep, true},
		{"", "", false},
		{"turbo", "", false},
	} {
		got, ok := NormalizeAIMode(tc.in)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("NormalizeAIMode(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}

	var empty ProviderConfig
	if got := empty.EffectiveAIMode(); got != core.AIModeBalanced {
		t.Fatalf("empty EffectiveAIMode() = %q, want %q", got, core.AIModeBalanced)
	}

	cfg := DefaultConfig()
	cfg.Provider.AIMode = "  ECO "
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate valid ai_mode: %v", err)
	}
	if cfg.Provider.AIMode != core.AIModeEco {
		t.Fatalf("Validate should normalize ai_mode in place, got %q", cfg.Provider.AIMode)
	}

	cfg.Provider.AIMode = "invalid-mode"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate must reject unsupported provider.ai_mode")
	}
}
