// Package cloud implements out-of-band Cloud Kill-Switch controllers
// for Hetzner Cloud, Proxmox VE, and generic HTTP webhooks.
package cloud

import (
	"fmt"
	"net/http"
	"strings"

	"vigil/internal/cloud/hetzner"
	"vigil/internal/cloud/internal/common"
	"vigil/internal/cloud/noop"
	"vigil/internal/cloud/proxmox"
	"vigil/internal/cloud/webhook"
	"vigil/internal/config"
	"vigil/internal/core"
)

var (
	// ErrNotConfigured is returned by the noop controller or when required provider credentials/endpoints are missing.
	ErrNotConfigured = common.ErrNotConfigured

	// ErrUnsupported is returned when a cloud provider/guest type does not support a requested action.
	ErrUnsupported = common.ErrUnsupported
)

// New returns a core.CloudController for the configured provider.
// Supported providers: "hetzner", "proxmox", "webhook", and ""/"none" (noop).
func New(cfg config.CloudConfig) core.CloudController {
	return NewWithClient(cfg, nil)
}

// NewWithClient constructs a CloudController using the supplied HTTP client
// (or a default client with a safe timeout, custom TLS CA/pin, and netguard SSRF protection).
func NewWithClient(cfg config.CloudConfig, client *http.Client) core.CloudController {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	switch provider {
	case "hetzner":
		ctrl, err := hetzner.NewWithClient(cfg, client)
		if err != nil {
			return noop.New(provider, fmt.Errorf("cloud TLS configuration failed: %w", err))
		}
		return ctrl
	case "proxmox":
		ctrl, err := proxmox.NewWithClient(cfg, client)
		if err != nil {
			return noop.New(provider, fmt.Errorf("cloud TLS configuration failed: %w", err))
		}
		return ctrl
	case "webhook":
		ctrl, err := webhook.NewWithClient(cfg, client)
		if err != nil {
			return noop.New(provider, fmt.Errorf("cloud TLS configuration failed: %w", err))
		}
		return ctrl
	case "", "none", "noop":
		return noop.New("none", nil)
	default:
		return noop.New(provider, fmt.Errorf("%w: unsupported provider %q", ErrNotConfigured, cfg.Provider))
	}
}
