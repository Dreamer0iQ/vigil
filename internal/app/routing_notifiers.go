package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/telegram"
)

// deadmanNotifyStore wraps core.Store solely for policy.Journal so newly armed
// Dead-Man's Switch actions trigger a Telegram confirmation card.
type deadmanNotifyStore struct {
	core.Store
	mu     sync.RWMutex
	notify func(ctx context.Context, rec *core.ActionRecord)
}

var _ core.Store = (*deadmanNotifyStore)(nil)

func (d *deadmanNotifyStore) setNotifier(fn func(ctx context.Context, rec *core.ActionRecord)) {
	d.mu.Lock()
	d.notify = fn
	d.mu.Unlock()
}

func (d *deadmanNotifyStore) hasNotifier() bool {
	d.mu.RLock()
	ok := d.notify != nil
	d.mu.RUnlock()
	return ok
}

func (d *deadmanNotifyStore) SaveAction(ctx context.Context, rec *core.ActionRecord) error {
	if err := d.Store.SaveAction(ctx, rec); err != nil {
		return err
	}
	if rec != nil && rec.DeadmanExpiresAt != nil && rec.Status == core.ActionStatusApplied {
		d.mu.RLock()
		fn := d.notify
		d.mu.RUnlock()
		if fn != nil {
			cp := *rec
			notifyCtx := context.WithoutCancel(ctx)
			go func() {
				dCtx, cancel := context.WithTimeout(notifyCtx, 15*time.Second)
				defer cancel()
				fn(dCtx, &cp)
			}()
		}
	}
	return nil
}

// deadmanActionNotifier is an optional capability implemented by notifiers that
// deliver structured Dead-Man's Switch armed alerts (Telegram interactive cards
// and AlertWebhookNotifier).
type deadmanActionNotifier interface {
	NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error
}

// lazyNotifier breaks the circular dependency between hub.Server (needs Notifier)
// and telegram.Bot (needs HubDispatcher + HubFingerprint) without typed-nil traps.
type lazyNotifier struct {
	mu  sync.RWMutex
	bot *telegram.Bot
}

func (n *lazyNotifier) set(b *telegram.Bot) {
	n.mu.Lock()
	n.bot = b
	n.mu.Unlock()
}

func (n *lazyNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyIncident(ctx, inc)
}

func (n *lazyNotifier) NotifyText(ctx context.Context, text string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyText(ctx, text)
}

func (n *lazyNotifier) NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyDeadmanAction(ctx, rec)
}

func (n *lazyNotifier) notifyTamperAlert(ctx context.Context, nodeID, title, summary string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyTamperAlert(ctx, nodeID, title, summary)
}

func (n *lazyNotifier) notifyOwnerSSHLogin(ctx context.Context, nodeID, user, ip, fingerprint string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyOwnerSSHLogin(ctx, nodeID, user, ip, fingerprint)
}

// multiNotifier fans out hub alerts (such as NODE_HEARTBEAT_TIMEOUT, deadman, and text alerts)
// across multiple core.Notifier backends (e.g. Telegram and AlertWebhookNotifier).
type multiNotifier struct {
	notifiers []core.Notifier
}

var _ core.Notifier = (*multiNotifier)(nil)

func newMultiNotifier(notifiers ...core.Notifier) core.Notifier {
	out := make([]core.Notifier, 0, len(notifiers))
	for _, n := range notifiers {
		if n != nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil
	}
	if len(out) == 1 {
		return out[0]
	}
	return &multiNotifier{notifiers: out}
}

func (m *multiNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	var errs []error
	for _, n := range m.notifiers {
		if err := n.NotifyIncident(ctx, inc); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *multiNotifier) NotifyText(ctx context.Context, text string) error {
	var errs []error
	for _, n := range m.notifiers {
		if err := n.NotifyText(ctx, text); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *multiNotifier) NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error {
	if rec == nil {
		return nil
	}
	var errs []error
	for _, n := range m.notifiers {
		if dn, ok := n.(deadmanActionNotifier); ok {
			if err := dn.NotifyDeadmanAction(ctx, rec); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := n.NotifyText(ctx, fmt.Sprintf("Dead-Man's Switch armed: %s %s on %s (action=%s)", rec.ActionType, rec.Target, rec.NodeID, rec.ID)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// isHubTamperOrMaydayIncident reports whether inc is a hub-generated tamper or
// MAYDAY incident that is already delivered via dedicated OnTamper / OnMayday
// callbacks, preventing duplicate "incident" + "tamper"/"mayday" delivery.
func isHubTamperOrMaydayIncident(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if strings.HasPrefix(fp, "mayday:") ||
		strings.HasPrefix(fp, "log_tampering:") ||
		strings.HasPrefix(fp, "binary_sha256:") ||
		strings.HasPrefix(fp, "node_identity_tampered:") {
		return true
	}
	title := strings.ToUpper(strings.TrimSpace(inc.Title))
	if strings.HasPrefix(title, "MAYDAY:") ||
		strings.Contains(title, "LOG_TAMPERING") ||
		title == "BINARY_SHA256_CHANGED" ||
		title == "NODE_IDENTITY_TAMPERED" {
		return true
	}
	return false
}

// dedupHubNotifier wraps any core.Notifier (Telegram or AlertWebhookNotifier) for
// hub.Server.Notifier so non-tamper/non-MAYDAY hub incidents (e.g. NODE_HEARTBEAT_TIMEOUT)
// deliver normally while tamper/MAYDAY events are emitted exclusively by OnTamper/OnMayday.
type dedupHubNotifier struct {
	inner core.Notifier
}

// dedupHubWebhookNotifier is kept as an alias for dedupHubNotifier.
type dedupHubWebhookNotifier = dedupHubNotifier

var _ core.Notifier = (*dedupHubNotifier)(nil)

func (d *dedupHubNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	if d == nil || d.inner == nil || isHubTamperOrMaydayIncident(inc) {
		return nil
	}
	return d.inner.NotifyIncident(ctx, inc)
}

func (d *dedupHubNotifier) NotifyText(ctx context.Context, text string) error {
	if d == nil || d.inner == nil {
		return nil
	}
	return d.inner.NotifyText(ctx, text)
}
