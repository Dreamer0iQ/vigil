package telegram

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"vigil/internal/core"
)

func (b *Bot) touchShortIDLocked(tok string) {
	for i, existing := range b.shortIDOrder {
		if existing == tok {
			if i < len(b.shortIDOrder)-1 {
				copy(b.shortIDOrder[i:], b.shortIDOrder[i+1:])
				b.shortIDOrder[len(b.shortIDOrder)-1] = tok
			}
			return
		}
	}
	b.shortIDOrder = append(b.shortIDOrder, tok)
}

func (b *Bot) persistShortID(tok, arg string) {
	if b.store == nil || tok == "" || arg == "" {
		return
	}
	encoded, err := json.Marshal(arg)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := b.store.SetBaseline(ctx, shortIDBaselinePrefix+tok, string(encoded)); err != nil {
		b.logger.Debug("telegram: persist short callback alias failed", "alias", tok, "err", err)
	}
}

func (b *Bot) loadPersistedShortID(tok string) (string, bool) {
	if b.store == nil || tok == "" {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	bl, err := b.store.GetBaseline(ctx, shortIDBaselinePrefix+tok)
	if err != nil || bl == nil || strings.TrimSpace(bl.ValueJSON) == "" {
		return "", false
	}
	var full string
	if err := json.Unmarshal([]byte(bl.ValueJSON), &full); err != nil {
		return "", false
	}
	return full, full != ""
}

func (b *Bot) deletePersistedShortID(tok string) {
	if b.store == nil || tok == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = b.store.DeleteBaseline(ctx, shortIDBaselinePrefix+tok)
}

func (b *Bot) callbackData(verb, arg string) string {
	prefix := "act:" + verb + ":"
	if len(prefix)+len(arg) <= MaxCallbackDataBytes && !strings.HasPrefix(arg, "#") {
		return prefix + arg
	}
	tok := shortCallbackToken(arg)
	var evicted []string
	b.mu.Lock()
	if b.shortIDs == nil {
		b.shortIDs = make(map[string]string)
	}
	b.shortIDs[tok] = arg
	b.touchShortIDLocked(tok)
	for len(b.shortIDs) > maxTrackedEntries && len(b.shortIDOrder) > 0 {
		oldest := b.shortIDOrder[0]
		b.shortIDOrder = b.shortIDOrder[1:]
		delete(b.shortIDs, oldest)
		evicted = append(evicted, oldest)
	}
	b.mu.Unlock()

	b.persistShortID(tok, arg)
	for _, old := range evicted {
		b.deletePersistedShortID(old)
	}

	b.logger.Debug("telegram: registered short callback alias", "alias", tok, "verb", verb, "target_len", len(arg))
	return prefix + tok
}

func (b *Bot) resolveCallbackTarget(target string) (string, bool) {
	if !strings.HasPrefix(target, "#") {
		return target, true
	}
	b.mu.Lock()
	if full, ok := b.shortIDs[target]; ok && full != "" {
		b.touchShortIDLocked(target)
		b.mu.Unlock()
		return full, true
	}
	b.mu.Unlock()

	full, ok := b.loadPersistedShortID(target)
	if !ok || full == "" {
		return "", false
	}
	var evicted []string
	b.mu.Lock()
	if b.shortIDs == nil {
		b.shortIDs = make(map[string]string)
	}
	b.shortIDs[target] = full
	b.touchShortIDLocked(target)
	for len(b.shortIDs) > maxTrackedEntries && len(b.shortIDOrder) > 0 {
		oldest := b.shortIDOrder[0]
		b.shortIDOrder = b.shortIDOrder[1:]
		delete(b.shortIDs, oldest)
		evicted = append(evicted, oldest)
	}
	b.mu.Unlock()
	for _, old := range evicted {
		b.deletePersistedShortID(old)
	}
	return full, true
}

func (b *Bot) acquireInFlight(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inFlight == nil {
		b.inFlight = make(map[string]struct{})
	}
	if _, exists := b.inFlight[key]; exists {
		return false
	}
	b.inFlight[key] = struct{}{}
	return true
}

func (b *Bot) releaseInFlight(key string) {
	b.mu.Lock()
	delete(b.inFlight, key)
	b.mu.Unlock()
}

func isDedupCallbackVerb(verb string) bool {
	switch verb {
	case "resolve", "contain", "freeze", "disable", "trust", "mute", "confirm_cloudlock", "confirm_cloudoff", "undo", "notme":
		return true
	default:
		return false
	}
}

func (b *Bot) handleCallback(ctx context.Context, cb *CallbackQuery) {
	if !b.isCallbackAuthorized(cb) {
		b.logUnauthorizedUpdate(Update{CallbackQuery: cb})
		return
	}

	ui := b.ui()
	parts := strings.SplitN(cb.Data, ":", 3)
	if len(parts) != 3 || parts[0] != "act" {
		b.answerCallback(ctx, cb.ID, ui.CbUnknownAction, false)
		return
	}
	verb, rawTarget := parts[1], parts[2]
	target, ok := b.resolveCallbackTarget(rawTarget)
	if !ok {
		b.logger.Warn("telegram: rejected unknown or expired short callback alias", "alias", rawTarget, "verb", verb)
		b.answerCallback(ctx, cb.ID, ui.CbButtonExpired, true)
		return
	}

	if isDedupCallbackVerb(verb) {
		key := verb + ":" + target
		if !b.acquireInFlight(key) {
			b.answerCallback(ctx, cb.ID, ui.CbActionInProgress, false)
			return
		}
		defer b.releaseInFlight(key)
	}

	switch verb {
	case "resolve":
		b.cbResolve(ctx, cb, target, core.ActionResolve, ui.CbActionLabelResolve)
	case "contain":
		b.cbResolve(ctx, cb, target, core.ActionContain, ui.CbActionLabelContain)
	case "freeze":
		b.cbResolve(ctx, cb, target, core.ActionFreeze, ui.CbActionLabelFreeze)
	case "disable":
		b.cbDisable(ctx, cb, target)
	case "keep":
		b.cbKeep(ctx, cb, target)
	case "undo":
		b.cbUndo(ctx, cb, target)
	case "trust":
		b.cbTrust(ctx, cb, target)
	case "inspect":
		b.cbInspect(ctx, cb, target)
	case "mute":
		b.cbMute(ctx, cb, target)
	case "cloudlock":
		b.cbCloudConfirmPrompt(ctx, cb, "confirm_cloudlock", target)
	case "cloudoff":
		b.cbCloudConfirmPrompt(ctx, cb, "confirm_cloudoff", target)
	case "confirm_cloudlock":
		b.cbCloudLock(ctx, cb, target)
	case "confirm_cloudoff":
		b.cbCloudOff(ctx, cb, target)
	case "cancel_cloud":
		b.cbCloudCancel(ctx, cb, target)
	case "notme":
		b.cbNotMe(ctx, cb, target)
	default:
		b.answerCallback(ctx, cb.ID, ui.CbUnsupportedAction, false)
	}
}

func (b *Bot) loadIncident(ctx context.Context, id string) (*core.Incident, error) {
	if b.store == nil {
		return nil, errors.New("store not configured")
	}
	return b.store.GetIncident(ctx, id)
}

func isIncidentActionClosed(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case core.IncidentStatusResolving,
		core.IncidentStatusResolved,
		core.IncidentStatusContained,
		core.IncidentStatusIgnored,
		core.IncidentStatusMuted:
		return true
	default:
		return false
	}
}

func (b *Bot) claimIncidentForResolve(ctx context.Context, incID string) (claimed bool, alreadyStatus string, err error) {
	atomicStore, ok := b.store.(core.IncidentAtomicStore)
	if !ok {
		return false, "", nil
	}
	okClaim, claimErr := atomicStore.ClaimIncidentForResolve(ctx, incID)
	if claimErr != nil {
		return false, "", claimErr
	}
	if !okClaim {
		status := core.IncidentStatusResolving
		if latest, gErr := b.loadIncident(ctx, incID); gErr == nil && latest != nil && latest.Status != "" {
			status = latest.Status
		}
		return false, status, nil
	}
	return true, "", nil
}

func (b *Bot) revertResolvingIfUnchanged(ctx context.Context, incID string) {
	if b.store == nil || incID == "" {
		return
	}
	rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	latest, err := b.store.GetIncident(rCtx, incID)
	if err == nil && latest != nil && latest.Status == core.IncidentStatusResolving {
		_ = b.store.UpdateIncidentStatus(rCtx, incID, core.IncidentStatusOpen)
	}
}

func (b *Bot) cbResolve(ctx context.Context, cb *CallbackQuery, incID string, action core.RecommendedAction, label string) {
	ui := b.ui()
	if b.agent == nil {
		b.answerCallback(ctx, cb.ID, ui.AgentNotWired, true)
		return
	}
	incKey := "incident-action:" + incID
	if !b.acquireInFlight(incKey) {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, false)
		return
	}
	defer b.releaseInFlight(incKey)

	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	if isIncidentActionClosed(inc.Status) {
		b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, inc.Status), true)
		return
	}

	claimed, existingStatus, claimErr := b.claimIncidentForResolve(ctx, inc.ID)
	if claimErr != nil {
		b.logger.Warn("telegram: claim incident for resolve failed", "incident_id", inc.ID, "err", claimErr)
		b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, true)
		return
	}
	if existingStatus != "" {
		b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, existingStatus), true)
		return
	}
	resolveCompleted := false
	if claimed {
		defer func() {
			if !resolveCompleted {
				b.revertResolvingIfUnchanged(ctx, inc.ID)
			}
		}()
	}

	if cb.Message != nil {
		b.recordMessageID(inc.ID, cb.Message.Chat.ID, cb.Message.MessageID)
	}

	// Acknowledge callback immediately before potentially slow multi-turn remediation.
	b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbRunningFmt, label), false)

	stopTyping := b.startTyping(ctx, cb.Message.Chat.ID)
	updated, err := b.agent.ExecuteResolve(ctx, inc, action)
	stopTyping()
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("⚠️ <b>%s %s:</b> %s", EscapeHTML(label), FormatCode(incID), EscapeHTML(b.sanitizeErrText(err))))
		return
	}
	resolveCompleted = true
	if updated != nil {
		_ = b.NotifyIncident(ctx, updated)
	}
}

func (b *Bot) cbDisable(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	if b.callbacks.OnDisableService != nil {
		incKey := "incident-action:" + incID
		if !b.acquireInFlight(incKey) {
			b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, false)
			return
		}
		defer b.releaseInFlight(incKey)

		inc, err := b.loadIncident(ctx, incID)
		if err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
			return
		}
		if isIncidentActionClosed(inc.Status) {
			b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, inc.Status), true)
			return
		}
		claimed, existingStatus, claimErr := b.claimIncidentForResolve(ctx, inc.ID)
		if claimErr != nil {
			b.logger.Warn("telegram: claim incident for disable failed", "incident_id", inc.ID, "err", claimErr)
			b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, true)
			return
		}
		if existingStatus != "" {
			b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, existingStatus), true)
			return
		}
		disableCompleted := false
		if claimed {
			defer func() {
				if !disableCompleted {
					b.revertResolvingIfUnchanged(ctx, inc.ID)
				}
			}()
		}

		if cb.Message != nil {
			b.recordMessageID(inc.ID, cb.Message.Chat.ID, cb.Message.MessageID)
		}

		b.answerCallback(ctx, cb.ID, ui.CbDisableRunning, false)
		res, err := b.callbacks.OnDisableService(ctx, inc)
		if err != nil {
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbDisableErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
			return
		}
		disableCompleted = true
		if claimed && b.store != nil {
			if latest, gErr := b.store.GetIncident(ctx, inc.ID); gErr == nil && latest != nil && latest.Status == core.IncidentStatusResolving {
				if uErr := b.store.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusResolved); uErr == nil {
					latest.Status = core.IncidentStatusResolved
					_ = b.NotifyIncident(ctx, latest)
				}
			}
		}
		if res != "" {
			b.replyHTML(ctx, cb.Message.Chat.ID, "⛔ "+EscapeHTML(res))
		}
		return
	}
	b.cbResolve(ctx, cb, incID, core.ActionDisableService, ui.CbActionLabelDisable)
}

func (b *Bot) cbKeep(ctx context.Context, cb *CallbackQuery, actionID string) {
	ui := b.ui()
	if b.callbacks.OnConfirm != nil {
		if err := b.callbacks.OnConfirm(ctx, actionID); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbConfirmErrorToast, true)
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbConfirmErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
			return
		}
		b.answerCallback(ctx, cb.ID, ui.CbConfirmedToast, false)
		b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf(ui.CbConfirmedMsgFmt, FormatCode(actionID)))
		return
	}
	if b.store == nil {
		b.answerCallback(ctx, cb.ID, ui.StoreUnavailable, true)
		return
	}
	if err := b.store.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed); err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbConfirmErrorToast, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbConfirmedToast, false)
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf(ui.CbConfirmedMsgFmt, FormatCode(actionID)))
}

func (b *Bot) cbUndo(ctx context.Context, cb *CallbackQuery, actionID string) {
	ui := b.ui()
	if b.callbacks.OnUndo == nil {
		b.answerCallback(ctx, cb.ID, ui.CbUndoNotWired, true)
		return
	}
	res, err := b.callbacks.OnUndo(ctx, actionID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbUndoErrorToast, true)
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbUndoErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbUndoDoneToast, false)
	if res == "" {
		res = ui.UndoDefaultDone
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("↩️ <b>%s %s:</b> %s", EscapeHTML(ui.UndoHeader), FormatCode(actionID), EscapeHTML(res)))
}

func (b *Bot) cbTrust(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	incKey := "incident-action:" + incID
	if !b.acquireInFlight(incKey) {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, false)
		return
	}
	defer b.releaseInFlight(incKey)

	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	if isIncidentActionClosed(inc.Status) {
		b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, inc.Status), true)
		return
	}
	if cb.Message != nil {
		b.recordMessageID(inc.ID, cb.Message.Chat.ID, cb.Message.MessageID)
	}
	if b.callbacks.OnTrust != nil {
		if err := b.callbacks.OnTrust(ctx, inc, defaultTrustDays); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbTrustErrorToast, true)
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbTrustErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
			return
		}
		if inc.Status != core.IncidentStatusIgnored && inc.Status != core.IncidentStatusMuted && b.store != nil {
			if reloaded, err := b.store.GetIncident(ctx, inc.ID); err == nil && reloaded != nil {
				inc = reloaded
			}
		}
	} else if b.store != nil {
		now := b.now().UTC()
		exp := now.Add(time.Duration(defaultTrustDays) * 24 * time.Hour)
		matchExpr := inc.Fingerprint
		if matchExpr == "" {
			matchExpr = inc.ID
		}
		rule := &core.TrustRule{
			ID:        fmt.Sprintf("trust-%s-%d", inc.ID, now.Unix()),
			Scope:     "fingerprint",
			MatchExpr: matchExpr,
			Note:      "trusted 30d via telegram",
			ExpiresAt: &exp,
			CreatedAt: now,
		}
		if err := b.store.SaveTrustRule(ctx, rule); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbTrustSaveErrorToast, true)
			return
		}
		if err := b.store.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusIgnored); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbTrustErrorToast, true)
			return
		}
		inc.Status = core.IncidentStatusIgnored
		inc.UpdatedAt = now
		if b.bus != nil {
			b.bus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         inc.UpdatedAt,
			})
		}
	}
	b.answerCallback(ctx, cb.ID, ui.CbTrusted30dToast, false)
	_ = b.NotifyIncident(ctx, inc)
}

func (b *Bot) cbInspect(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbInspectSentToast, false)

	var sb strings.Builder
	fmt.Fprintf(&sb, ui.CbInspectHeaderFmt, FormatCode(inc.ID))
	fmt.Fprintf(&sb, "<b>%s</b>\n", EscapeHTML(TruncateRunes(inc.Title, 200)))
	fmt.Fprintf(&sb, "%s: %s | %s: %s | %s: %s\n",
		EscapeHTML(ui.LabelNode), FormatCode(inc.NodeID),
		EscapeHTML(ui.LabelSource), FormatCode(inc.Source),
		EscapeHTML(ui.LabelStatus), FormatCode(inc.Status))
	if inc.Evidence != "" {
		fmt.Fprintf(&sb, "\n<b>%s:</b>\n%s\n", EscapeHTML(ui.LabelEvidence), FormatPre(TruncateRunes(inc.Evidence, 1200)))
	}
	if b.store != nil {
		if steps, err := b.store.ListAgentSteps(ctx, inc.ID); err == nil && len(steps) > 0 {
			fmt.Fprintf(&sb, "\n<b>%s:</b>\n", EscapeHTML(ui.CbInspectStepsHeader))
			maxSteps := len(steps)
			if maxSteps > 8 {
				maxSteps = 8
			}
			for i := 0; i < maxSteps; i++ {
				st := steps[i]
				fmt.Fprintf(&sb, "%d. [%s] %s", st.StepNum, EscapeHTML(st.Phase), FormatCode(st.ToolName))
				if st.Reasoning != "" {
					fmt.Fprintf(&sb, " — %s", EscapeHTML(TruncateRunes(st.Reasoning, 160)))
				}
				sb.WriteByte('\n')
			}
			if len(steps) > maxSteps {
				sb.WriteString(ui.andMore(len(steps) - maxSteps))
				sb.WriteByte('\n')
			}
		}
		if items, err := b.store.ListEvidence(ctx, inc.ID); err == nil && len(items) > 0 {
			fmt.Fprintf(&sb, "\n<b>%s:</b>\n", EscapeHTML(ui.CbInspectForensicHdr))
			maxItems := len(items)
			if maxItems > 10 {
				maxItems = 10
			}
			for i := 0; i < maxItems; i++ {
				it := items[i]
				fmt.Fprintf(&sb, "• %s (%s): %s\n",
					FormatCode(TruncateRunes(it.Kind, 60)),
					FormatCode(TruncateRunes(it.Path, 200)),
					EscapeHTML(TruncateRunes(it.Summary, 140)))
			}
			if len(items) > maxItems {
				sb.WriteString(ui.andMore(len(items) - maxItems))
				sb.WriteByte('\n')
			}
		}
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, sb.String())
}

func (b *Bot) cbMute(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	incKey := "incident-action:" + incID
	if !b.acquireInFlight(incKey) {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, false)
		return
	}
	defer b.releaseInFlight(incKey)

	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	if isIncidentActionClosed(inc.Status) {
		b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, inc.Status), true)
		return
	}
	if cb.Message != nil {
		b.recordMessageID(inc.ID, cb.Message.Chat.ID, cb.Message.MessageID)
	}
	now := b.now().UTC()
	if b.store != nil {
		exp := now.Add(defaultMuteDuration)
		matchExpr := inc.Fingerprint
		if matchExpr == "" {
			matchExpr = inc.ID
		}
		if err := b.store.SaveTrustRule(ctx, &core.TrustRule{
			ID:        fmt.Sprintf("mute-%s-%d", inc.ID, now.Unix()),
			Scope:     "fingerprint",
			MatchExpr: matchExpr,
			Note:      "muted 24h via telegram",
			ExpiresAt: &exp,
			CreatedAt: now,
		}); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbMuteErrorToast, true)
			return
		}
		if err := b.store.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusMuted); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbMuteErrorToast, true)
			return
		}
	}
	inc.Status = core.IncidentStatusMuted
	inc.UpdatedAt = now
	if b.bus != nil {
		b.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	b.answerCallback(ctx, cb.ID, ui.CbMuted24hToast, false)
	_ = b.NotifyIncident(ctx, inc)
}

const cloudConfirmTTL = 5 * time.Minute

func (b *Bot) pruneCloudConfirmsLocked(now time.Time) {
	for k, e := range b.cloudConfirms {
		if now.After(e.expiresAt) {
			delete(b.cloudConfirms, k)
		}
	}
	for len(b.cloudConfirms) >= maxCloudConfirmEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, e := range b.cloudConfirms {
			if first || e.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = e.expiresAt
				first = false
			}
		}
		if first {
			break
		}
		delete(b.cloudConfirms, oldestKey)
	}
}

func (b *Bot) recordCloudConfirmPrompt(confirmVerb, nodeID string, chatID int64) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate cloud confirmation nonce: %w", err)
	}
	nonce := hex.EncodeToString(raw[:])

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cloudConfirms == nil {
		b.cloudConfirms = make(map[string]cloudConfirmEntry)
	}
	now := b.now()
	b.pruneCloudConfirmsLocked(now)
	b.cloudConfirms[nonce] = cloudConfirmEntry{
		verb:      confirmVerb,
		nodeID:    nodeID,
		chatID:    chatID,
		expiresAt: now.Add(cloudConfirmTTL),
	}
	return nonce, nil
}

// consumeCloudConfirmPrompt validates and consumes a single-use cloud confirmation nonce.
// It strictly FAILS CLOSED (expired=true) whenever the pending map is nil, the nonce is
// missing, already consumed, cancelled, bound to another verb/chat, or past the 5m TTL.
func (b *Bot) consumeCloudConfirmPrompt(confirmVerb, nonce string, chatID int64) (nodeID string, expired bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cloudConfirms == nil || nonce == "" {
		return "", true
	}
	now := b.now()
	for k, e := range b.cloudConfirms {
		if now.After(e.expiresAt) {
			delete(b.cloudConfirms, k)
		}
	}
	entry, ok := b.cloudConfirms[nonce]
	if !ok {
		return "", true
	}
	if entry.verb != confirmVerb {
		return "", true
	}
	if entry.chatID != 0 && chatID != 0 && entry.chatID != chatID {
		return "", true
	}
	delete(b.cloudConfirms, nonce)
	if now.After(entry.expiresAt) {
		return "", true
	}
	return entry.nodeID, false
}

func (b *Bot) cancelCloudConfirmPrompt(target string, chatID int64) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cloudConfirms == nil {
		return target
	}
	if entry, ok := b.cloudConfirms[target]; ok {
		if entry.chatID == 0 || chatID == 0 || entry.chatID == chatID {
			delete(b.cloudConfirms, target)
			return entry.nodeID
		}
	}
	for nonce, entry := range b.cloudConfirms {
		if entry.nodeID == target && (entry.chatID == 0 || chatID == 0 || entry.chatID == chatID) {
			delete(b.cloudConfirms, nonce)
		}
	}
	return target
}

func (b *Bot) cbCloudConfirmPrompt(ctx context.Context, cb *CallbackQuery, confirmVerb, nodeID string) {
	ui := b.ui()
	nonce, err := b.recordCloudConfirmPrompt(confirmVerb, nodeID, cb.Message.Chat.ID)
	if err != nil {
		b.logger.Error("telegram: failed to create cloud confirmation nonce", "node_id", nodeID, "err", err)
		b.answerCallback(ctx, cb.ID, ui.CbConfirmErrorToast, true)
		return
	}
	b.answerCallback(ctx, cb.ID, "", false)
	actionLabel := ui.BtnCloudLock
	if confirmVerb == "confirm_cloudoff" {
		actionLabel = ui.BtnSnapOff
	}
	confirmText := fmt.Sprintf(ui.CbCloudConfirmPromptFmt, EscapeHTML(actionLabel), FormatCode(nodeID))
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: ui.CbCloudConfirmBtn, CallbackData: b.callbackData(confirmVerb, nonce)},
				{Text: ui.CbCloudCancelBtn, CallbackData: b.callbackData("cancel_cloud", nonce)},
			},
		},
	}
	_, _ = b.client.SendMessage(ctx, SendMessageRequest{
		ChatID:                cb.Message.Chat.ID,
		Text:                  confirmText,
		ParseMode:             ParseModeHTML,
		DisableWebPagePreview: true,
		ReplyMarkup:           markup,
	})
}

func (b *Bot) cbCloudCancel(ctx context.Context, cb *CallbackQuery, target string) {
	ui := b.ui()
	displayNode := b.cancelCloudConfirmPrompt(target, cb.Message.Chat.ID)
	b.answerCallback(ctx, cb.ID, ui.CbCloudCancelled, false)
	_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
		ChatID:    cb.Message.Chat.ID,
		MessageID: cb.Message.MessageID,
		Text:      fmt.Sprintf("%s (%s).", EscapeHTML(ui.CbCloudCancelled), FormatCode(displayNode)),
		ParseMode: ParseModeHTML,
	})
}

func (b *Bot) cbCloudLock(ctx context.Context, cb *CallbackQuery, nonce string) {
	ui := b.ui()
	nodeID, expired := b.consumeCloudConfirmPrompt("confirm_cloudlock", nonce, cb.Message.Chat.ID)
	if expired {
		msg := ui.CbCloudConfirmExpiredLock
		b.answerCallback(ctx, cb.ID, msg, true)
		_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
			ChatID:    cb.Message.Chat.ID,
			MessageID: cb.Message.MessageID,
			Text:      EscapeHTML(msg),
			ParseMode: ParseModeHTML,
		})
		return
	}
	cloudKey := "cloud-action:" + nodeID
	if !b.acquireInFlight(cloudKey) {
		b.answerCallback(ctx, cb.ID, ui.CbActionInProgress, false)
		return
	}
	defer b.releaseInFlight(cloudKey)

	if b.callbacks.OnCloudLock == nil {
		b.answerCallback(ctx, cb.ID, ui.CbCloudLockNotWired, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbCloudLockRunning, false)
	_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
		ChatID:    cb.Message.Chat.ID,
		MessageID: cb.Message.MessageID,
		Text:      fmt.Sprintf("⏳ %s (%s)…", EscapeHTML(ui.CbCloudLockRunning), FormatCode(nodeID)),
		ParseMode: ParseModeHTML,
	})
	res, err := b.callbacks.OnCloudLock(ctx, nodeID)
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbCloudLockErrPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	if res == "" {
		res = ui.CbCloudLockDefaultOK
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("🔌 <b>%s (%s):</b> %s", EscapeHTML(ui.CbCloudLockLabel), FormatCode(nodeID), EscapeHTML(res)))
}

func (b *Bot) cbCloudOff(ctx context.Context, cb *CallbackQuery, nonce string) {
	ui := b.ui()
	nodeID, expired := b.consumeCloudConfirmPrompt("confirm_cloudoff", nonce, cb.Message.Chat.ID)
	if expired {
		msg := ui.CbCloudConfirmExpiredOff
		b.answerCallback(ctx, cb.ID, msg, true)
		_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
			ChatID:    cb.Message.Chat.ID,
			MessageID: cb.Message.MessageID,
			Text:      EscapeHTML(msg),
			ParseMode: ParseModeHTML,
		})
		return
	}
	cloudKey := "cloud-action:" + nodeID
	if !b.acquireInFlight(cloudKey) {
		b.answerCallback(ctx, cb.ID, ui.CbActionInProgress, false)
		return
	}
	defer b.releaseInFlight(cloudKey)

	if b.callbacks.OnCloudSnapOff == nil {
		b.answerCallback(ctx, cb.ID, ui.CbCloudOffNotWired, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbCloudOffRunning, false)
	_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
		ChatID:    cb.Message.Chat.ID,
		MessageID: cb.Message.MessageID,
		Text:      fmt.Sprintf("⏳ %s (%s)…", EscapeHTML(ui.CbCloudOffRunning), FormatCode(nodeID)),
		ParseMode: ParseModeHTML,
	})
	res, err := b.callbacks.OnCloudSnapOff(ctx, nodeID)
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbCloudOffErrPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	if res == "" {
		res = ui.CbCloudOffDefaultOK
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("❄️ <b>%s (%s):</b> %s", EscapeHTML(ui.CbCloudOffLabel), FormatCode(nodeID), EscapeHTML(res)))
}

func (b *Bot) cbNotMe(ctx context.Context, cb *CallbackQuery, target string) {
	ui := b.ui()
	targetNode, ipRaw, hasSep := strings.Cut(target, "|")
	if !hasSep {
		targetNode = strings.TrimSpace(b.nodeID)
		ipRaw = target
	} else {
		targetNode = strings.TrimSpace(targetNode)
	}
	ipRaw = strings.TrimSpace(ipRaw)
	addr, err := netip.ParseAddr(strings.Trim(ipRaw, "[]"))
	if err != nil || !addr.IsValid() {
		b.answerCallback(ctx, cb.ID, ui.CbNotMeErrorToast, true)
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbNotMeErrorPrefix)+EscapeHTML("invalid IP target"))
		return
	}
	ip := addr.Unmap().WithZone("").String()

	const reason = "owner clicked 'not me' in telegram"
	switch {
	case b.callbacks.OnBanIPOnNode != nil:
		if err := b.callbacks.OnBanIPOnNode(ctx, targetNode, ip, reason); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbNotMeErrorToast, true)
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbNotMeErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
			return
		}
	case b.callbacks.OnBanIP != nil:
		if targetNode != "" && strings.TrimSpace(b.nodeID) != "" && targetNode != strings.TrimSpace(b.nodeID) {
			b.answerCallback(ctx, cb.ID, ui.CbNotMeErrorToast, true)
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbNotMeErrorPrefix)+EscapeHTML("remote node IP banning requires node-scoped callback"))
			return
		}
		if err := b.callbacks.OnBanIP(ctx, ip, reason); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbNotMeErrorToast, true)
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbNotMeErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
			return
		}
	default:
		b.answerCallback(ctx, cb.ID, ui.CbNotMeNotWired, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbNotMeDoneToast, false)
	msg := fmt.Sprintf(ui.CbNotMeBannedMsgFmt, FormatCode(ip))
	if targetNode != "" {
		msg += fmt.Sprintf(" (%s: %s)", EscapeHTML(ui.LabelNode), FormatCode(targetNode))
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, msg)
}
