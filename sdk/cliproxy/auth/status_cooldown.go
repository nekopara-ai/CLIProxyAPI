package auth

import "time"

// Suspended credentials are not routable. Keep upstream restrictions separately
// from live availability so the usual disabled-state cleanup can still run.
func upstreamCooldown(r CooldownStateRecord, now time.Time) bool {
	if r.Provider != "codex" || !r.NextRetryAfter.After(now) {
		return false
	}
	if r.Quota.Exceeded && r.Quota.NextRecoverAt.After(now) && r.Quota.Reason == "credential_quota" {
		return true
	}
	return r.LastError != nil && (r.LastError.Metadata[codexRetryHintKey] == "true" || isTemporaryOverloadError(r.LastError))
}

func (a *Auth) suspendCooldown(r CooldownStateRecord, now time.Time) {
	if a.Provider != r.Provider || a.ID != r.AuthID || !upstreamCooldown(r, now) {
		return
	}
	for i, prev := range a.suspendedCooldowns {
		if prev.Model == r.Model {
			if r.NextRetryAfter.After(prev.NextRetryAfter) {
				a.suspendedCooldowns[i] = r
			}
			return
		}
	}
	a.suspendedCooldowns = append(a.suspendedCooldowns, r)
}

// The live record can change while the auth file is being saved. Use the
// current manager snapshot under the publication lock, not the caller's clone.
func (m *Manager) preserveStatusCooldowns(a, existing *Auth, now time.Time) bool {
	a.suspendedCooldowns = nil
	if a.Provider != "codex" || !sameQuotaObservationAccount(existing, a) {
		return false
	}
	// A quota observation can arrive before availability is aggregated.
	if q := existing.Quota; !existing.Unavailable && q.Exceeded && q.Reason == "credential_quota" && q.NextRecoverAt.After(now) {
		existing = existing.Clone()
		existing.Unavailable = true
	}
	records := m.cooldownStateRecordsForAuthLocked(existing, now)
	disabled := a.Disabled || a.Status == StatusDisabled
	changed := false
	for _, r := range records {
		if !upstreamCooldown(r, now) {
			continue
		}
		if disabled {
			a.suspendCooldown(r, now)
			changed = true
		} else {
			changed = restoreCredentialCooldown(a, r, now, false, m.cooldownDisabledForAuth(a), false) || changed
		}
	}
	return changed
}
