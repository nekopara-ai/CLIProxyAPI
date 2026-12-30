package auth

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// DiagnosticUnavailable is a local admission decision, never an upstream error.
// It deliberately contains no raw provider response or credential material.
type DiagnosticUnavailable struct {
	Reason  string    `json:"reason"`
	Scope   string    `json:"scope"`
	RetryAt time.Time `json:"retry_at"`
}

func (e *DiagnosticUnavailable) Error() string { return "diagnostic deferred: " + e.Reason }

// DiagnosticAvailability reuses business cooldown/credential eligibility, but
// not the independent execution-model guard that diagnostics are meant to test.
// The model must be the resolved upstream model, not a public route alias.
func DiagnosticAvailability(a *Auth, model string, now time.Time) *DiagnosticUnavailable {
	blocked, reason, retryAt := isAuthBlockedForModel(a, model, now)
	if !blocked {
		return nil
	}
	wait := &DiagnosticUnavailable{Reason: "unavailable", Scope: "model", RetryAt: retryAt}
	switch {
	case a == nil:
		wait.Reason, wait.Scope = "credential_missing", "credential"
	case a.Disabled || a.Status == StatusDisabled:
		wait.Reason, wait.Scope = "disabled", "credential"
	case hasUnauthorizedAuthFailure(a):
		wait.Reason, wait.Scope = "unauthorized", "credential"
	default:
		if exp, ok := a.AccessTokenExpirationTime(); ok && !exp.IsZero() && !exp.After(now) {
			wait.Reason, wait.Scope = "token_expired", "credential"
		} else if a.Quota.Exceeded && a.Quota.Reason == "credential_quota" && a.Quota.NextRecoverAt.After(now) {
			wait.Reason, wait.Scope = "quota", "credential"
		} else {
			if effectiveAuthForceUntil(a).After(now) || effectiveCredQuotaForceUntil(a).After(now) || len(a.ModelStates) == 0 {
				wait.Scope = "credential"
			}
			if effectiveAuthForceUntil(a).After(now) && !(a.Quota.Exceeded && a.Quota.NextRecoverAt.After(now)) {
				wait.Reason = "cooldown"
			} else if reason == blockReasonCooldown {
				wait.Reason = "quota"
			} else if reason == blockReasonDisabled {
				wait.Reason = "disabled"
			} else if retryAt.After(now) {
				wait.Reason = "cooldown"
			}
		}
	}
	return wait
}

// DiagnosticFailureWait classifies probe failures for both the business
// scheduler and the fingerprint monitor. An overload can arrive as a 502
// stream error or as a 503 before the stream is committed.
func DiagnosticFailureWait(err error, now time.Time) *DiagnosticUnavailable {
	var local *DiagnosticUnavailable
	if errors.As(err, &local) {
		copy := *local
		return &copy
	}
	var status interface{ StatusCode() int }
	if !errors.As(err, &status) {
		return nil
	}
	code := status.StatusCode()
	delay := retryAfterFromError(err)
	wait := &DiagnosticUnavailable{Scope: "model"}
	switch code {
	case http.StatusTooManyRequests:
		if isTransientRateLimitError(err) {
			wait.Reason = "cooldown"
			wait.RetryAt = transientRateLimitRetryAfter(now, delay, false)
		} else {
			wait.Reason = "quota"
		}
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
		wait.Reason, wait.Scope = "unauthorized", "credential"
	default:
		if !isTransientCooldownStatus(code) || ((delay == nil || *delay <= 0) && code != http.StatusBadGateway && code != http.StatusServiceUnavailable) {
			return nil
		}
		wait.Reason = "cooldown"
		wait.RetryAt = recoverableFailureRetryAfterWithHint(now, delay, false)
	}
	if isCredentialScopedError(err) {
		wait.Scope = "credential"
	}
	if delay != nil && *delay > 0 {
		wait.RetryAt = now.Add(*delay)
	}
	return wait
}

// RecordDiagnosticFailure records upstream restrictions before another
// question or business request can be admitted. Local deferrals are never
// upstream failures and cannot extend their own deadline.
func (m *Manager) RecordDiagnosticFailure(ctx context.Context, a *Auth, model string, err error) {
	if m == nil || a == nil || err == nil || ctx.Err() != nil {
		return
	}
	var local *DiagnosticUnavailable
	if errors.As(err, &local) || DiagnosticFailureWait(err, time.Now()) == nil {
		return
	}
	m.MarkResult(ctx, Result{
		AuthID: a.ID, Provider: a.Provider, Model: model,
		Error: resultErrorFromError(err), RetryAfter: retryAfterFromError(err),
		CredentialScope: isCredentialScopedError(err),
	})
}

const codexRetryHintKey = "codex_upstream_retry_hint"

// codexDispatchCooldown rechecks the live model after selection and request
// preparation. Pinned verification bypasses normal selection, but must also
// respect both upstream model deadlines and credential-wide quota resets.
func (m *Manager) codexDispatchCooldown(a *Auth, model string) error {
	if m == nil || a == nil || a.Provider != "codex" {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	current := m.auths[a.ID]
	if current == nil {
		return nil
	}
	now := time.Now()
	// A model that has never been used has no model state. Its credential
	// can still have a live account-wide limit from another model.
	if q := current.Quota; q.Exceeded && q.Reason == "credential_quota" && q.NextRecoverAt.After(now) {
		_, _, until := isAuthBlockedForModel(current, model, now)
		return newModelCooldownError(model, a.Provider, laterTime(until, q.NextRecoverAt).Sub(now))
	}
	st := existingModelState(current, model)
	if st == nil || !st.Unavailable || !st.NextRetryAfter.After(now) || st.LastError == nil {
		return nil
	}
	if st.LastError.Metadata[codexRetryHintKey] != "true" && !isTemporaryOverloadError(st.LastError) {
		return nil
	}
	return newModelCooldownErrorWithCause(model, a.Provider, st.NextRetryAfter.Sub(now), cloneError(st.LastError))
}
