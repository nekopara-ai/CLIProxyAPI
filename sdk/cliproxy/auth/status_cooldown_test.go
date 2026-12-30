package auth

import (
	"testing"
	"time"
)

func TestCodexStatusPreservesUpstreamDeadline(t *testing.T) {
	withQuotaCooldownEnabled(t)
	const model, sibling = "gpt-6.2-sol", "gpt-6.3-astra"
	for _, tc := range []struct {
		name   string
		status int
		code   string
		whole  bool
	}{
		{"overload", 503, "server_is_overloaded", false},
		{"websocket", 429, "websocket_connection_limit_reached", false},
		{"transient", 502, "temporarily_unavailable", false},
		{"quota", 429, "usage_limit_reached", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			const id = "status-test.json"
			var m *Manager
			var exec *verifyInferenceStubExecutor
			start := func(disabled bool) {
				m = NewManager(nil, nil, nil)
				exec = &verifyInferenceStubExecutor{id: "codex"}
				m.RegisterExecutor(exec)
				a := &Auth{ID: id, FileName: id, Provider: "codex", Status: StatusActive, Disabled: disabled}
				if disabled {
					a.Status = StatusDisabled
				}
				if _, err := m.Register(ctx, a); err != nil {
					t.Fatal(err)
				}
				m.SetCooldownStateStore(NewFileCooldownStateStore(dir))
				if err := m.RestoreCooldownStates(ctx); err != nil {
					t.Fatal(err)
				}
			}
			start(false)
			delay := 350 * time.Second
			m.MarkResult(ctx, Result{AuthID: id, Provider: "codex", Model: model, Error: &Error{HTTPStatus: tc.status, Message: tc.code, Code: tc.code}, CredentialScope: tc.whole, RetryAfter: &delay})
			original, _ := m.GetByID(id)
			wait := DiagnosticAvailability(original, model, time.Now())
			if wait == nil || time.Until(wait.RetryAt) < 349*time.Second {
				t.Fatal(wait)
			}
			status := func(off bool) {
				t.Helper()
				a, _ := m.GetByID(id)
				_, ok, err := m.Modify(ctx, id, a.RegistrationEpoch, func(a *Auth) error {
					a.RequestCooldownReset()
					a.Disabled = off
					if off {
						a.Status = StatusDisabled
					} else if a.Status == StatusDisabled {
						a.Status = StatusActive
						a.Unavailable = false
						a.LastError = nil
					}
					return nil
				})
				if !ok || err != nil {
					t.Fatal(ok, err)
				}
			}
			check := func(stage string) {
				t.Helper()
				a, _ := m.GetByID(id)
				for _, target := range []string{model, sibling} {
					blocked, _, deadline := isAuthBlockedForModel(a, target, time.Now())
					want := target == model || tc.whole
					if blocked != want || (DiagnosticAvailability(a, target, time.Now()) != nil) != want || want && !deadline.Equal(wait.RetryAt) {
						t.Fatalf("%s %s blocked=%t deadline=%v want %t %v", stage, target, blocked, deadline, want, wait.RetryAt)
					}
					if want {
						if _, err := m.VerifyInference(ctx, id, target); err == nil || exec.streamCalls.Load() != 0 {
							t.Fatalf("%s %s escaped to upstream", stage, target)
						}
					}
				}
			}
			check("control")
			status(false)
			check("already enabled")
			status(true)
			status(false)
			check("toggle")
			status(true)
			status(true)
			m.PersistCooldownStates(ctx)
			start(true)
			m.PersistCooldownStates(ctx)
			status(false)
			check("disabled restart")
			start(false)
			check("enabled restart")
		})
	}
}

func TestStatusCooldownExpiryAndIdentity(t *testing.T) {
	now := time.Now()
	m := NewManager(nil, nil, nil)
	suspended := &Auth{ID: "test", Provider: "codex", Disabled: true, Status: StatusDisabled, Metadata: map[string]any{"account_id": "original"}}
	r := CooldownStateRecord{Provider: "codex", AuthID: "test", Model: "gpt-6.2-sol", NextRetryAfter: now.Add(time.Minute), LastError: &Error{HTTPStatus: 503, Message: "server_is_overloaded"}}
	suspended.suspendCooldown(r, now)
	r.NextRetryAfter = now.Add(time.Second)
	suspended.suspendCooldown(r, now)
	if rows := m.cooldownStateRecordsForAuthLocked(suspended, now); len(rows) != 1 || !rows[0].NextRetryAfter.Equal(now.Add(time.Minute)) {
		t.Fatal("shortened a live cooldown")
	}
	if rows := m.cooldownStateRecordsForAuthLocked(suspended, now.Add(time.Minute)); len(rows) > 0 {
		t.Fatal("persisted an expired cooldown")
	}
	active := suspended.Clone()
	active.Status, active.Disabled = StatusActive, false
	if m.preserveStatusCooldowns(active, suspended, now.Add(time.Minute)) || len(active.suspendedCooldowns) > 0 {
		t.Fatal("expired restriction restored")
	}
	active.Metadata["account_id"] = "replacement"
	if m.preserveStatusCooldowns(active, suspended, now) {
		t.Fatal("inherited previous account restriction")
	}
}
