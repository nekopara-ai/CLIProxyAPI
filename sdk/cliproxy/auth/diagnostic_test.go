package auth

import (
	"net/http"
	"testing"
	"time"
)

func TestDiagnosticAdmissionMatchesBusinessGate(t *testing.T) {
	now := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		a    *Auth
		want string
	}{
		{"missing", nil, "credential_missing"},
		{"manual", &Auth{Disabled: true}, "disabled"},
		{"status-disabled", &Auth{Status: StatusDisabled}, "disabled"},
		{"expired", &Auth{Metadata: map[string]any{"access_token": "synthetic", "expired": now.Add(-time.Second).Format(time.RFC3339)}}, "token_expired"},
		{"credential-quota", &Auth{Quota: QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: now.Add(5 * time.Hour)}}, "quota"},
		{"expired-quota", &Auth{Unavailable: true, Quota: QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: now}}, ""},
		{"forced", &Auth{Unavailable: true, NextRetryAfter: now.Add(time.Hour), LastError: &Error{Code: ErrorCodeForceCooldown, HTTPStatus: http.StatusTooManyRequests}}, "cooldown"},
		{"model-quota", &Auth{ModelStates: map[string]*ModelState{"gpt-6-sol(high)": {Unavailable: true, Quota: QuotaState{Exceeded: true, NextRecoverAt: now.Add(time.Hour)}}}}, "quota"},
		{"sibling-quota", &Auth{Unavailable: true, Quota: QuotaState{Exceeded: true}, ModelStates: map[string]*ModelState{"gpt-6-astra": {Unavailable: true, Quota: QuotaState{Exceeded: true, NextRecoverAt: now.Add(time.Hour)}}}}, ""},
		{"healthy", &Auth{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wait := DiagnosticAvailability(tc.a, "gpt-6-sol", now)
			blocked, _, deadline := isAuthBlockedForModel(tc.a, "gpt-6-sol", now)
			if blocked != (wait != nil) {
				t.Fatal("diagnostic gate diverged from business")
			}
			if tc.want == "" {
				if wait != nil {
					t.Fatalf("unexpected wait %+v", wait)
				}
				return
			}
			if wait == nil || wait.Reason != tc.want || !wait.RetryAt.Equal(deadline) {
				t.Fatalf("wait %+v, want %s", wait, tc.want)
			}
		})
	}
}

type diagnosticOverload struct{ delay time.Duration }

func (e diagnosticOverload) Error() string              { return "server_is_overloaded" }
func (e diagnosticOverload) StatusCode() int            { return 503 }
func (e diagnosticOverload) RetryAfter() *time.Duration { return &e.delay }

func TestDiagnosticOverloadProtectsBusinessAndPinnedVerification(t *testing.T) {
	ctx := WithSkipPersist(t.Context())
	m := NewManager(nil, nil, nil)
	exec := &verifyInferenceStubExecutor{id: "codex"}
	m.RegisterExecutor(exec)
	const model = "gpt-6.2-sol"
	a, err := m.Register(ctx, &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	seq := m.NextExecutionSeq()
	before := time.Now()
	m.RecordDiagnosticFailure(ctx, a, model, diagnosticOverload{354 * time.Second})
	current, _ := m.GetByID(a.ID)
	wait := DiagnosticAvailability(current, model+"(high)", time.Now())
	if wait == nil || wait.Reason != "cooldown" || wait.RetryAt.Before(before.Add(354*time.Second)) || wait.RetryAt.After(time.Now().Add(354*time.Second)) {
		t.Fatalf("wrong cooldown: %+v", wait)
	}
	m.RecordDiagnosticFailure(ctx, a, model, diagnosticOverload{6 * time.Second})
	m.MarkResult(ctx, Result{AuthID: a.ID, Provider: a.Provider, Model: model, Success: true, ExecutionSeq: seq})
	current, _ = m.GetByID(a.ID)
	if blocked, _, until := isAuthBlockedForModel(current, model, time.Now()); !blocked || !until.Equal(wait.RetryAt) {
		t.Fatalf("late result changed deadline: %v", until)
	}
	if m.codexDispatchCooldown(a, model) == nil || m.codexDispatchCooldown(a, "gpt-6.3-astra") != nil {
		t.Fatal("stale snapshot or sibling scope")
	}
	if _, err = m.VerifyInference(ctx, a.ID, model); err == nil || exec.streamCalls.Load() != 0 {
		t.Fatalf("verification bypassed cooldown: %v", err)
	}
}

func TestPinnedVerificationRespectsExplicitHTTPRetryHint(t *testing.T) {
	ctx := WithSkipPersist(t.Context())
	m := NewManager(nil, nil, nil)
	exec := &verifyInferenceStubExecutor{id: "codex"}
	m.RegisterExecutor(exec)
	a, err := m.Register(ctx, &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	const model = "gpt-6.2-sol"
	delay := 354 * time.Second
	m.MarkResult(ctx, Result{AuthID: a.ID, Provider: a.Provider, Model: model, Error: &Error{HTTPStatus: 503, Message: "upstream 503"}, RetryAfter: &delay})
	if _, err = m.VerifyInference(ctx, a.ID, model); err == nil || exec.streamCalls.Load() != 0 {
		t.Fatalf("verification bypassed explicit retry hint: %v", err)
	}
}

func TestWebsocketRetryHintBlocksAllCodexDispatches(t *testing.T) {
	ctx := WithSkipPersist(t.Context())
	m := NewManager(nil, nil, nil)
	exec := &verifyInferenceStubExecutor{id: "codex"}
	m.RegisterExecutor(exec)
	a, err := m.Register(ctx, &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	const model = "gpt-6.2-sol"
	delay := 30 * time.Second
	before := time.Now()
	m.MarkResult(ctx, Result{AuthID: a.ID, Provider: a.Provider, Model: model, Error: &Error{HTTPStatus: 429, Message: "websocket_connection_limit_reached"}, RetryAfter: &delay})
	curr, _ := m.GetByID(a.ID)
	wait := DiagnosticAvailability(curr, model, before)
	if wait == nil || wait.RetryAt.Before(before.Add(delay)) || DiagnosticAvailability(curr, model, wait.RetryAt) != nil {
		t.Fatalf("wrong fingerprint deadline: %+v", wait)
	}
	if m.codexDispatchCooldown(a, model) == nil || m.codexDispatchCooldown(a, "gpt-6.3-astra") != nil {
		t.Error("stale dispatch bypassed retry hint or blocked sibling")
	}
	if _, err = m.VerifyInference(ctx, a.ID, model); err == nil || exec.streamCalls.Load() != 0 {
		t.Fatalf("pinned verification bypassed cooldown: %v", err)
	}
}

func TestCodexCredentialQuotaGatesPinnedSibling(t *testing.T) {
	ctx := WithSkipPersist(t.Context())
	m := NewManager(nil, nil, nil)
	exec := &verifyInferenceStubExecutor{id: "codex"}
	m.RegisterExecutor(exec)
	a, err := m.Register(ctx, &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	const model = "gpt-6.2-sol"
	const sibling = "gpt-6.3-astra"
	delay := 135 * time.Second
	m.MarkResult(ctx, Result{AuthID: a.ID, Provider: a.Provider, Model: model, CredentialScope: true, Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage_limit_reached"}, RetryAfter: &delay})
	current, _ := m.GetByID(a.ID)
	wait := DiagnosticAvailability(current, sibling, time.Now())
	if wait == nil || wait.Scope != "credential" || wait.Reason != "quota" {
		t.Fatalf("missing sibling quota: %+v", wait)
	}
	if m.codexDispatchCooldown(a, sibling) == nil {
		t.Error("stale selection bypassed credential quota")
	}
	if _, err = m.VerifyInference(ctx, a.ID, sibling); err == nil || exec.streamCalls.Load() != 0 {
		t.Fatalf("sibling verification reached upstream: %v", err)
	}
	m.mu.Lock()
	m.auths[a.ID].Quota.NextRecoverAt = time.Now().Add(-time.Second)
	m.mu.Unlock()
	if m.codexDispatchCooldown(a, sibling) != nil {
		t.Fatal("expired quota blocked an unrelated model")
	}
}
