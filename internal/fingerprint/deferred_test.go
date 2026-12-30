package fingerprint

import (
	"context"
	"fmt"
	"testing"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type quotaFailure struct {
	delay      time.Duration
	credential bool
}

func (e quotaFailure) Error() string              { return "synthetic quota" }
func (e quotaFailure) StatusCode() int            { return 429 }
func (e quotaFailure) RetryAfter() *time.Duration { return &e.delay }
func (e quotaFailure) IsCredentialScoped() bool   { return e.credential }

func TestKnownQuotaSkipsWithoutBudgetAndSurvivesRestart(t *testing.T) {
	h := setup(t)
	h.answers["gpt-6-astra"] = h.answers["gpt-6-sol"]
	h.cfg.Fingerprint.ExpectedModels = map[string]string{"gpt-6-astra": "gpt-6-sol"}
	deadline := h.now.Add(5 * time.Hour)
	h.a.Quota = coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: deadline}
	h.cycle()
	s := h.m.Snapshot(h.a)
	if h.calls != 0 || s.RequestsToday != 0 || len(s.History) != 0 || !s.NextRunAt.Equal(deadline) {
		t.Fatalf("known quota dispatched or recorded a verdict: %+v", s)
	}
	for _, model := range h.cfg.Fingerprint.Models {
		if s.ModelStates[model].Wait == nil || s.ModelStates[model].Result != nil || !h.m.Allowed(h.a, model) {
			t.Fatal("quota became a fingerprint failure")
		}
	}
	// Simulate a restart that lost the manager's in-memory quota and a policy edit.
	h.a.Quota = coreauth.QuotaState{}
	h.cfg.Fingerprint.Confidence = ptr(.8)
	h.m = New(h.m.cfg, h.m.auths, h.m.probe)
	h.m.now = func() time.Time { return h.now }
	h.now = deadline.Add(-time.Nanosecond)
	h.cycle()
	if h.calls != 0 {
		t.Fatal("restart/policy edit bypassed quota")
	}
	h.now = deadline
	h.cycle()
	if h.calls != 6 || h.m.Snapshot(h.a).ModelStates["gpt-6-sol"].Wait != nil {
		t.Fatal("quota did not expire")
	}
}

func TestModelQuotaDoesNotSuppressHealthySibling(t *testing.T) {
	h := setup(t)
	h.answers["gpt-6-astra"] = h.answers["gpt-6-sol"]
	h.cfg.Fingerprint.ExpectedModels = map[string]string{"gpt-6-astra": "gpt-6-sol"}
	h.a.ModelStates = map[string]*coreauth.ModelState{"gpt-6-sol(high)": {
		Unavailable: true, Quota: coreauth.QuotaState{Exceeded: true, NextRecoverAt: h.now.Add(5 * time.Hour)},
	}}
	h.cycle()
	s := h.m.Snapshot(h.a)
	if h.calls != 3 || s.RequestsToday != 3 || s.ModelStates["gpt-6-sol"].Wait == nil || s.ModelStates["gpt-6-astra"].Result == nil {
		t.Fatal("model scope/canonical matching broken")
	}
}

func TestQuotaCheckedBeforeEachQuestionAndRetry(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(fmt.Sprint(retry), func(t *testing.T) {
			h := setup(t)
			h.answers["gpt-6-astra"] = h.answers["gpt-6-sol"]
			h.cfg.Fingerprint.ExpectedModels = map[string]string{"gpt-6-astra": "gpt-6-sol"}
			h.cfg.Fingerprint.QuestionRetries = ptr(2)
			h.hook = func() {
				h.a.Quota = coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: h.now.Add(5 * time.Hour)}
			}
			if retry {
				h.answers["gpt-6-sol"] = []Answer{{"invalid", 300}}
			}
			h.cycle()
			s := h.m.Snapshot(h.a)
			if h.calls != 1 || s.RequestsToday != 1 || s.Blocked || len(s.Results) != 0 || s.History[0].Results[0].Status != "deferred" {
				t.Fatalf("mid-cycle quota ignored: %+v", s)
			}
		})
	}
}

func TestQuotaFailurePreservesVerdictAndRetryDelay(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(fmt.Sprint(mismatch), func(t *testing.T) {
			h := setup(t)
			h.answers["gpt-6-astra"] = h.answers["gpt-6-sol"]
			h.cfg.Fingerprint.ExpectedModels = map[string]string{"gpt-6-astra": "gpt-6-sol"}
			h.cfg.Fingerprint.Models = []string{"gpt-6-sol"}
			if mismatch {
				h.answers["gpt-6-sol"] = h.answers["gpt-5.6-luna"]
			}
			h.cycle()
			before := h.m.Snapshot(h.a).ModelStates["gpt-6-sol"]
			h.now = before.NextRunAt
			h.m.probe = func(context.Context, *coreauth.Auth, string, string) (string, error) {
				h.calls++
				return "", fmt.Errorf("wrapped: %w", quotaFailure{5 * time.Hour, true})
			}
			h.cycle()
			s := h.m.Snapshot(h.a)
			ms := s.ModelStates["gpt-6-sol"]
			if ms.Result.Status != "pending" || ms.Result.Error != "upstream_http_429" || ms.Blocked != before.Blocked || ms.Failures != before.Failures+1 || h.m.Allowed(h.a, "gpt-6-sol") == mismatch || !ms.NextRunAt.Equal(h.now.Add(5*time.Hour)) {
				t.Fatalf("quota failed to revoke classification or preserve retry delay: %+v", ms)
			}
			// Editing the fingerprint cooldown must not shorten the quota wait.
			h.cfg.Fingerprint.CooldownSeconds = ptr(1)
			h.cycle()
			if h.calls != 4 {
				t.Fatal("quota immediately retried")
			}
		})
	}
}

func TestDispatchAdmissionRefundAndNoHealthyWorkerStarvation(t *testing.T) {
	h := setup(t)
	h.answers["gpt-6-astra"] = h.answers["gpt-6-sol"]
	h.cfg.Fingerprint.ExpectedModels = map[string]string{"gpt-6-astra": "gpt-6-sol"}
	h.cfg.Fingerprint.Models = []string{"gpt-6-sol"}
	other := h.a.Clone()
	other.ID = "healthy"
	h.a.Quota = coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: h.now.Add(time.Hour)}
	h.m.auths = func() []*coreauth.Auth { return []*coreauth.Auth{h.a, other} }
	h.m.probe = func(_ context.Context, a *coreauth.Auth, _, _ string) (string, error) {
		h.calls++
		if a.ID != other.ID {
			t.Error("blocked credential occupied worker")
		}
		return "", &coreauth.DiagnosticUnavailable{Reason: "quota", Scope: "credential", RetryAt: h.now.Add(5 * time.Hour)}
	}
	h.cycle()
	if h.calls != 1 || h.m.Snapshot(other).RequestsToday != 0 || h.m.Snapshot(other).ModelStates["gpt-6-sol"].Wait == nil {
		t.Fatal("admission rejection was billed or blocked worker starved healthy auth")
	}
}

func TestModelScoped429PreservesSiblingAndUsesConfiguredRetry(t *testing.T) {
	h := setup(t)
	h.answers["gpt-6-astra"] = h.answers["gpt-6-sol"]
	h.cfg.Fingerprint.ExpectedModels = map[string]string{"gpt-6-astra": "gpt-6-sol"}
	h.cfg.Fingerprint.RetrySeconds, h.cfg.Fingerprint.MaxRetrySeconds = ptr(10800), ptr(10800)
	original := h.m.probe
	h.m.probe = func(ctx context.Context, a *coreauth.Auth, model, prompt string) (string, error) {
		if model == "gpt-6-sol" {
			h.calls++
			return "", quotaFailure{}
		}
		return original(ctx, a, model, prompt)
	}
	h.cycle()
	s := h.m.Snapshot(h.a)
	if h.calls != 1 || !h.m.Allowed(h.a, "gpt-6-astra") || h.m.Allowed(h.a, "gpt-6-sol") || !s.ModelStates["gpt-6-sol"].NextRunAt.Equal(h.now.Add(3*time.Hour)) {
		t.Fatal("model 429 overblocked or ignored retry configuration")
	}
}

func TestKnownQuotaCapturedBetweenScheduledRuns(t *testing.T) {
	h := setup(t)
	h.cfg.Fingerprint.Models = []string{"gpt-6-sol"}
	h.cycle()
	deadline := h.now.Add(5 * time.Hour)
	h.a.Quota = coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: deadline}
	h.cycle()
	restarted := New(h.m.cfg, h.m.auths, h.m.probe)
	ms := restarted.Snapshot(h.a).ModelStates["gpt-6-sol"]
	if h.calls != 3 || ms.Wait == nil || !ms.Wait.RetryAt.Equal(deadline) || ms.Result.Status != "match" {
		t.Fatal("quota learned between runs was not persisted independently of the verdict")
	}
}

type overloadFailure struct {
	code  int
	delay time.Duration
}

func (e overloadFailure) Error() string              { return "server_is_overloaded" }
func (e overloadFailure) StatusCode() int            { return e.code }
func (e overloadFailure) RetryAfter() *time.Duration { return &e.delay }

func TestProbeOverloadRespectsLaterDeadlineAcrossRestart(t *testing.T) {
	for _, tc := range []overloadFailure{{502, 6 * time.Second}, {503, 354 * time.Second}, {503, 1500 * time.Millisecond}, {503, 2 * time.Hour}} {
		t.Run(fmt.Sprintf("%d_%v", tc.code, tc.delay), func(t *testing.T) {
			h := setup(t)
			const model = "gpt-6-sol"
			h.cfg.Fingerprint.Models = []string{model}
			h.cfg.Fingerprint.QuestionRetries = ptr(2)
			h.cycle()
			h.now = h.m.Snapshot(h.a).ModelStates[model].NextRunAt
			upstream := h.now.Add(tc.delay)
			deadline := h.now.Add(max(tc.delay, 300*time.Second))
			attempts := 0
			h.m.probe = func(context.Context, *coreauth.Auth, string, string) (string, error) {
				attempts++
				return "", fmt.Errorf("wrapped: %w", tc)
			}
			h.cycle()
			s := h.m.Snapshot(h.a)
			ms := s.ModelStates[model]
			if attempts != 1 || s.RequestsToday != 4 || ms.Wait == nil || ms.Wait.Reason != "cooldown" || !ms.Wait.RetryAt.Equal(upstream) || !ms.NextRunAt.Equal(deadline) || ms.Blocked || ms.Result.Status != "pending" {
				t.Fatalf("attempts=%d budget=%d state=%+v", attempts, s.RequestsToday, ms)
			}
			h.m = New(h.m.cfg, h.m.auths, h.m.probe)
			h.m.now = func() time.Time { return h.now }
			h.now = deadline.Add(-time.Nanosecond)
			h.cycle()
			if attempts != 1 {
				t.Fatal("restarted probe ignored cooldown")
			}
			h.now = deadline
			h.cycle()
			if attempts != 2 {
				t.Fatalf("want one new attempt at deadline, got %d total", attempts)
			}
		})
	}
}

func TestProbeBackoffSurvivesToggleAndRestart(t *testing.T) {
	h := setup(t)
	const model = "gpt-6-sol"
	h.cfg.Fingerprint.Models = []string{model}
	h.cfg.Fingerprint.RetrySeconds = ptr(300)
	h.cfg.Fingerprint.MaxRetrySeconds = ptr(3600)
	original := h.m.probe
	h.cycle()
	h.now = h.m.Snapshot(h.a).ModelStates[model].NextRunAt
	attempts := 0
	for i, delay := range []time.Duration{6, 900, 6, 6, 6, 4500} {
		h.m.probe = func(context.Context, *coreauth.Auth, string, string) (string, error) {
			attempts++
			return "", overloadFailure{503, delay * time.Second}
		}
		h.cycle()
		deadline := h.now.Add([]time.Duration{300, 900, 1200, 2400, 3600, 4500}[i] * time.Second)
		check := func() {
			t.Helper()
			ms := h.m.Snapshot(h.a).ModelStates[model]
			if ms.Failures != i+1 || attempts != i+1 || !ms.NextRunAt.Equal(deadline) {
				t.Fatalf("failures=%d calls=%d next=%v want %v", ms.Failures, attempts, ms.NextRunAt, deadline)
			}
		}
		check()
		h.a.Disabled = true
		h.cycle()
		assertStopped(t, h.m.Snapshot(h.a))
		h.m = New(h.m.cfg, h.m.auths, h.m.probe)
		h.m.now = func() time.Time { return h.now }
		h.a.Disabled = false
		h.cycle()
		check()
		h.now = deadline.Add(-time.Nanosecond)
		h.cycle()
		check()
		h.now = deadline
	}
	h.m.probe = original
	h.cycle()
	if ms := h.m.Snapshot(h.a).ModelStates[model]; ms.Failures != 0 || ms.Result.Status != "match" {
		t.Fatal("successful probe did not reset backoff")
	}
}

func TestLegacyProbeDeadlineHonorsLocalCap(t *testing.T) {
	h := setup(t)
	const model = "gpt-6-sol"
	h.cfg.Fingerprint.Models = []string{model}
	h.cycle()
	s := h.m.states[h.a.ID]
	ms := s.ModelStates[model]
	ms.Result.Status = "pending"
	ms.Failures = 12
	ms.LastRunAt = h.now
	ms.NextRunAt = h.now.Add(6 * time.Second)
	ms.Wait = &coreauth.DiagnosticUnavailable{Reason: "cooldown", Scope: "model", RetryAt: ms.NextRunAt}
	ms.Result.Deferred = ms.Wait
	if err := h.m.saveLocked(); err != nil {
		t.Fatal(err)
	}
	h.m = New(h.m.cfg, h.m.auths, h.m.probe)
	h.m.now = func() time.Time { return h.now }
	deadline := h.now.Add(time.Hour)
	h.now = h.now.Add(7 * time.Second)
	h.cycle()
	if got := h.m.Snapshot(h.a).ModelStates[model]; !got.NextRunAt.Equal(deadline) || h.calls != 3 {
		t.Fatalf("legacy deadline not extended: %+v calls=%d", got, h.calls)
	}
	h.now = deadline
	h.cycle()
	if h.calls != 6 {
		t.Fatal("deadline moved on subsequent tick")
	}
}
