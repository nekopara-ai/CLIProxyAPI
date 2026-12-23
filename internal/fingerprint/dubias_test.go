package fingerprint

import (
	"context"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func dubiasCases(t *testing.T) []parityCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/dubias.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []parityCase
	for _, fixture := range ojson.ParseBytes(raw).Array() {
		c := parityCase{Prediction: fixture.Get("prediction").String(), Probability: fixture.Get("probability").Float()}
		for _, output := range fixture.Get("answers").Array() {
			c.Answers = append(c.Answers, Answer{Text: output.Get("text").String(), ExpectedCount: int(output.Get("expected_count").Int())})
		}
		cases = append(cases, c)
	}
	if len(cases) != 5 {
		t.Fatal("missing Dubias regression samples")
	}
	return cases
}

func TestDubiasReferenceParity(t *testing.T) {
	d, err := loadDubias()
	if err != nil {
		t.Fatal(err)
	}
	if len(d.models) != 89 || d.sdk.BuiltAt() != "2026-12-22T07:32:45.044Z" || d.HasModel("unregistered") {
		t.Fatal("unexpected Dubias reference bank")
	}
	for _, c := range dubiasCases(t) {
		r, err := d.analyze(c.Answers)
		if err != nil || r.Engine != "dubias" || r.Decision != "scored" || r.BankVersion != dubiasVersion ||
			r.UsedOutputs != 3 || len(r.ParsedNumbers) != 3 || !d.HasModel(c.Prediction) || r.Prediction != c.Prediction ||
			r.Probability == nil || math.Abs(*r.Probability-c.Probability) > 1e-10 || len(r.Candidates) != len(d.models) ||
			r.Candidates[0].Model != r.Prediction || r.Candidates[0].Probability != *r.Probability {
			t.Fatalf("Dubias parity failure for %s: %s, %v", c.Prediction, r.Prediction, err)
		}
		for _, n := range []int{0, 1, 2} {
			partial, err := d.analyze(c.Answers[:n])
			if err != nil || partial.UsedOutputs != n || partial.Probability != nil || partial.Prediction != "" || len(partial.Candidates) != 0 {
				t.Fatalf("partial result should have no verdict: %+v %v", partial, err)
			}
		}
	}
	if _, err := decodeDubias([]byte("{}"), dubiasCompressed); err == nil {
		t.Fatal("invalid manifest accepted")
	}
	if _, err := decodeDubias(dubiasManifest, dubiasCompressed[:100]); err == nil {
		t.Fatal("truncated detector accepted")
	}
}

func TestDubiasMonitor(t *testing.T) {
	const model = "gpt-6.2-sol"
	fixtures := dubiasCases(t)
	sorted := make([]string, 355)
	for i := range sorted {
		sorted[i] = strconv.Itoa(i + 1)
	}
	for _, tc := range []struct {
		name, mode, status, cause string
		fixture                   int
	}{
		{"pass", "reject-luna", "match", "", 4},
		{"luna", "reject-luna", "mismatch", "luna_model_detected", 0},
		{"exact", "exact", "match", "", 2},
		{"wrong-version", "exact", "mismatch", "", 3},
		{"incomplete", "reject-luna", "pending", "insufficient_valid_answers", 2},
		{"sorted", "reject-luna", "inconclusive", "not_model", 2},
		{"confidence", "reject-luna", "match", "", 2},
		{"confidence-luna", "reject-luna", "inconclusive", "low_confidence", 0},
		{"confidence-exact", "exact", "inconclusive", "low_confidence", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := setup(t)
			p := &h.cfg.Fingerprint
			p.Engine, p.Models, p.DecisionMode = "dubias", []string{model}, &tc.mode
			p.Confidence, p.RetainAnswers = ptr(0.5), ptr(true)
			if strings.HasPrefix(tc.name, "confidence") {
				p.Confidence = ptr(1.0)
			}
			var prompts []string
			h.m.probe = func(_ context.Context, _ *coreauth.Auth, gotModel, prompt string) (string, error) {
				if gotModel != model || len(prompts) >= 3 {
					t.Error("unexpected upstream probe")
					return "", nil
				}
				i := len(prompts)
				prompts = append(prompts, prompt)
				switch tc.name {
				case "incomplete":
					if i == 1 {
						return "too short", nil
					}
				case "sorted":
					return strings.Join(sorted, ","), nil
				}
				return fixtures[tc.fixture].Answers[i].Text, nil
			}
			h.cycle()
			s := h.m.Snapshot(h.a)
			if len(s.Results) != 1 || s.RequestsToday != 3 || len(prompts) != 3 || s.ResultsStale {
				t.Fatalf("invalid monitor state: calls=%d, error=%s", len(prompts), s.Error)
			}
			r := s.Results[0]
			allow := tc.status == "match"
			if r.Status != tc.status || r.Error != tc.cause || len(r.Answers) != 3 || r.BankVersion != dubiasVersion ||
				h.m.Allowed(h.a, model+"(high)") != allow || !h.m.Allowed(h.a, "gpt-6.3-astra") {
				t.Fatalf("expected %s, got %s, %s, %s", tc.status, r.Status, r.Error, r.Prediction)
			}
			seen := map[int]bool{}
			for i, answer := range r.Answers {
				n := answer.ExpectedCount
				if n < 292 || n > 332 || seen[n] || !strings.Contains(prompts[i], strconv.Itoa(n)) {
					t.Fatalf("expected one distinct count per challenge, got %d", n)
				}
				seen[n] = true
			}
			if tc.name == "incomplete" || tc.name == "sorted" {
				if len(r.Candidates) != 0 || r.Probability != nil || r.Prediction != "" {
					t.Fatal("unexpected verdict")
				}
			} else if len(r.Candidates) != 89 || r.Prediction != fixtures[tc.fixture].Prediction {
				t.Fatalf("unexpected prediction %s", r.Prediction)
			}
			restarted := New(h.m.cfg, h.m.auths, h.m.probe)
			if restarted.Allowed(h.a, model) != allow || restarted.Snapshot(h.a).RequestsToday != 3 {
				t.Fatal("restart changed routing or budget")
			}
		})
	}
}

func TestDubiasSwitchKeepsScheduleAndCancelsOldRun(t *testing.T) {
	h := setup(t)
	h.cfg.Fingerprint.Models = []string{"gpt-6-sol"}
	h.cycle()
	before := h.m.Snapshot(h.a)
	h.cfg.Fingerprint.Engine = "dubias"
	h.cycle()
	after := h.m.Snapshot(h.a)
	if !after.ResultsStale || !after.NextRunAt.Equal(before.NextRunAt) || !h.m.Allowed(h.a, "gpt-6-sol") || h.calls != 3 || after.RequestsToday != before.RequestsToday {
		t.Fatal("engine change should flag the previous score without triggering probes")
	}
	h.cfg.Fingerprint.Engine = "modeltrace"
	h.cycle()
	if h.m.Snapshot(h.a).ResultsStale || h.calls != 3 {
		t.Fatal("unexpected legacy refresh")
	}
	h.now = before.NextRunAt
	h.hook = func() { h.cfg.Fingerprint.Engine = "dubias" }
	h.cycle()
	after = h.m.Snapshot(h.a)
	if h.calls != 4 || !after.ResultsStale || !after.LastRunAt.Equal(before.LastRunAt) || after.RequestsToday != 4 {
		t.Fatal("committed a check across different engines")
	}
}

func TestDubiasQuotaWaitAndUnknownTarget(t *testing.T) {
	h := setup(t)
	h.cfg.Fingerprint.Engine = "dubias"
	h.cfg.Fingerprint.Models = []string{"unknown-model"}
	h.cycle()
	if h.calls != 0 || h.m.Snapshot(h.a).Results[0].Error != "model_not_in_reference_bank" {
		t.Fatal("exact mode probed a missing model")
	}
	h.cfg.Fingerprint.DecisionMode = ptr(config.FingerprintDecisionRejectLuna)
	h.m.probe = func(context.Context, *coreauth.Auth, string, string) (string, error) {
		h.calls++
		return "", statusFailure(429)
	}
	h.now = h.now.Add(time.Hour)
	h.cycle()
	h.cycle()
	s := h.m.Snapshot(h.a)
	if h.calls != 1 || s.RequestsToday != 1 || s.ModelStates["unknown-model"].Wait == nil || h.m.Allowed(h.a, "unknown-model") {
		t.Fatal("Dubias retried during quota wait or lost a prior exclusion")
	}
}
