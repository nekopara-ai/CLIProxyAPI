package auth

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"gopkg.in/yaml.v3"
)

type concurrencyTestExecutor struct {
	id          string
	mu          sync.Mutex
	activeByID  map[string]int
	peakByID    map[string]int
	entered     chan string
	release     chan struct{}
	failAuthID  string
	failErr     error
	streamGate  chan struct{}
	streamChunk []byte
}

func newConcurrencyTestExecutor(id string) *concurrencyTestExecutor {
	return &concurrencyTestExecutor{
		id:          id,
		activeByID:  make(map[string]int),
		peakByID:    make(map[string]int),
		entered:     make(chan string, 32),
		release:     make(chan struct{}),
		streamChunk: []byte(`{"delta":"ok"}`),
	}
}

func (e *concurrencyTestExecutor) Identifier() string { return e.id }

func (e *concurrencyTestExecutor) Execute(ctx context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.mu.Lock()
	e.activeByID[auth.ID]++
	if e.activeByID[auth.ID] > e.peakByID[auth.ID] {
		e.peakByID[auth.ID] = e.activeByID[auth.ID]
	}
	fail := e.failAuthID != "" && auth.ID == e.failAuthID
	failErr := e.failErr
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		e.activeByID[auth.ID]--
		e.mu.Unlock()
	}()

	if e.entered != nil {
		e.entered <- auth.ID
	}
	if fail {
		return cliproxyexecutor.Response{}, failErr
	}
	if e.release != nil {
		select {
		case <-e.release:
		case <-ctx.Done():
			return cliproxyexecutor.Response{}, ctx.Err()
		}
	}
	return cliproxyexecutor.Response{Payload: []byte(`{"auth":"` + auth.ID + `"}`)}, nil
}

func (e *concurrencyTestExecutor) ExecuteStream(ctx context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	ch := make(chan cliproxyexecutor.StreamChunk, 2)
	gate := e.streamGate
	chunkPayload := e.streamChunk
	if e.entered != nil {
		e.entered <- auth.ID
	}
	go func() {
		defer close(ch)
		ch <- cliproxyexecutor.StreamChunk{Payload: chunkPayload}
		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
			}
		}
	}()
	return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
}

func (e *concurrencyTestExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}

func (e *concurrencyTestExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, errors.New("not supported")
}

func (e *concurrencyTestExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not supported")
}

func setupStandaloneConcurrencyManager(t *testing.T, limits map[string]int, wait string, auths ...*Auth) (*Manager, *concurrencyTestExecutor) {
	t.Helper()
	mgr := NewManager(nil, &RoundRobinSelector{}, nil)
	exec := newConcurrencyTestExecutor("codex")
	mgr.RegisterExecutor(exec)
	cfg := &internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			Strategy:                     "round-robin",
			MaxCredentialConcurrency:     limits,
			MaxCredentialConcurrencyWait: wait,
		},
	}
	mgr.SetConfig(cfg)
	for _, a := range auths {
		if _, errReg := mgr.Register(context.Background(), a); errReg != nil {
			t.Fatalf("Register(%s) error: %v", a.ID, errReg)
		}
		id := a.ID
		provider := a.Provider
		registry.GetGlobalRegistry().RegisterClient(id, provider, []*registry.ModelInfo{{ID: "gpt-6.2-sol"}})
		t.Cleanup(func() {
			registry.GetGlobalRegistry().UnregisterClient(id)
		})
	}
	return mgr, exec
}

func TestStandaloneConcurrency_SpillsOverAndRejectsWithoutCooldown(t *testing.T) {
	a := &Auth{ID: "cred-a", Provider: "codex", Status: StatusActive}
	b := &Auth{ID: "cred-b", Provider: "codex", Status: StatusActive}
	mgr, exec := setupStandaloneConcurrencyManager(t, map[string]int{"codex": 2}, "0s", a, b)

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[idx] = mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
		}()
	}

	// Wait until all 4 slots (2 on cred-a, 2 on cred-b) are actively held.
	seen := make(map[string]int)
	for i := 0; i < 4; i++ {
		select {
		case id := <-exec.entered:
			seen[id]++
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for 4 concurrent executions, got %v", seen)
		}
	}
	if seen["cred-a"] != 2 || seen["cred-b"] != 2 {
		t.Fatalf("expected 2 slots on cred-a and 2 on cred-b, got %v", seen)
	}
	if gotA, gotB := mgr.StandaloneCredentialInFlight("cred-a"), mgr.StandaloneCredentialInFlight("cred-b"); gotA != 2 || gotB != 2 {
		t.Fatalf("StandaloneCredentialInFlight = (%d, %d), want (2, 2)", gotA, gotB)
	}

	// 5th concurrent request must fail immediately with 429 StandaloneConcurrencyBusyError.
	_, errFifth := mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
	var busyErr *StandaloneConcurrencyBusyError
	if !errors.As(errFifth, &busyErr) {
		t.Fatalf("5th request error = %v, want *StandaloneConcurrencyBusyError", errFifth)
	}
	if busyErr.StatusCode() != http.StatusTooManyRequests {
		t.Fatalf("busyErr.StatusCode() = %d, want 429", busyErr.StatusCode())
	}

	// Verify saturation did NOT put either credential into cooldown.
	for _, id := range []string{"cred-a", "cred-b"} {
		cur, ok := mgr.GetByID(id)
		if !ok {
			t.Fatalf("missing auth %s", id)
		}
		if cur.Unavailable || !cur.NextRetryAfter.IsZero() {
			t.Fatalf("auth %s unexpectedly cooled down after concurrency limit: unavailable=%v nextRetry=%v", id, cur.Unavailable, cur.NextRetryAfter)
		}
	}

	close(exec.release)
	wg.Wait()
	for i, errReq := range errs {
		if errReq != nil {
			t.Fatalf("request %d failed: %v", i, errReq)
		}
	}
	if gotA, gotB := mgr.StandaloneCredentialInFlight("cred-a"), mgr.StandaloneCredentialInFlight("cred-b"); gotA != 0 || gotB != 0 {
		t.Fatalf("after completion StandaloneCredentialInFlight = (%d, %d), want (0, 0)", gotA, gotB)
	}
}

func TestStandaloneConcurrency_StreamHoldsSlotUntilStreamEnds(t *testing.T) {
	a := &Auth{ID: "cred-stream", Provider: "codex", Status: StatusActive}
	mgr, exec := setupStandaloneConcurrencyManager(t, map[string]int{"codex": 1}, "0s", a)
	exec.streamGate = make(chan struct{})

	res, errStream := mgr.ExecuteStream(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
	if errStream != nil {
		t.Fatalf("ExecuteStream error: %v", errStream)
	}
	// Read first chunk: stream is still open, so slot must remain held.
	select {
	case _, ok := <-res.Chunks:
		if !ok {
			t.Fatal("stream closed prematurely")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first stream chunk")
	}
	if got := mgr.StandaloneCredentialInFlight("cred-stream"); got != 1 {
		t.Fatalf("in-flight during open stream = %d, want 1", got)
	}

	// Second concurrent stream must be rejected while first is still streaming.
	_, errSecond := mgr.ExecuteStream(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
	var busyErr *StandaloneConcurrencyBusyError
	if !errors.As(errSecond, &busyErr) {
		t.Fatalf("2nd stream error = %v, want *StandaloneConcurrencyBusyError", errSecond)
	}

	// Finish the first stream and drain channel.
	close(exec.streamGate)
	for range res.Chunks {
	}
	if got := mgr.StandaloneCredentialInFlight("cred-stream"); got != 0 {
		t.Fatalf("in-flight after stream close = %d, want 0", got)
	}
}

func TestStandaloneConcurrency_StreamCancelReleasesSlot(t *testing.T) {
	a := &Auth{ID: "cred-cancel", Provider: "codex", Status: StatusActive}
	mgr, exec := setupStandaloneConcurrencyManager(t, map[string]int{"codex": 1}, "0s", a)
	exec.streamGate = make(chan struct{})

	ctx, cancel := context.WithCancel(context.Background())
	res, errStream := mgr.ExecuteStream(ctx, []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
	if errStream != nil {
		t.Fatalf("ExecuteStream error: %v", errStream)
	}
	<-res.Chunks
	if got := mgr.StandaloneCredentialInFlight("cred-cancel"); got != 1 {
		t.Fatalf("in-flight before cancel = %d, want 1", got)
	}

	cancel()
	for range res.Chunks {
	}
	if got := mgr.StandaloneCredentialInFlight("cred-cancel"); got != 0 {
		t.Fatalf("in-flight after cancel = %d, want 0", got)
	}
}

func TestStandaloneConcurrency_BoundedWaitAcquiresReleasedSlot(t *testing.T) {
	a := &Auth{ID: "cred-wait", Provider: "codex", Status: StatusActive}
	mgr, exec := setupStandaloneConcurrencyManager(t, map[string]int{"codex": 1}, "3s", a)

	var firstErr error
	var firstDone sync.WaitGroup
	firstDone.Add(1)
	go func() {
		defer firstDone.Done()
		_, firstErr = mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
	}()
	<-exec.entered

	var secondErr error
	var secondDone sync.WaitGroup
	secondDone.Add(1)
	go func() {
		defer secondDone.Done()
		_, secondErr = mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
	}()

	// Release first request; second waiter should wake immediately and succeed.
	close(exec.release)
	firstDone.Wait()
	secondDone.Wait()
	if firstErr != nil || secondErr != nil {
		t.Fatalf("unexpected errors: first=%v second=%v", firstErr, secondErr)
	}
	if got := mgr.StandaloneCredentialInFlight("cred-wait"); got != 0 {
		t.Fatalf("in-flight after both done = %d, want 0", got)
	}
}

func TestStandaloneConcurrency_PerCredentialOverrideAndHotReload(t *testing.T) {
	a := &Auth{
		ID:       "cred-cap1",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{"max_concurrency": 1},
	}
	b := &Auth{
		ID:       "cred-unlimited",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{"max_concurrency": -1},
	}
	mgr, exec := setupStandaloneConcurrencyManager(t, map[string]int{"codex": 5}, "0s", a, b)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
		}()
	}
	seen := make(map[string]int)
	for i := 0; i < 4; i++ {
		select {
		case id := <-exec.entered:
			seen[id]++
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for 4 executions, got %v", seen)
		}
	}
	if seen["cred-cap1"] != 1 || seen["cred-unlimited"] != 3 {
		t.Fatalf("expected cred-cap1=1 and cred-unlimited=3, got %v", seen)
	}
	close(exec.release)
	wg.Wait()

	// Hot-reload config to lower codex default to 5 -> 0 (unlimited) and verify update takes effect.
	mgr.SetConfig(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			Strategy:                 "round-robin",
			MaxCredentialConcurrency: map[string]int{},
		},
	})
	c := &Auth{ID: "cred-default", Provider: "codex", Status: StatusActive}
	if _, errReg := mgr.Register(context.Background(), c); errReg != nil {
		t.Fatalf("Register error: %v", errReg)
	}
	if limit := mgr.standaloneConcurrency.limitForLocked(c, "codex"); limit != 0 {
		t.Fatalf("after hot-reload clear, limit = %d, want 0", limit)
	}
}

func TestStandaloneConcurrency_RetryReleasesFailedSlotBeforeFallback(t *testing.T) {
	a := &Auth{ID: "cred-fail", Provider: "codex", Status: StatusActive}
	b := &Auth{ID: "cred-ok", Provider: "codex", Status: StatusActive}
	mgr, exec := setupStandaloneConcurrencyManager(t, map[string]int{"codex": 1}, "0s", a, b)
	exec.failAuthID = "cred-fail"
	exec.failErr = &Error{Code: "server_is_overloaded", Message: "overloaded", Retryable: true, HTTPStatus: http.StatusServiceUnavailable}
	close(exec.release)

	var triedCount atomic.Int32
	go func() {
		for range exec.entered {
			triedCount.Add(1)
		}
	}()
	resp, errExec := mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{})
	close(exec.entered)
	if errExec != nil {
		t.Fatalf("Execute failed despite healthy fallback: %v", errExec)
	}
	if string(resp.Payload) != `{"auth":"cred-ok"}` {
		t.Fatalf("unexpected payload %q", string(resp.Payload))
	}
	if gotFail, gotOk := mgr.StandaloneCredentialInFlight("cred-fail"), mgr.StandaloneCredentialInFlight("cred-ok"); gotFail != 0 || gotOk != 0 {
		t.Fatalf("in-flight after retry = (%d, %d), want (0, 0)", gotFail, gotOk)
	}
}

func TestStandaloneConcurrency_RoutingConfigYAMLAndClone(t *testing.T) {
	raw := `
routing:
  strategy: weighted-round-robin
  max-credential-concurrency:
    codex: 5
  max-credential-concurrency-wait: 3s
`
	var cfg internalconfig.Config
	if errUnmarshal := yaml.Unmarshal([]byte(raw), &cfg); errUnmarshal != nil {
		t.Fatalf("yaml.Unmarshal error: %v", errUnmarshal)
	}
	if got := cfg.Routing.MaxCredentialConcurrency["codex"]; got != 5 {
		t.Fatalf("MaxCredentialConcurrency[codex] = %d, want 5", got)
	}
	if cfg.Routing.MaxCredentialConcurrencyWait != "3s" {
		t.Fatalf("MaxCredentialConcurrencyWait = %q, want 3s", cfg.Routing.MaxCredentialConcurrencyWait)
	}
	cloned := cfg.CloneForRuntime()
	cloned.Routing.MaxCredentialConcurrency["codex"] = 99
	if cfg.Routing.MaxCredentialConcurrency["codex"] != 5 {
		t.Fatalf("CloneForRuntime shared map reference")
	}
}

func TestStandaloneConcurrency_SessionAffinityWeightedBurstCapsAt5(t *testing.T) {
	sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: &WeightedRoundRobinSelector{},
		TTL:      time.Hour,
	})
	mgr := NewManager(nil, sel, nil)
	exec := newConcurrencyTestExecutor("codex")
	exec.entered = make(chan string, 64)
	mgr.RegisterExecutor(exec)
	mgr.SetConfig(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			Strategy:                     "weighted-round-robin",
			SessionAffinity:              true,
			MaxCredentialConcurrency:     map[string]int{"codex": 5},
			MaxCredentialConcurrencyWait: "0s",
		},
	})
	for _, id := range []string{"cred-aff-a", "cred-aff-b"} {
		a := &Auth{ID: id, Provider: "codex", Status: StatusActive}
		if _, errReg := mgr.Register(context.Background(), a); errReg != nil {
			t.Fatalf("Register(%s) error: %v", id, errReg)
		}
		cid := id
		registry.GetGlobalRegistry().RegisterClient(cid, "codex", []*registry.ModelInfo{{ID: "gpt-6.2-sol"}})
		t.Cleanup(func() {
			registry.GetGlobalRegistry().UnregisterClient(cid)
		})
	}

	// Launch 10 concurrent requests sharing the same X-Session-ID: 5 fill the bound
	// credential and 5 must spill over to the second credential without exceeding 5 each.
	hdr := http.Header{"X-Session-Id": []string{"sess-burst-1"}}
	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := 0; i < 10; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[idx] = mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{Headers: hdr.Clone()})
		}()
	}

	seen := make(map[string]int)
	for i := 0; i < 10; i++ {
		select {
		case id := <-exec.entered:
			seen[id]++
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for 10 concurrent executions, got %v", seen)
		}
	}
	if seen["cred-aff-a"] != 5 || seen["cred-aff-b"] != 5 {
		t.Fatalf("expected 5 each across cred-aff-a and cred-aff-b, got %v", seen)
	}

	// 11th request while both credentials are at 5/5 must return 429 busy.
	_, err11 := mgr.Execute(context.Background(), []string{"codex"}, cliproxyexecutor.Request{Model: "gpt-6.2-sol"}, cliproxyexecutor.Options{Headers: hdr.Clone()})
	var busyErr *StandaloneConcurrencyBusyError
	if !errors.As(err11, &busyErr) {
		t.Fatalf("11th request error = %v, want *StandaloneConcurrencyBusyError", err11)
	}

	close(exec.release)
	wg.Wait()
	for i, errReq := range errs {
		if errReq != nil {
			t.Fatalf("request %d failed: %v", i, errReq)
		}
	}
	exec.mu.Lock()
	peakA, peakB := exec.peakByID["cred-aff-a"], exec.peakByID["cred-aff-b"]
	exec.mu.Unlock()
	if peakA > 5 || peakB > 5 {
		t.Fatalf("peak concurrency exceeded 5: a=%d b=%d", peakA, peakB)
	}
}
