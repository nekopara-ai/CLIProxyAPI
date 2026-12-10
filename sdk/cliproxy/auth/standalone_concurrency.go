package auth

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const (
	defaultStandaloneConcurrencyWait       = 3 * time.Second
	defaultStandaloneConcurrencyRetryAfter = time.Second
)

// StandaloneConcurrencyBusyError indicates that all eligible standalone credentials
// are currently at their configured per-credential concurrency limit.
type StandaloneConcurrencyBusyError struct {
	cause      *Error
	retryAfter time.Duration
}

// NewStandaloneConcurrencyBusyError creates a typed standalone concurrency saturation error.
func NewStandaloneConcurrencyBusyError(message string, retryAfter time.Duration) error {
	message = strings.TrimSpace(message)
	if message == "" {
		message = "credential concurrency limit exceeded"
	}
	if retryAfter <= 0 {
		retryAfter = defaultStandaloneConcurrencyRetryAfter
	}
	return &StandaloneConcurrencyBusyError{
		cause: &Error{
			Code:       "credential_concurrency_exceeded",
			Message:    message,
			Retryable:  true,
			HTTPStatus: http.StatusTooManyRequests,
		},
		retryAfter: retryAfter,
	}
}

func (e *StandaloneConcurrencyBusyError) Error() string {
	if e == nil || e.cause == nil {
		return "credential concurrency limit exceeded"
	}
	return e.cause.Error()
}

func (e *StandaloneConcurrencyBusyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func (e *StandaloneConcurrencyBusyError) StatusCode() int {
	if e == nil || e.cause == nil || e.cause.HTTPStatus <= 0 {
		return http.StatusTooManyRequests
	}
	return e.cause.HTTPStatus
}

func (e *StandaloneConcurrencyBusyError) RetryAfter() *time.Duration {
	if e == nil || e.retryAfter <= 0 {
		return nil
	}
	d := e.retryAfter
	return &d
}

// standaloneCredentialLimiter enforces per-credential in-flight execution caps
// for standalone (non-Home) CPA instances.
type standaloneCredentialLimiter struct {
	mu          sync.Mutex
	active      map[string]int
	notifyCh    chan struct{}
	byProvider  map[string]int
	waitTimeout time.Duration
	waitSet     bool
}

func newStandaloneCredentialLimiter() *standaloneCredentialLimiter {
	return &standaloneCredentialLimiter{
		active:      make(map[string]int),
		notifyCh:    make(chan struct{}),
		byProvider:  make(map[string]int),
		waitTimeout: defaultStandaloneConcurrencyWait,
	}
}

func (l *standaloneCredentialLimiter) configure(limits map[string]int, waitRaw string) {
	if l == nil {
		return
	}
	normalized := make(map[string]int, len(limits))
	for rawProvider, limit := range limits {
		if limit <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(rawProvider))
		if key == "" {
			continue
		}
		if key != "*" {
			if canonical := canonicalSchedulingProvider(key); canonical != "" {
				key = canonical
			}
		}
		normalized[key] = limit
	}

	wait := defaultStandaloneConcurrencyWait
	waitSet := false
	if trimmed := strings.TrimSpace(waitRaw); trimmed != "" {
		if parsed, errParse := time.ParseDuration(trimmed); errParse == nil && parsed >= 0 {
			wait = parsed
			waitSet = true
		}
	}

	l.mu.Lock()
	l.byProvider = normalized
	l.waitTimeout = wait
	l.waitSet = waitSet
	// Wake any waiters in case limits were raised or removed via hot reload.
	close(l.notifyCh)
	l.notifyCh = make(chan struct{})
	l.mu.Unlock()
}

func parseCredentialMaxConcurrencyOverride(auth *Auth) (int, bool) {
	if auth == nil {
		return 0, false
	}
	if auth.Metadata != nil {
		for _, key := range []string{"max_concurrency", "max-concurrency"} {
			if raw, exists := auth.Metadata[key]; exists {
				if parsed, ok := parseConcurrencyIntValue(raw); ok {
					return parsed, true
				}
			}
		}
	}
	if auth.Attributes != nil {
		for _, key := range []string{"max_concurrency", "max-concurrency"} {
			if raw, exists := auth.Attributes[key]; exists {
				if parsed, ok := parseConcurrencyIntValue(raw); ok {
					return parsed, true
				}
			}
		}
	}
	return 0, false
}

func parseConcurrencyIntValue(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int32:
		return int(v), true
	case int64:
		return int(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, false
		}
		return int(v), true
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return 0, false
		}
		parsed, errParse := strconv.Atoi(trimmed)
		if errParse != nil {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

func (l *standaloneCredentialLimiter) limitForLocked(auth *Auth, provider string) int {
	if override, ok := parseCredentialMaxConcurrencyOverride(auth); ok {
		if override < 0 {
			return 0
		}
		if override > 0 {
			return override
		}
	}
	providerKey := canonicalSchedulingProvider(provider)
	if providerKey != "" {
		if limit, ok := l.byProvider[providerKey]; ok && limit > 0 {
			return limit
		}
	}
	if fallback, ok := l.byProvider["*"]; ok && fallback > 0 {
		return fallback
	}
	return 0
}

func (l *standaloneCredentialLimiter) notifyChannel() <-chan struct{} {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	ch := l.notifyCh
	l.mu.Unlock()
	return ch
}

func (l *standaloneCredentialLimiter) getWaitTimeout() time.Duration {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	wait := l.waitTimeout
	l.mu.Unlock()
	return wait
}

func (l *standaloneCredentialLimiter) activeCount(authID string) int {
	if l == nil || strings.TrimSpace(authID) == "" {
		return 0
	}
	l.mu.Lock()
	count := l.active[authID]
	l.mu.Unlock()
	return count
}

func (l *standaloneCredentialLimiter) tryAcquire(auth *Auth, provider string) (func(), bool, int) {
	if l == nil || auth == nil || strings.TrimSpace(auth.ID) == "" {
		return func() {}, true, 0
	}
	authID := auth.ID
	l.mu.Lock()
	limit := l.limitForLocked(auth, provider)
	if limit <= 0 {
		l.mu.Unlock()
		return func() {}, true, 0
	}
	if l.active[authID] >= limit {
		l.mu.Unlock()
		return nil, false, limit
	}
	l.active[authID]++
	l.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			l.mu.Lock()
			if cur := l.active[authID]; cur > 1 {
				l.active[authID] = cur - 1
			} else {
				delete(l.active, authID)
			}
			close(l.notifyCh)
			l.notifyCh = make(chan struct{})
			l.mu.Unlock()
		})
	}
	return release, true, limit
}

func (m *Manager) configureStandaloneCredentialConcurrency(cfg *internalconfig.Config) {
	if m == nil || m.standaloneConcurrency == nil {
		return
	}
	if cfg == nil {
		m.standaloneConcurrency.configure(nil, "")
		return
	}
	m.standaloneConcurrency.configure(cfg.Routing.MaxCredentialConcurrency, cfg.Routing.MaxCredentialConcurrencyWait)
}

// StandaloneCredentialInFlight returns the current concurrency-tracked active
// execution count for a standalone credential ID.
func (m *Manager) StandaloneCredentialInFlight(authID string) int {
	if m == nil || m.standaloneConcurrency == nil || m.HomeEnabled() {
		return 0
	}
	return m.standaloneConcurrency.activeCount(authID)
}

// pickNextWithStandaloneConcurrency selects an eligible standalone credential
// and acquires one concurrency slot for it. Saturated credentials are skipped
// so selection spills over to other available credentials; if all eligible
// credentials are saturated, it waits up to the configured wait budget for any
// slot release before returning StandaloneConcurrencyBusyError.
func (m *Manager) pickNextWithStandaloneConcurrency(
	ctx context.Context,
	providers []string,
	routeModel string,
	pickOpts cliproxyexecutor.Options,
	tried map[string]struct{},
) (*Auth, ProviderExecutor, string, func(), error) {
	if m == nil || m.HomeEnabled() || m.standaloneConcurrency == nil {
		auth, executor, provider, errPick := m.pickNextMixedWithLazyDiscovery(ctx, providers, routeModel, pickOpts, tried)
		return auth, executor, provider, func() {}, errPick
	}

	limiter := m.standaloneConcurrency
	var deadline time.Time
	saturated := make(map[string]struct{})
	var passNotifyCh <-chan struct{}

	for {
		if ctx != nil {
			if errCtx := ctx.Err(); errCtx != nil {
				return nil, nil, "", nil, errCtx
			}
		}
		// Snapshot the release channel at the start of each full pool scan so any
		// release on an earlier saturated credential closes passNotifyCh and wakes
		// the wait immediately with zero lost wakeups.
		if len(saturated) == 0 {
			passNotifyCh = limiter.notifyChannel()
		}

		var pickTried map[string]struct{}
		if len(saturated) == 0 {
			pickTried = tried
		} else {
			pickTried = make(map[string]struct{}, len(tried)+len(saturated))
			for id := range tried {
				pickTried[id] = struct{}{}
			}
			for id := range saturated {
				pickTried[id] = struct{}{}
			}
		}

		auth, executor, provider, errPick := m.pickNextMixedWithLazyDiscovery(ctx, providers, routeModel, pickOpts, pickTried)
		if errPick == nil {
			release, acquired, _ := limiter.tryAcquire(auth, provider)
			if acquired {
				return auth, executor, provider, release, nil
			}
			saturated[auth.ID] = struct{}{}
			continue
		}

		if len(saturated) == 0 {
			return nil, nil, "", nil, errPick
		}

		waitBudget := limiter.getWaitTimeout()
		if waitBudget <= 0 {
			return nil, nil, "", nil, NewStandaloneConcurrencyBusyError(
				fmt.Sprintf("all %d available credential(s) reached max concurrency", len(saturated)),
				defaultStandaloneConcurrencyRetryAfter,
			)
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(waitBudget)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, nil, "", nil, NewStandaloneConcurrencyBusyError(
				fmt.Sprintf("all %d available credential(s) reached max concurrency", len(saturated)),
				defaultStandaloneConcurrencyRetryAfter,
			)
		}

		timer := time.NewTimer(remaining)
		var waitErr error
		select {
		case <-passNotifyCh:
		case <-timer.C:
			waitErr = NewStandaloneConcurrencyBusyError(
				fmt.Sprintf("all %d available credential(s) reached max concurrency", len(saturated)),
				defaultStandaloneConcurrencyRetryAfter,
			)
		case <-ctxDone(ctx):
			waitErr = ctx.Err()
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if waitErr != nil {
			return nil, nil, "", nil, waitErr
		}
		clear(saturated)
	}
}

func ctxDone(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.Done()
}

// wrapStandaloneConcurrencyStreamResult holds a credential concurrency slot
// until the returned stream finishes or ctx is canceled, whichever comes first.
func wrapStandaloneConcurrencyStreamResult(result *cliproxyexecutor.StreamResult, release func(), ctx context.Context) *cliproxyexecutor.StreamResult {
	if release == nil {
		return result
	}
	if result == nil {
		release()
		return nil
	}
	out := make(chan cliproxyexecutor.StreamChunk)
	go func() {
		defer release()
		if result.Chunks == nil {
			close(out)
			return
		}
		forward := true
		for forward {
			select {
			case <-ctxDone(ctx):
				forward = false
			case chunk, ok := <-result.Chunks:
				if !ok {
					close(out)
					return
				}
				select {
				case <-ctxDone(ctx):
					forward = false
				case out <- chunk:
				}
			}
		}
		release()
		for range result.Chunks {
		}
		close(out)
	}()
	return &cliproxyexecutor.StreamResult{Headers: result.Headers, Chunks: out}
}
