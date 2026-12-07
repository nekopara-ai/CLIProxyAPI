package cliproxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestRoundTripperForDirectBypassesProxy(t *testing.T) {
	t.Parallel()

	provider := newDefaultRoundTripperProvider()
	rt := provider.RoundTripperFor(&coreauth.Auth{ProxyURL: "direct"})
	transport, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", rt)
	}
	if transport.Proxy != nil {
		t.Fatal("expected direct transport to disable proxy function")
	}
}

func TestRoundTripperForInvalidProxyFailsClosedWithoutCaching(t *testing.T) {
	t.Parallel()

	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	provider := newDefaultRoundTripperProvider()
	badProxy := "ftp://secret-user:secret-pass@127.0.0.1:21"
	rt := provider.RoundTripperFor(&coreauth.Auth{ProxyURL: badProxy})
	if rt == nil {
		t.Fatal("RoundTripperFor(invalid) = nil, want fail-closed RoundTripper")
	}

	provider.mu.RLock()
	_, cached := provider.cache[badProxy]
	provider.mu.RUnlock()
	if cached {
		t.Fatal("invalid proxy should not be cached in defaultRoundTripperProvider")
	}

	req, errReq := http.NewRequest(http.MethodGet, srv.URL, nil)
	if errReq != nil {
		t.Fatalf("http.NewRequest: %v", errReq)
	}
	resp, errRT := rt.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if errRT == nil {
		t.Fatal("RoundTrip() error = nil, want fail-closed error")
	}
	if strings.Contains(errRT.Error(), "secret-user") || strings.Contains(errRT.Error(), "secret-pass") {
		t.Fatalf("error leaked proxy credentials: %v", errRT)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target server received %d direct hits, want 0", targetHits.Load())
	}
}
