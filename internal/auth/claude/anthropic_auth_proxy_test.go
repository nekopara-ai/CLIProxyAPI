package claude

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"golang.org/x/net/proxy"
)

func TestNewClaudeAuthWithProxyURL_OverrideDirectTakesPrecedence(t *testing.T) {
	cfg := &config.Config{SDKConfig: config.SDKConfig{ProxyURL: "socks5://proxy.example.com:1080"}}
	auth := NewClaudeAuthWithProxyURL(cfg, "direct")

	transport, ok := auth.httpClient.Transport.(*utlsRoundTripper)
	if !ok || transport == nil {
		t.Fatalf("expected utlsRoundTripper, got %T", auth.httpClient.Transport)
	}
	if transport.dialer != proxy.Direct {
		t.Fatalf("expected proxy.Direct, got %T", transport.dialer)
	}
}

func TestNewClaudeAuthWithProxyURL_OverrideProxyAppliedWithoutConfig(t *testing.T) {
	auth := NewClaudeAuthWithProxyURL(nil, "socks5://proxy.example.com:1080")

	transport, ok := auth.httpClient.Transport.(*utlsRoundTripper)
	if !ok || transport == nil {
		t.Fatalf("expected utlsRoundTripper, got %T", auth.httpClient.Transport)
	}
	if transport.dialer == proxy.Direct {
		t.Fatalf("expected proxy dialer, got %T", transport.dialer)
	}
}

func TestNewClaudeAuthWithProxyURL_InvalidProxyFailsClosedWithoutCachePollution(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	badProxy := "ftp://secret-user:secret-pass@127.0.0.1:21"
	beforeCacheLen := claudeOAuthSessionCaches.Len()

	auth := NewClaudeAuthWithProxyURL(nil, badProxy)
	transport, ok := auth.httpClient.Transport.(*utlsRoundTripper)
	if !ok || transport == nil {
		t.Fatalf("expected *utlsRoundTripper, got %T", auth.httpClient.Transport)
	}
	if transport.sessionCache != nil {
		t.Fatal("expected nil sessionCache for invalid proxy")
	}
	if gotLen := claudeOAuthSessionCaches.Len(); gotLen != beforeCacheLen {
		t.Fatalf("claudeOAuthSessionCaches len changed from %d to %d for invalid proxy", beforeCacheLen, gotLen)
	}

	for _, targetURL := range []string{srv.URL, tlsSrv.URL} {
		resp, errGet := auth.httpClient.Get(targetURL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if errGet == nil {
			t.Fatalf("Get(%s) error = nil, want fail-closed proxy error", targetURL)
		}
		if strings.Contains(errGet.Error(), "secret-user") || strings.Contains(errGet.Error(), "secret-pass") {
			t.Fatalf("error leaked proxy credentials: %v", errGet)
		}
	}
	if gotHits := hits.Load(); gotHits != 0 {
		t.Fatalf("target server received %d direct requests on invalid proxy, want 0", gotHits)
	}
}
