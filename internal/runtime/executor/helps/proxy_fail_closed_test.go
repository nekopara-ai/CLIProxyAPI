package helps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestNewProxyAwareHTTPClientInvalidProxyFailsClosed(t *testing.T) {
	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var ctxRTHits atomic.Int32
	ctxRT := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		ctxRTHits.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(ctxRT))

	badProxy := "ftp://secret-user:secret-pass@127.0.0.1:21"
	client := NewProxyAwareHTTPClient(
		ctx,
		&config.Config{SDKConfig: sdkconfig.SDKConfig{ProxyURL: "http://global-proxy.example.com:8080"}},
		&cliproxyauth.Auth{ProxyURL: badProxy},
		0,
	)
	resp, errGet := client.Get(srv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if errGet == nil {
		t.Fatal("Get() error = nil, want fail-closed error for invalid proxy")
	}
	if strings.Contains(errGet.Error(), "secret-user") || strings.Contains(errGet.Error(), "secret-pass") {
		t.Fatalf("error leaked proxy credentials: %v", errGet)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target server received %d direct hits, want 0", targetHits.Load())
	}
	if ctxRTHits.Load() != 0 {
		t.Fatalf("context round tripper received %d fallback hits, want 0", ctxRTHits.Load())
	}
}

func TestNewDevinHTTPClientInvalidProxyFailsClosed(t *testing.T) {
	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	badProxy := "ftp://secret-user:secret-pass@127.0.0.1:21"
	client := NewDevinHTTPClient(
		context.Background(),
		nil,
		&cliproxyauth.Auth{ProxyURL: badProxy},
		0,
	)
	resp, errGet := client.Get(srv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if errGet == nil {
		t.Fatal("Get() error = nil, want fail-closed error for invalid proxy")
	}
	if strings.Contains(errGet.Error(), "secret-user") || strings.Contains(errGet.Error(), "secret-pass") {
		t.Fatalf("error leaked proxy credentials: %v", errGet)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target server received %d direct hits, want 0", targetHits.Load())
	}
}

func TestNewUtlsHTTPClientAndCachesInvalidProxyFailClosed(t *testing.T) {
	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	badProxy := "ftp://secret-user:secret-pass@127.0.0.1:21"
	beforeChrome := chromeRoundTripperCache.Len()
	beforeClaude := claudeCodeRoundTripperCache.Len()

	client := NewUtlsHTTPClient(
		context.Background(),
		&config.Config{},
		&cliproxyauth.Auth{ProxyURL: badProxy},
		0,
	)
	for _, rawURL := range []string{
		srv.URL,
		"https://api.anthropic.com/v1/messages",
		"https://chatgpt.com/backend-api/codex/responses",
	} {
		req, errReq := http.NewRequest(http.MethodGet, rawURL, nil)
		if errReq != nil {
			t.Fatalf("http.NewRequest(%s): %v", rawURL, errReq)
		}
		resp, errDo := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if errDo == nil {
			t.Fatalf("Do(%s) error = nil, want fail-closed error", rawURL)
		}
		if strings.Contains(errDo.Error(), "secret-user") || strings.Contains(errDo.Error(), "secret-pass") {
			t.Fatalf("Do(%s) leaked proxy credentials: %v", rawURL, errDo)
		}
	}

	// Direct cached helper calls must also fail closed without polluting bounded LRU caches.
	chromeRT := cachedChromeRoundTripper(badProxy)
	reqChatGPT, _ := http.NewRequest(http.MethodGet, "https://chatgpt.com/", nil)
	if resp, errDo := chromeRT.RoundTrip(reqChatGPT); errDo == nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("cachedChromeRoundTripper(badProxy) succeeded, want error")
	}

	claudeRT := cachedClaudeCodeRoundTripper(badProxy)
	reqAnthropic, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/messages", nil)
	if resp, errDo := claudeRT.RoundTrip(reqAnthropic); errDo == nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("cachedClaudeCodeRoundTripper(badProxy) succeeded, want error")
	}

	if _, errDial := claudeCodeDialer(badProxy).Dial("tcp", "127.0.0.1:443"); errDial == nil {
		t.Fatal("claudeCodeDialer(badProxy).Dial succeeded, want error")
	}

	if got := chromeRoundTripperCache.Len(); got != beforeChrome {
		t.Fatalf("chromeRoundTripperCache len changed from %d to %d", beforeChrome, got)
	}
	if got := claudeCodeRoundTripperCache.Len(); got != beforeClaude {
		t.Fatalf("claudeCodeRoundTripperCache len changed from %d to %d", beforeClaude, got)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("target server received %d direct hits, want 0", targetHits.Load())
	}
}
