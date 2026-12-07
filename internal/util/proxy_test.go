package util

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestSetProxyInvalidProxyFailsClosed(t *testing.T) {
	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := SetProxy(&config.SDKConfig{ProxyURL: "ftp://secret-user:secret-pass@127.0.0.1:21"}, &http.Client{})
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
