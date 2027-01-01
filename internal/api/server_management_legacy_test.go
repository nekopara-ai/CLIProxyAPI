package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestLegacyManagerCompatibility(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "test-management-key")
	s := newTestServerWithOptions(t, WithLegacyManagerRoutes())
	if err := os.WriteFile(s.configFilePath, []byte("port: 8317\napi-keys: [test-key]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	registered := make(map[string]bool)
	for _, route := range s.engine.Routes() {
		registered[route.Method+" "+route.Path] = true
	}
	for route := range retiredManagementRoutes {
		if !registered[route] {
			t.Errorf("missing compatibility route %s", route)
		}
	}
	for _, path := range []string{"/v0/management/config", "/v8/management/config", "/v0/management/api-keys", "/v0/management/auth-files", "/v0/management/usage-queue"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		rr := httptest.NewRecorder()
		s.engine.ServeHTTP(rr, r)
		if rr.Code != http.StatusUnauthorized || rr.Header().Get("X-CPA-FORK") != "nekopara" {
			t.Fatalf("%s anonymous status %d or wrong fork", path, rr.Code)
		}
		if strings.HasSuffix(path, "/config") {
			r.Header.Set("Authorization", "Bearer test-management-key")
			rr = httptest.NewRecorder()
			s.engine.ServeHTTP(rr, r)
			if rr.Code != http.StatusOK {
				t.Fatalf("%s authorized status %d", path, rr.Code)
			}
		}
	}
	s.cfg.Home.Enabled = true
	rr := httptest.NewRecorder()
	s.engine.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v0/management/config", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("home mode status %d", rr.Code)
	}
}
