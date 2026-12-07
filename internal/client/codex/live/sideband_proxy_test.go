package live

import (
	"context"
	"strings"
	"testing"
)

func TestNewSidebandDialerInvalidProxyFailsClosed(t *testing.T) {
	t.Parallel()

	dialer := newSidebandDialer("ftp://secret-user:secret-pass@127.0.0.1:21")
	if dialer.Proxy != nil {
		t.Fatal("expected dialer.Proxy to be nil for invalid proxy")
	}
	if dialer.NetDialContext == nil {
		t.Fatal("expected fail-closed NetDialContext for invalid proxy")
	}
	conn, errDial := dialer.NetDialContext(context.Background(), "tcp", "127.0.0.1:443")
	if conn != nil {
		_ = conn.Close()
	}
	if errDial == nil {
		t.Fatal("NetDialContext() error = nil, want fail-closed error")
	}
	if strings.Contains(errDial.Error(), "secret-user") || strings.Contains(errDial.Error(), "secret-pass") {
		t.Fatalf("error leaked proxy credentials: %v", errDial)
	}
}
