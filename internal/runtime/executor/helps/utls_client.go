package helps

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	tls "github.com/refraction-networking/utls"
	internalcache "github.com/router-for-me/CLIProxyAPI/v8/internal/cache"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/httpwire"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
	"golang.org/x/net/proxy"
)

// utlsRoundTripper implements http.RoundTripper using a Chrome fingerprint for
// providers that require a browser-like TLS and HTTP/2 transport.
//
// It keeps the TLS session cache and the HTTP/2 connection between requests.
// A client that renegotiates from scratch for every request never resumes a
// session and never reuses a connection, which no browser does and which the
// upstream can observe directly.
type utlsRoundTripper struct {
	dialer              proxy.Dialer
	dialTimeout         time.Duration
	tlsHandshakeTimeout time.Duration
	sessions            tls.ClientSessionCache
	mu                  sync.Mutex
	connections         map[string]*utlsConnection
}

// utlsConnection is one pooled Chrome-profile HTTP/2 connection. Pooled
// connections may serve several requests at once, exactly like a browser
// multiplexing streams, so a connection is closed only once the last in-flight
// request has released it.
type utlsConnection struct {
	client    *http2.ClientConn
	tlsConn   *tls.UConn
	addr      string
	inFlight  int
	idleSince time.Time
	unpooled  bool
}

const (
	utlsDialTimeout         = 30 * time.Second
	utlsTLSHandshakeTimeout = 30 * time.Second
	// utlsIdleConnectionTTL bounds how long an unused connection is kept, so a
	// connection silently dropped by an upstream is not reused forever.
	utlsIdleConnectionTTL = 90 * time.Second
	// utlsSessionCacheCapacity bounds the per-transport TLS session cache. The
	// cache is scoped to a single proxy, which is also the unit the round
	// tripper cache is keyed by.
	utlsSessionCacheCapacity = 32
)

// releaseConnectionBody returns the pooled connection to the round tripper once
// the caller is done with the response body, so the next request reuses the
// handshake instead of starting a new one.
type releaseConnectionBody struct {
	io.ReadCloser
	release func()
	once    sync.Once
	err     error
}

type onceCloseConn struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *onceCloseConn) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		if c.Conn != nil {
			c.err = c.Conn.Close()
		}
	})
	return c.err
}

func (b *releaseConnectionBody) Close() error {
	if b == nil {
		return nil
	}
	b.once.Do(func() {
		if b.release != nil {
			b.release()
		}
		if b.ReadCloser != nil {
			b.err = b.ReadCloser.Close()
		}
	})
	return b.err
}

func newUtlsRoundTripper(proxyURL string) *utlsRoundTripper {
	var dialer proxy.Dialer = proxy.Direct
	if trimmed := strings.TrimSpace(proxyURL); trimmed != "" {
		proxyDialer, mode, errBuild := proxyutil.BuildDialer(trimmed)
		if errBuild != nil {
			errProxy := fmt.Errorf("utls: invalid proxy %q: %w", proxyutil.Redact(trimmed), errBuild)
			log.Errorf("%v", errProxy)
			dialer = proxyutil.NewFailingDialer(errProxy)
		} else if mode != proxyutil.ModeInherit && proxyDialer != nil {
			dialer = proxyDialer
		}
	}
	return &utlsRoundTripper{
		dialer:              dialer,
		dialTimeout:         utlsDialTimeout,
		tlsHandshakeTimeout: utlsTLSHandshakeTimeout,
		sessions:            tls.NewLRUClientSessionCache(utlsSessionCacheCapacity),
		connections:         make(map[string]*utlsConnection),
	}
}

func withUtlsStageTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, timeout)
}

func utlsStageContextError(ctx context.Context) error {
	if errContext := ctx.Err(); errContext != nil {
		return errContext
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func closeUtlsConnection(conn net.Conn, stage string, stageErr error) error {
	if conn == nil {
		return fmt.Errorf("utls: %s: %w", stage, stageErr)
	}
	if errClose := conn.Close(); errClose != nil {
		return fmt.Errorf("utls: %s: %w; close connection: %v", stage, stageErr, errClose)
	}
	return fmt.Errorf("utls: %s: %w", stage, stageErr)
}

func (t *utlsRoundTripper) dialConnection(ctx context.Context, addr string) (net.Conn, error) {
	contextDialer, ok := t.dialer.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("utls: dialer does not support context cancellation")
	}

	dialCtx, cancelDial := withUtlsStageTimeout(ctx, t.dialTimeout)
	defer cancelDial()

	conn, errDial := contextDialer.DialContext(dialCtx, "tcp", addr)
	if conn != nil {
		conn = &onceCloseConn{Conn: conn}
	}
	if errDial != nil {
		if errContext := utlsStageContextError(dialCtx); errContext != nil {
			errDial = errContext
		}
		return nil, closeUtlsConnection(conn, "dial upstream", errDial)
	}
	if errContext := utlsStageContextError(dialCtx); errContext != nil {
		return nil, closeUtlsConnection(conn, "dial upstream", errContext)
	}
	return conn, nil
}

func runUtlsConnectionStage(ctx context.Context, conn net.Conn, timeout time.Duration, stage func(context.Context) error) error {
	stageCtx, cancelStage := withUtlsStageTimeout(ctx, timeout)
	defer cancelStage()

	if deadline, ok := stageCtx.Deadline(); ok {
		if errDeadline := conn.SetDeadline(deadline); errDeadline != nil {
			return fmt.Errorf("set connection deadline: %w", errDeadline)
		}
	}

	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(stageCtx, func() {
		_ = conn.SetDeadline(time.Now())
		close(cancelDone)
	})
	errStage := stage(stageCtx)
	if !stopCancel() {
		<-cancelDone
	}

	if errContext := utlsStageContextError(stageCtx); errContext != nil {
		return errContext
	}
	if errStage != nil {
		return errStage
	}
	if errDeadline := conn.SetDeadline(time.Time{}); errDeadline != nil {
		return fmt.Errorf("clear connection deadline: %w", errDeadline)
	}
	return nil
}

func (t *utlsRoundTripper) createConnection(ctx context.Context, host, addr string) (*tls.UConn, error) {
	conn, errDial := t.dialConnection(ctx, addr)
	if errDial != nil {
		return nil, errDial
	}

	spec, errSpec := chromeTLSClientHelloSpec()
	if errSpec != nil {
		return nil, closeUtlsConnection(conn, "build Chrome ClientHello", errSpec)
	}
	tlsConn := tls.UClient(conn, newChromeTLSConfig(host, t.sessions), tls.HelloCustom)
	if errPreset := tlsConn.ApplyPreset(spec); errPreset != nil {
		return nil, closeUtlsConnection(conn, "apply Chrome ClientHello", errPreset)
	}

	handshakeCtx, cancelHandshake := handshakeContext(ctx)
	defer cancelHandshake()
	handshakeTimeout := t.tlsHandshakeTimeout
	if tlsHandshakeTimeoutFromContext(ctx) > 0 {
		// An explicit request setting takes precedence over the fork default.
		handshakeTimeout = 0
	}
	errHandshake := runUtlsConnectionStage(handshakeCtx, conn, handshakeTimeout, tlsConn.HandshakeContext)
	errHandshake = classifyHandshakeError(ctx, handshakeCtx, errHandshake)
	if errHandshake != nil {
		return nil, closeUtlsConnection(conn, "TLS handshake", errHandshake)
	}

	return tlsConn, nil
}

// canServeRequest reports whether a pooled connection may take another request.
// A connection with work in flight is always eligible, because HTTP/2 streams
// are multiplexed; an idle connection must still be able to open a stream and
// must not have outlived the idle TTL.
func (c *utlsConnection) canServeRequest() bool {
	if c == nil || c.unpooled || c.client == nil {
		return false
	}
	if !c.client.CanTakeNewRequest() {
		return false
	}
	if c.inFlight == 0 && time.Since(c.idleSince) > utlsIdleConnectionTTL {
		return false
	}
	return true
}

func (c *utlsConnection) close() {
	if c == nil || c.client == nil {
		return
	}
	if errClose := c.client.Close(); errClose != nil {
		log.Debugf("utls: close pooled connection: %v", errClose)
	}
}

// acquireConnection returns a live connection for addr, reusing a pooled one
// when possible and dialling a new one otherwise.
func (t *utlsRoundTripper) acquireConnection(ctx context.Context, host, addr string) (*utlsConnection, error) {
	t.mu.Lock()
	if pooled := t.connections[addr]; pooled.canServeRequest() {
		pooled.inFlight++
		t.mu.Unlock()
		return pooled, nil
	}
	t.mu.Unlock()

	tlsConn, err := t.createConnection(ctx, host, addr)
	if err != nil {
		return nil, err
	}
	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		return &utlsConnection{tlsConn: tlsConn, addr: addr, unpooled: true, inFlight: 1}, nil
	}
	client, err := (&http2.Transport{}).NewClientConn(tlsConn)
	if err != nil {
		return nil, closeUtlsConnection(tlsConn, "initialize HTTP/2 connection", err)
	}
	created := &utlsConnection{client: client, addr: addr, inFlight: 1}

	t.mu.Lock()
	defer t.mu.Unlock()
	if existing := t.connections[addr]; existing == nil || (existing.canServeRequest() == false && existing.inFlight == 0) {
		existing.close()
		if t.connections == nil {
			t.connections = make(map[string]*utlsConnection)
		}
		t.connections[addr] = created
		return created, nil
	}
	// Another request already published a usable connection. Keep it for the
	// next request and close this one as soon as its stream finishes.
	created.unpooled = true
	return created, nil
}

// releaseConnection returns a connection to the pool, or closes it when it is
// no longer usable.
func (t *utlsRoundTripper) releaseConnection(conn *utlsConnection) {
	if conn == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if conn.inFlight > 0 {
		conn.inFlight--
	}
	conn.idleSince = time.Now()
	// A draining HTTP/2 connection may still carry other active streams.
	// Close it only after the final response releases its reservation.
	if conn.inFlight > 0 {
		return
	}
	if conn.unpooled || t.connections[conn.addr] != conn {
		conn.close()
		return
	}
	if !conn.client.CanTakeNewRequest() {
		delete(t.connections, conn.addr)
		conn.close()
	}
}

// CloseIdleConnections closes every pooled connection that has no work in
// flight. It satisfies the cache eviction hook used for round trippers.
func (t *utlsRoundTripper) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for addr, conn := range t.connections {
		if conn.inFlight > 0 {
			continue
		}
		delete(t.connections, addr)
		conn.close()
	}
}

func (t *utlsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	hostname := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(hostname, port)

	conn, err := t.acquireConnection(req.Context(), hostname, addr)
	if err != nil {
		return nil, err
	}

	if conn.tlsConn != nil {
		return roundTripUtlsConnection(req, conn.tlsConn)
	}
	resp, err := conn.client.RoundTrip(req)
	if err != nil {
		t.releaseConnection(conn)
		return nil, err
	}
	if resp == nil {
		t.releaseConnection(conn)
		return nil, fmt.Errorf("utls: upstream returned an empty response")
	}
	if resp.Body == nil {
		resp.Body = http.NoBody
	}
	resp.Body = &releaseConnectionBody{
		ReadCloser: resp.Body,
		release:    func() { t.releaseConnection(conn) },
	}
	return resp, nil
}

type closeConnectionBody struct {
	io.ReadCloser
	closeConnection func() error
	once            sync.Once
	err             error
}

func (b *closeConnectionBody) Close() error {
	if b == nil {
		return nil
	}
	b.once.Do(func() {
		var errConnection error
		if b.closeConnection != nil {
			errConnection = b.closeConnection()
		}
		var errBody error
		if b.ReadCloser != nil {
			errBody = b.ReadCloser.Close()
		}
		b.err = errors.Join(errBody, errConnection)
	})
	return b.err
}

// roundTripUtlsConnection selects the HTTP protocol before sending the request.
// Empty ALPN is HTTP/1.1, including when a TLS-inspecting proxy omits ALPN.
func roundTripUtlsConnection(req *http.Request, tlsConn *tls.UConn) (*http.Response, error) {
	closeConnection := func() error {
		// The HTTP/1.1 transport may already have closed its non-pooled
		// connection after reading the response or canceling the request.
		if errClose := tlsConn.Close(); errClose != nil && !errors.Is(errClose, net.ErrClosed) {
			return errClose
		}
		return nil
	}
	var resp *http.Response
	var err error
	switch protocol := tlsConn.ConnectionState().NegotiatedProtocol; protocol {
	case "h2":
		h2Conn, errClientConn := (&http2.Transport{}).NewClientConn(tlsConn)
		if errClientConn != nil {
			err = fmt.Errorf("utls: initialize HTTP/2 connection: %w", errClientConn)
			break
		}
		closeConnection = h2Conn.Close
		resp, err = h2Conn.RoundTrip(req)
	case "", "http/1.1":
		// Reuse the already-handshaken uTLS connection. A fresh, non-pooling
		// transport retains net/http's cancellation and request-body handling
		// without changing the TLS fingerprint or redialing through another path.
		transport := &http.Transport{
			DisableKeepAlives: true,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return tlsConn, nil
			},
		}
		resp, err = transport.RoundTrip(req)
		transport.CloseIdleConnections()
	default:
		err = fmt.Errorf("utls: unsupported negotiated protocol %q", protocol)
	}
	if err != nil {
		if errClose := closeConnection(); errClose != nil {
			log.Debugf("utls: close connection after round trip failure: %v", errClose)
		}
		return nil, err
	}
	if resp == nil {
		if errClose := closeConnection(); errClose != nil {
			log.Debugf("utls: close connection after empty response: %v", errClose)
		}
		return nil, fmt.Errorf("utls: upstream returned an empty response")
	}
	if resp.Body == nil {
		resp.Body = http.NoBody
	}
	resp.Body = &closeConnectionBody{
		ReadCloser:      resp.Body,
		closeConnection: closeConnection,
	}
	return resp, nil
}

// claudeCodeSessionCacheCapacity bounds the per-transport TLS session cache for
// the Anthropic inference plane.
const claudeCodeSessionCacheCapacity = 32

// newClaudeCodeTLSConfig builds the uTLS config for one inference-plane dial.
//
// OmitEmptyPsk keeps the pre_shared_key extension silent until a session is
// cached, so an unresumed ClientHello stays byte-identical to the captured
// native handshake. PreferSkipResumptionOnNilExtension turns uTLS's HelloCustom
// "resume without the matching extension" panic into a skipped resumption.
func newClaudeCodeTLSConfig(host string, sessionCache tls.ClientSessionCache) *tls.Config {
	return newClaudeCodeTLSConfigWithRoots(host, sessionCache, nil)
}

func newClaudeCodeTLSConfigWithRoots(host string, sessionCache tls.ClientSessionCache, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		ServerName:                         host,
		RootCAs:                            roots,
		ClientSessionCache:                 sessionCache,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}
}

// ML-DSA TLS 1.3 signature scheme codepoints (IANA TLS SignatureScheme registry),
// offered by BoringSSL in native Claude Code 2.1.351 (Bun 1.5.0). uTLS v1.8.2
// does not define named constants for them.
const (
	tlsSignatureSchemeMLDSA44 tls.SignatureScheme = 0x0904
	tlsSignatureSchemeMLDSA65 tls.SignatureScheme = 0x0905
	tlsSignatureSchemeMLDSA87 tls.SignatureScheme = 0x0906
)

// claudeCodeTLSClientHelloSpec reproduces the deterministic ClientHello emitted
// by the native Claude Code 2.1.351 build (Bun 1.5.0, BoringSSL).
// It offers the hybrid post-quantum group X25519MLKEM768 first, sends key
// shares for both X25519MLKEM768 and X25519, and prepends ML-DSA-65/87/44 to
// signature_algorithms. Keep this spec in sync with a fresh native capture
// whenever the advertised Claude Code version changes.
func claudeCodeTLSClientHelloSpec() *tls.ClientHelloSpec {
	return &tls.ClientHelloSpec{
		CipherSuites: []uint16{
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []uint8{0},
		Extensions: []tls.TLSExtension{
			&tls.SNIExtension{},
			&tls.ExtendedMasterSecretExtension{},
			&tls.RenegotiationInfoExtension{Renegotiation: tls.RenegotiateOnceAsClient},
			&tls.SupportedCurvesExtension{Curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}},
			&tls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&tls.SessionTicketExtension{},
			&tls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&tls.StatusRequestExtension{},
			&tls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []tls.SignatureScheme{
				tlsSignatureSchemeMLDSA65,
				tlsSignatureSchemeMLDSA87,
				tlsSignatureSchemeMLDSA44,
				tls.ECDSAWithP256AndSHA256,
				tls.PSSWithSHA256,
				tls.PKCS1WithSHA256,
				tls.ECDSAWithP384AndSHA384,
				tls.PSSWithSHA384,
				tls.PKCS1WithSHA384,
				tls.PSSWithSHA512,
				tls.PKCS1WithSHA512,
				tls.Ed25519,
				tls.ECDSAWithP521AndSHA512,
				tls.PKCS1WithSHA1,
			}},
			&tls.SCTExtension{},
			&tls.KeyShareExtension{KeyShares: []tls.KeyShare{{Group: tls.X25519MLKEM768}, {Group: tls.X25519}}},
			&tls.PSKKeyExchangeModesExtension{Modes: []uint8{tls.PskModeDHE}},
			&tls.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}},
			// BoringSSL pads only a ClientHello of 256 to 511 bytes. With the
			// X25519MLKEM768 key share the hello is larger, so this writes nothing.
			&tls.UtlsPaddingExtension{GetPaddingLen: tls.BoringPaddingStyle},
			// pre_shared_key MUST be the final extension (RFC 8446 4.2.11), after
			// padding. It contributes zero bytes until a cached session exists.
			&tls.UtlsPreSharedKeyExtension{},
		},
	}
}

// newChromeTLSConfig builds the uTLS config for one browser-profile dial.
//
// OmitEmptyPsk keeps the pre_shared_key extension silent until a session is
// cached, so a first ClientHello stays byte-identical to a fresh Chrome
// handshake. PreferSkipResumptionOnNilExtension turns uTLS's "resume without
// the matching extension" panic into a skipped resumption.
func newChromeTLSConfig(host string, sessionCache tls.ClientSessionCache) *tls.Config {
	return &tls.Config{
		ServerName:                         host,
		ClientSessionCache:                 sessionCache,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}
}

// chromeTLSClientHelloSpec returns the ClientHello the Chrome profile sends.
//
// It is uTLS's stock Chrome parrot with one correction: the parrot carries no
// pre_shared_key extension, so a cached TLS session could never be resumed and
// every request would pay for a full handshake. The extension is appended last,
// which is where RFC 8446 requires it and where Chrome sends it, and it
// contributes zero bytes until a session exists.
func chromeTLSClientHelloSpec() (*tls.ClientHelloSpec, error) {
	spec, errSpec := tls.UTLSIdToSpec(tls.HelloChrome_Auto)
	if errSpec != nil {
		return nil, fmt.Errorf("utls: resolve Chrome ClientHello: %w", errSpec)
	}
	spec.Extensions = append(spec.Extensions, &tls.UtlsPreSharedKeyExtension{})
	return &spec, nil
}

const claudeCodeRoundTripperCacheCapacity = 64

var claudeCodeRoundTripperCache = internalcache.NewBoundedLRU[string, http.RoundTripper](
	claudeCodeRoundTripperCacheCapacity,
	func(_ string, roundTripper http.RoundTripper) {
		if transport, ok := roundTripper.(interface{ CloseIdleConnections() }); ok {
			transport.CloseIdleConnections()
		}
	},
)

const chromeRoundTripperCacheCapacity = 64

var chromeRoundTripperCache = internalcache.NewBoundedLRU[string, http.RoundTripper](
	chromeRoundTripperCacheCapacity,
	func(_ string, roundTripper http.RoundTripper) {
		if transport, ok := roundTripper.(interface{ CloseIdleConnections() }); ok {
			transport.CloseIdleConnections()
		}
	},
)

// cachedChromeRoundTripper keeps one browser-profile transport per proxy. Both
// the TLS session cache and the pooled HTTP/2 connection live on that
// transport, so without the cache every request would still start from an
// empty handshake.
func cachedChromeRoundTripper(proxyURL string) http.RoundTripper {
	if trimmed := strings.TrimSpace(proxyURL); trimmed != "" {
		if _, errParse := proxyutil.Parse(trimmed); errParse != nil {
			return newUtlsRoundTripper(trimmed)
		}
	}
	return chromeRoundTripperCache.GetOrAdd(proxyURL, func() http.RoundTripper {
		return newUtlsRoundTripper(proxyURL)
	})
}

var claudeCodeMessagesHeaderOrder = []string{
	"Accept",
	"Authorization",
	"Content-Type",
	"User-Agent",
	"X-Claude-Code-Session-Id",
	"X-Stainless-Arch",
	"X-Stainless-Lang",
	"X-Stainless-OS",
	"X-Stainless-Package-Version",
	"X-Stainless-Retry-Count",
	"X-Stainless-Runtime",
	"X-Stainless-Runtime-Version",
	"X-Stainless-Timeout",
	"anthropic-beta",
	"anthropic-dangerous-direct-browser-access",
	"anthropic-version",
	"x-app",
	"x-claude-1p-request-class",
	"x-claude-code-prompt-id",
	"x-claude-code-request-class",
	"x-claude-code-sandy-plover",
	"x-client-request-id",
	"Connection",
	"Host",
	"Accept-Encoding",
	"Content-Length",
}

var claudeCodeCountTokensHeaderOrder = []string{
	"Accept",
	"Authorization",
	"Content-Type",
	"User-Agent",
	"X-Claude-Code-Session-Id",
	"X-Stainless-Arch",
	"X-Stainless-Lang",
	"X-Stainless-OS",
	"X-Stainless-Package-Version",
	"X-Stainless-Retry-Count",
	"X-Stainless-Runtime",
	"X-Stainless-Runtime-Version",
	"anthropic-beta",
	"anthropic-dangerous-direct-browser-access",
	"anthropic-version",
	"x-app",
	"x-client-request-id",
	"Connection",
	"Host",
	"Accept-Encoding",
	"Content-Length",
}

func claudeCodeRequestHeaderOrder(_, requestTarget string) []string {
	if strings.HasPrefix(requestTarget, "/v1/messages/count_tokens") {
		return claudeCodeCountTokensHeaderOrder
	}
	return claudeCodeMessagesHeaderOrder
}

func cachedClaudeCodeRoundTripper(proxyURL string) http.RoundTripper {
	if trimmed := strings.TrimSpace(proxyURL); trimmed != "" {
		if _, errParse := proxyutil.Parse(trimmed); errParse != nil {
			return newClaudeCodeRoundTripper(trimmed)
		}
	}
	return claudeCodeRoundTripperCache.GetOrAdd(proxyURL, func() http.RoundTripper {
		return newClaudeCodeRoundTripper(proxyURL)
	})
}

func newClaudeCodeRoundTripper(proxyURL string) http.RoundTripper {
	if trimmed := strings.TrimSpace(proxyURL); trimmed != "" {
		if _, errParse := proxyutil.Parse(trimmed); errParse != nil {
			errProxy := fmt.Errorf("claude tls: invalid proxy %q: %w", proxyutil.Redact(trimmed), errParse)
			log.Errorf("%v", errProxy)
			return proxyutil.NewFailingRoundTripper(errProxy)
		}
	}
	return newClaudeCodeRoundTripperForDialer(claudeCodeDialer(proxyURL))
}

// claudeCodeDialer resolves the dialer the Claude Code transport uses for one proxy
// setting. It is shared by the cached transport and the per-credential pooled one so
// both keep the same proxy semantics.
func claudeCodeDialer(proxyURL string) proxy.Dialer {
	var dialer proxy.Dialer = proxy.Direct
	if trimmed := strings.TrimSpace(proxyURL); trimmed != "" {
		proxyDialer, mode, errBuild := proxyutil.BuildDialer(trimmed)
		if errBuild != nil {
			errProxy := fmt.Errorf("claude tls: invalid proxy %q: %w", proxyutil.Redact(trimmed), errBuild)
			log.Errorf("%v", errProxy)
			return proxyutil.NewFailingDialer(errProxy)
		} else if mode != proxyutil.ModeInherit && proxyDialer != nil {
			dialer = proxyDialer
		}
	}
	return dialer
}

// pooledClaudeCodeTransport returns the credential-scoped Claude Code uTLS transport
// when the credential opted into pooling, or nil so the caller keeps the historical
// shared per-proxy transport. Per credential pooling matters here because this
// transport is otherwise shared by every key that uses the same proxy, which mixes
// distinct identities on one connection and ignores the key's pool settings.
func pooledClaudeCodeTransport(proxyURL string, cfg *config.Config, auth *cliproxyauth.Auth) *http.Transport {
	tr, pooled := pooledTransport(proxyPoolKindClaudeCode, proxyURL, cfg, auth, func() (*http.Transport, error) {
		return newClaudeCodeRoundTripperForDialer(claudeCodeDialer(proxyURL)), nil
	})
	if !pooled {
		return nil
	}
	return tr
}

// newClaudeCodeRoundTripperForDialer builds the Claude Code transport on top
// of an already-resolved dialer. It is split out from
// newClaudeCodeRoundTripper so tests can inject in-memory connections.
func newClaudeCodeRoundTripperForDialer(dialer proxy.Dialer) *http.Transport {
	return newClaudeCodeRoundTripperForDialerAndRoots(dialer, nil)
}

func newClaudeCodeRoundTripperForDialerAndRoots(dialer proxy.Dialer, roots *x509.CertPool) *http.Transport {
	// The cache is scoped to this round tripper, which is already keyed by proxy,
	// so resumption never crosses proxy boundaries.
	sessionCache := tls.NewLRUClientSessionCache(claudeCodeSessionCacheCapacity)

	// Default to short-lived connections (MaxIdleConnsPerHost < 0) so OAuth and
	// unpooled API keys never park idle connections that intermediate NATs or
	// transparent proxies may silently drop, while keeping DisableKeepAlives false
	// so net/http does not overwrite the native Connection: keep-alive wire header.
	// Credentials that explicitly opt into connection-pool override MaxIdleConnsPerHost
	// and IdleConnTimeout in pooledTransport.
	transport := &http.Transport{
		ForceAttemptHTTP2:   false,
		MaxIdleConnsPerHost: -1,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var (
				conn net.Conn
				err  error
			)
			if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
				conn, err = contextDialer.DialContext(ctx, network, addr)
			} else {
				conn, err = dialer.Dial(network, addr)
			}
			if err != nil {
				return nil, fmt.Errorf("claude tls: dial upstream: %w", err)
			}
			conn = stampProxyKeepAlive(conn)

			host, _, errSplit := net.SplitHostPort(addr)
			if errSplit != nil {
				if errClose := conn.Close(); errClose != nil {
					log.Debugf("claude tls: close failed connection: %v", errClose)
				}
				return nil, fmt.Errorf("claude tls: split upstream address: %w", errSplit)
			}
			tlsConn := tls.UClient(conn, newClaudeCodeTLSConfigWithRoots(host, sessionCache, roots), tls.HelloCustom)
			if errPreset := tlsConn.ApplyPreset(claudeCodeTLSClientHelloSpec()); errPreset != nil {
				if errClose := tlsConn.Close(); errClose != nil {
					log.Debugf("claude tls: close connection after preset failure: %v", errClose)
				}
				return nil, fmt.Errorf("claude tls: apply Claude Code ClientHello: %w", errPreset)
			}
			handshakeCtx, cancelHandshake := handshakeContext(ctx)
			defer cancelHandshake()
			if errHandshake := tlsConn.HandshakeContext(handshakeCtx); errHandshake != nil {
				errHandshake = classifyHandshakeError(ctx, handshakeCtx, errHandshake)
				if errClose := tlsConn.Close(); errClose != nil {
					log.Debugf("claude tls: close connection after handshake failure: %v", errClose)
				}
				return nil, fmt.Errorf("claude tls: handshake upstream: %w", errHandshake)
			}
			return httpwire.NewOrderedRequestConn(tlsConn, claudeCodeRequestHeaderOrder), nil
		},
	}
	return transport
}

// fallbackRoundTripper uses provider-specific TLS fingerprints for protected
// HTTPS hosts and falls back to the standard transport for all other requests.
//
// Each pooled branch may be resolved lazily on first use: a single request only
// ever takes one branch, and building both pools up front would spend two cache
// slots per key (evicting live standard pools with unused Anthropic pools).
type fallbackRoundTripper struct {
	mu          sync.Mutex
	anthropic   http.RoundTripper
	anthropicFn func() http.RoundTripper
	chrome      http.RoundTripper
	fallback    http.RoundTripper
	fallbackFn  func() http.RoundTripper
}

func (f *fallbackRoundTripper) anthropicRoundTripper() http.RoundTripper {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.anthropicFn != nil {
		if rt := f.anthropicFn(); rt != nil {
			f.anthropic = rt
		}
		f.anthropicFn = nil
	}
	return f.anthropic
}

func (f *fallbackRoundTripper) fallbackRoundTripper() http.RoundTripper {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fallbackFn != nil {
		if rt := f.fallbackFn(); rt != nil {
			f.fallback = rt
		}
		f.fallbackFn = nil
	}
	return f.fallback
}

func (f *fallbackRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if IsAnthropicUpstreamURL(req.URL) {
		return f.anthropicRoundTripper().RoundTrip(req)
	}
	if req.URL.Scheme == "https" && strings.EqualFold(req.URL.Hostname(), "chatgpt.com") {
		return f.chrome.RoundTrip(req)
	}
	return f.fallbackRoundTripper().RoundTrip(req)
}

// NewUtlsHTTPClient creates an HTTP client using provider-specific TLS
// fingerprints for protected hosts. It uses Claude Code's native BoringSSL profile
// for Anthropic and a Chrome profile for ChatGPT, with a standard-transport
// fallback for other hosts.
func NewUtlsHTTPClient(ctx context.Context, cfg *config.Config, auth *cliproxyauth.Auth, timeout time.Duration) (clientOut *http.Client) {
	// Carry the opt-in TLS establishment bound (requests
	// tls-handshake-timeout-seconds) on a request-scoped wrapper. This
	// client is shared, so the bound intentionally reaches both the Claude
	// Code Anthropic dial path and the Chrome ChatGPT/Codex dial path; the
	// standard fallback transport ignores the context value. The uTLS dial
	// paths read it per dial, so cached per-proxy transports need no rebuild
	// when the value changes. A disabled bound (0) leaves requests untouched.
	var handshakeTimeout time.Duration
	if cfg != nil {
		handshakeTimeout = cfg.TLSHandshakeTimeout()
	}
	defer func() {
		clientOut = httptransport.Decorate(ctx, clientOut)
		if clientOut != nil && handshakeTimeout > 0 {
			clientOut.Transport = &tlsHandshakeTimeoutRoundTripper{base: clientOut.Transport, timeout: handshakeTimeout}
		}
	}()
	proxyURL := strings.TrimSpace(effectiveProxyURL(ctx, cfg, auth))
	if proxyURL != "" {
		if _, errParse := proxyutil.Parse(proxyURL); errParse != nil {
			errProxy := fmt.Errorf("utls: invalid proxy %q: %w", proxyutil.Redact(proxyURL), errParse)
			log.Errorf("%v", errProxy)
			client := &http.Client{Transport: proxyutil.NewFailingRoundTripper(errProxy)}
			if timeout > 0 {
				client.Timeout = timeout
			}
			return client
		}
	}

	var ctxRoundTripper http.RoundTripper
	if ctx != nil {
		ctxRoundTripper, _ = ctx.Value("cliproxy.roundtripper").(http.RoundTripper)
	}

	var chromeRT http.RoundTripper = cachedChromeRoundTripper(proxyURL)
	var anthropicRT http.RoundTripper = cachedClaudeCodeRoundTripper(proxyURL)
	var standardTransport http.RoundTripper = http.DefaultTransport
	var anthropicFn, fallbackFn func() http.RoundTripper
	if proxyURL != "" {
		fallbackFn = func() http.RoundTripper {
			if transport := pooledProxyTransport(proxyURL, cfg, auth); transport != nil {
				return transport
			}
			errProxy := fmt.Errorf("utls: invalid proxy %q: failed to build proxy transport", proxyutil.Redact(proxyURL))
			if _, _, errBuild := proxyutil.BuildHTTPTransport(proxyURL); errBuild != nil {
				errProxy = fmt.Errorf("utls: invalid proxy %q: %w", proxyutil.Redact(proxyURL), errBuild)
			}
			log.Errorf("%v", errProxy)
			return proxyutil.NewFailingRoundTripper(errProxy)
		}
		// The Anthropic path has its own TLS fingerprint, so it needs its own pool kind.
		anthropicFn = func() http.RoundTripper {
			if transport := pooledClaudeCodeTransport(proxyURL, cfg, auth); transport != nil {
				return transport
			}
			return anthropicRT
		}
	} else if ctxRoundTripper != nil {
		chromeRT = ctxRoundTripper
		anthropicRT = ctxRoundTripper
		standardTransport = ctxRoundTripper
	} else {
		// A credential opt-in applies here too; an injected RoundTripper keeps priority.
		fallbackFn = func() http.RoundTripper {
			if transport := pooledProxyTransport("", cfg, auth); transport != nil {
				return transport
			}
			return standardTransport
		}
		anthropicFn = func() http.RoundTripper {
			if transport := pooledClaudeCodeTransport("", cfg, auth); transport != nil {
				return transport
			}
			return anthropicRT
		}
	}

	client := &http.Client{
		Transport: &fallbackRoundTripper{
			anthropic:   anthropicRT,
			anthropicFn: anthropicFn,
			chrome:      chromeRT,
			fallback:    standardTransport,
			fallbackFn:  fallbackFn,
		},
	}
	if timeout > 0 {
		client.Timeout = timeout
	}
	return client
}
