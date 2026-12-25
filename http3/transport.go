package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/http/httpguts"

	"github.com/apernet/quic-go"
)

// Settings are HTTP/3 settings that apply to the underlying connection.
type Settings struct {
	// Support for HTTP/3 datagrams (RFC 9297)
	EnableDatagrams bool
	// Extended CONNECT, RFC 9220
	EnableExtendedConnect bool
	// Other settings, defined by the application
	Other map[uint64]uint64
}

// RoundTripOpt contains options for [Transport.RoundTripOpt].
type RoundTripOpt struct {
	// OnlyCachedConn controls whether the Transport may create a new QUIC connection.
	// If true and no cached connection is available, [Transport.RoundTripOpt] returns [ErrNoCachedConn].
	OnlyCachedConn bool
}

type clientConn interface {
	OpenRequestStream(context.Context) (*RequestStream, error)
	roundTrip(*http.Request) (*http.Response, error)
	handleUnidirectionalStream(*quic.ReceiveStream)
	hasActiveStreams() bool
}

type roundTripperWithCount struct {
	cancel     context.CancelFunc
	dialing    chan struct{} // closed as soon as quic.Dial(Early) returned
	dialErr    error
	conn       *quic.Conn
	clientConn clientConn

	useCount     atomic.Int64
	drainPending atomic.Bool
}

func (r *roundTripperWithCount) Close() error {
	r.cancel()
	<-r.dialing
	if r.conn != nil {
		return r.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
	}
	return nil
}

// joinDial acquires a reference only while a pending dial still has
// waiters. Once it reaches zero the last waiter owns cancellation.
func (r *roundTripperWithCount) joinDial() bool {
	for n := r.useCount.Load(); n > 0; n = r.useCount.Load() {
		if r.useCount.CompareAndSwap(n, n+1) {
			return true
		}
	}
	return false
}

func (r *roundTripperWithCount) release() {
	if r.useCount.Add(-1) != 0 {
		return
	}
	select {
	case <-r.dialing:
	default:
		r.cancel()
		return
	}
	// Another request may have acquired the published connection between
	// Add and retirement. Recheck after eviction has barred new callers.
	if !r.drainPending.Load() || r.useCount.Load() != 0 || !r.drainPending.Swap(false) {
		return
	}
	// No new requests can acquire this connection. A sibling may still be
	// reading a response or uploading a request after RoundTrip returned.
	if c, ok := r.clientConn.(*ClientConn); ok {
		c.retire()
		return
	}
	r.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
}

func (r *roundTripperWithCount) inUse() bool {
	if r.useCount.Load() != 0 {
		return true
	}
	select {
	case <-r.dialing:
		// RoundTrip returns at the response headers. The stream can remain
		// active until both halves of the request and response have closed.
		return r.clientConn != nil && r.clientConn.hasActiveStreams()
	default:
		return false // no waiters for the pending dial
	}
}

// Transport implements the [http.RoundTripper] interface.
type Transport struct {
	// TLSClientConfig specifies the TLS configuration to use with
	// [tls.Client]. If nil, the default configuration is used.
	TLSClientConfig *tls.Config

	// QUICConfig is the [quic.Config] used for dialing new connections.
	// If nil, reasonable default values will be used.
	QUICConfig *quic.Config

	// Dial specifies an optional dial function for creating QUIC
	// connections for requests.
	// If [Transport.Dial] is nil, a [net.UDPConn] will be created at the first request
	// and will be reused for subsequent connections to other servers.
	// A dial may serve multiple requests. Its context carries the first request's
	// values. The transport cancels it when the last waiting request leaves.
	// A custom dialer can set its own connection setup timeout.
	Dial func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error)

	// Enable support for HTTP/3 datagrams (RFC 9297).
	// If [Transport.QUICConfig] is set, [quic.Config.EnableDatagrams] must also be enabled.
	EnableDatagrams bool

	// Additional HTTP/3 settings.
	// It is invalid to specify any settings defined by RFC 9114 (HTTP/3) and RFC 9297 (HTTP Datagrams).
	AdditionalSettings map[uint64]uint64

	// MaxResponseHeaderBytes specifies a limit on how many response bytes are
	// allowed in the server's response header.
	// Zero means to use a default limit.
	MaxResponseHeaderBytes int

	// DisableCompression, if true, prevents the Transport from requesting compression with an
	// "Accept-Encoding: gzip" request header when the Request contains no existing Accept-Encoding value.
	// If the Transport requests gzip on its own and gets a gzipped response, it's transparently
	// decoded in the Response.Body.
	// However, if the user explicitly requested gzip it is not automatically uncompressed.
	DisableCompression bool

	Logger *slog.Logger

	mutex sync.Mutex

	initOnce    sync.Once
	initErr     error
	closeOnce   sync.Once
	closeErr    error
	idleClosers sync.WaitGroup // clients detached by CloseIdleConnections

	newClientConn func(*quic.Conn) clientConn

	clients   map[string]*roundTripperWithCount
	draining  map[*quic.Conn]struct{}
	transport *quic.Transport
	closed    bool
}

var (
	_ http.RoundTripper = &Transport{}
	_ io.Closer         = &Transport{}
)

var (
	// ErrNoCachedConn is returned by [Transport.RoundTripOpt] when [RoundTripOpt.OnlyCachedConn]
	// is true and no cached connection is available.
	ErrNoCachedConn = errors.New("http3: no cached connection was available")
	// ErrTransportClosed is returned by [Transport.RoundTrip] and [Transport.RoundTripOpt]
	// after the transport is closed.
	ErrTransportClosed = errors.New("http3: transport is closed")
)

func (t *Transport) init() error {
	if t.newClientConn == nil {
		t.newClientConn = func(conn *quic.Conn) clientConn {
			return newClientConn(
				conn,
				t.EnableDatagrams,
				t.AdditionalSettings,
				t.MaxResponseHeaderBytes,
				t.DisableCompression,
				t.Logger,
			)
		}
	}
	if t.QUICConfig == nil {
		t.QUICConfig = defaultQuicConfig.Clone()
		t.QUICConfig.EnableDatagrams = t.EnableDatagrams
	} else {
		t.QUICConfig = t.QUICConfig.Clone()
	}
	if t.EnableDatagrams && !t.QUICConfig.EnableDatagrams {
		return errors.New("HTTP Datagrams enabled, but QUIC Datagrams disabled")
	}
	if len(t.QUICConfig.Versions) == 0 {
		t.QUICConfig.Versions = []quic.Version{quic.SupportedVersions()[0]}
	}
	if len(t.QUICConfig.Versions) != 1 {
		return errors.New("can only use a single QUIC version for dialing a HTTP/3 connection")
	}
	// RFC 9114, Section 6.1 requires closing the connection when the server opens a bidirectional stream.
	// Disallowing them makes QUIC do that, saving a goroutine per connection that would accept them.
	if t.QUICConfig.MaxIncomingStreams == 0 {
		t.QUICConfig.MaxIncomingStreams = -1
	}
	if t.Dial == nil {
		udpConn, err := net.ListenUDP("udp", nil)
		if err != nil {
			return err
		}
		t.transport = &quic.Transport{Conn: udpConn}
	}
	return nil
}

// RoundTripOpt is like [Transport.RoundTrip], but takes options.
func (t *Transport) RoundTripOpt(req *http.Request, opt RoundTripOpt) (*http.Response, error) {
	if err := t.checkRequest(req); err != nil {
		closeRequestBody(req)
		return nil, err
	}
	return t.doRoundTripOpt(req, opt, false)
}

func (t *Transport) checkRequest(req *http.Request) error {
	t.initOnce.Do(func() { t.initErr = t.init() })
	if t.initErr != nil {
		return t.initErr
	}

	if req.URL == nil {
		return errors.New("http3: nil Request.URL")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("http3: unsupported protocol scheme: %s", req.URL.Scheme)
	}
	if req.URL.Host == "" {
		return errors.New("http3: no Host in request URL")
	}
	if req.Header == nil {
		return errors.New("http3: nil Request.Header")
	}
	if req.Method != "" && !validMethod(req.Method) {
		return fmt.Errorf("http3: invalid method %q", req.Method)
	}
	for k, vv := range req.Header {
		if !httpguts.ValidHeaderFieldName(k) {
			return fmt.Errorf("http3: invalid http header field name %q", k)
		}
		for _, v := range vv {
			if !httpguts.ValidHeaderFieldValue(v) {
				return fmt.Errorf("http3: invalid http header field value for key %q", k)
			}
		}
	}

	return nil
}

func (t *Transport) doRoundTripOpt(req *http.Request, opt RoundTripOpt, isRetried bool) (*http.Response, error) {
	// Each attempt owns its own body, including one returned by GetBody.
	// After the handoff the upload may outlive this call.
	ownsBody := true
	defer func() {
		if ownsBody {
			closeRequestBody(req)
		}
	}()
	hostname := authorityAddr(hostnameFromURL(req.URL))
	trace := httptrace.ContextClientTrace(req.Context())
	traceGetConn(trace, hostname)
	cl, isReused, err := t.getClient(req.Context(), hostname, opt.OnlyCachedConn)
	if err != nil {
		return nil, err
	}
	select {
	case <-cl.dialing:
	case <-req.Context().Done():
		cl.release()
		return nil, context.Cause(req.Context())
	}

	if cl.dialErr != nil {
		cl.release()
		return nil, cl.dialErr
	}
	traceGotConn(trace, cl.conn, isReused)
	rsp, err := cl.clientConn.roundTrip(req)
	_, ownsBody = err.(*errConnUnusable)
	if err == nil || req.Context().Err() != nil {
		cl.release()
		return rsp, err
	}
	t.removeClient(hostname, cl)
	cl.release() // don't keep the failed connection alive during a retry
	if isRetried {
		return nil, err
	}

	next, err := canRetryRequest(err, req)
	if err != nil {
		return nil, err
	}
	ownsBody = false
	return t.doRoundTripOpt(next, opt, true)
}

func canRetryRequest(err error, req *http.Request) (*http.Request, error) {
	// error occurred while opening the stream, we can be sure that the request wasn't sent out
	if _, ok := errors.AsType[*errConnUnusable](err); ok {
		return req, nil
	}

	// Only a peer reset of this stream with H3_REQUEST_REJECTED means
	// the request went unprocessed. A connection close can use the same code.
	e, ok := errors.AsType[*Error](err)
	if !ok || !e.Remote || e.ErrorCode != ErrCodeRequestRejected {
		return nil, err
	}
	if _, ok := errors.AsType[*quic.StreamError](e); !ok {
		return nil, err
	}
	// if the body is nil (or http.NoBody), it's safe to reuse this request and its body
	if req.Body == nil || req.Body == http.NoBody {
		return req, nil
	}
	// if the request body can be reset back to its original state via req.GetBody, do that
	if req.GetBody != nil {
		newBody, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		reqCopy := *req
		reqCopy.Body = newBody
		req = &reqCopy
		return &reqCopy, nil
	}
	return nil, fmt.Errorf("http3: Transport: cannot retry err [%w] after Request.Body was written; define Request.GetBody to avoid this error", err)
}

// RoundTrip does a round trip.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.RoundTripOpt(req, RoundTripOpt{})
}

func (t *Transport) getClient(ctx context.Context, hostname string, onlyCached bool) (rtc *roundTripperWithCount, isReused bool, err error) {
	var cl *roundTripperWithCount
	for {
		t.mutex.Lock()
		if t.closed {
			t.mutex.Unlock()
			return nil, false, ErrTransportClosed
		}
		if err := context.Cause(ctx); err != nil {
			t.mutex.Unlock()
			return nil, false, err
		}

		cl = t.clients[hostname]
		if cl == nil {
			break
		}
		select {
		case <-cl.dialing:
			if cl.dialErr != nil {
				// A failed dial can finish before it evicts itself.
				delete(t.clients, hostname)
				cl = nil
			} else {
				select {
				case <-cl.conn.HandshakeComplete():
					isReused = true
				default:
				}
			}
		default:
			joined := cl.joinDial()
			t.mutex.Unlock()
			if joined {
				return cl, false, nil
			}
			// The last waiter left. A custom dialer may still return a
			// usable connection. Recheck the cache after cleanup without
			// passing the old dial's cancellation to a new request.
			select {
			case <-ctx.Done():
				return nil, false, context.Cause(ctx)
			case <-cl.dialing:
			}
			continue
		}
		break
	}
	defer t.mutex.Unlock()
	if cl == nil {
		if onlyCached {
			return nil, false, ErrNoCachedConn
		}
		if t.clients == nil {
			t.clients = make(map[string]*roundTripperWithCount)
		}
		// The first request can leave before the remaining waiters.
		ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		cl = &roundTripperWithCount{
			dialing: make(chan struct{}),
			cancel:  cancel,
		}
		t.clients[hostname] = cl
		go func() {
			cl.conn, cl.clientConn, cl.dialErr = t.dial(ctx, hostname)
			cancel()
			// Publish the result before re-entering the transport.
			close(cl.dialing)
			if cl.dialErr != nil {
				t.removeClient(hostname, cl)
			}
		}()
	}
	cl.useCount.Add(1)
	return cl, isReused, nil
}

func (t *Transport) dial(ctx context.Context, hostname string) (*quic.Conn, clientConn, error) {
	var tlsConf *tls.Config
	if t.TLSClientConfig == nil {
		tlsConf = &tls.Config{}
	} else {
		tlsConf = t.TLSClientConfig.Clone()
	}
	if tlsConf.ServerName == "" {
		sni, _, err := net.SplitHostPort(hostname)
		if err != nil {
			// It's ok if net.SplitHostPort returns an error - it could be a hostname/IP address without a port.
			sni = hostname
		}
		tlsConf.ServerName = sni
	}
	// Replace existing ALPNs by H3
	tlsConf.NextProtos = []string{NextProtoH3}

	dial := t.Dial
	if dial == nil {
		dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			network := "udp"
			udpAddr, err := t.resolveUDPAddr(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			trace := httptrace.ContextClientTrace(ctx)
			traceConnectStart(trace, network, udpAddr.String())
			traceTLSHandshakeStart(trace)
			conn, err := t.transport.DialEarly(ctx, udpAddr, tlsCfg, cfg)
			var state tls.ConnectionState
			if conn != nil {
				state = conn.ConnectionState().TLS
			}
			traceTLSHandshakeDone(trace, state, err)
			traceConnectDone(trace, network, udpAddr.String(), err)
			return conn, err
		}
	}
	conn, err := dial(ctx, hostname, tlsConf, t.QUICConfig)
	if err != nil {
		return nil, nil, err
	}
	clientConn := t.newClientConn(conn)
	go func() {
		for {
			str, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go clientConn.handleUnidirectionalStream(str)
		}
	}()
	return conn, clientConn, nil
}

func (t *Transport) resolveUDPAddr(ctx context.Context, network, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort(network, portStr)
	if err != nil {
		return nil, err
	}
	resolver := net.DefaultResolver
	ipAddrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := addrList(ipAddrs)
	ip := addrs.forResolve(network, addr)
	return &net.UDPAddr{IP: ip.IP, Port: port, Zone: ip.Zone}, nil
}

func (t *Transport) removeClient(hostname string, failed *roundTripperWithCount) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	// A concurrent request might already have replaced the failed client.
	if t.clients[hostname] != failed {
		return
	}
	delete(t.clients, hostname)
	conn := failed.conn
	if conn == nil || conn.Context().Err() != nil {
		return
	}
	// Keep ownership until the connection closes, including for custom Dial.
	// The request removing it still holds a reference.
	failed.drainPending.Store(true)
	t.trackDrainingLocked(conn)
}

// trackDrainingLocked keeps detached connections reachable by Transport.Close.
func (t *Transport) trackDrainingLocked(conn *quic.Conn) {
	if t.draining == nil {
		t.draining = make(map[*quic.Conn]struct{})
	}
	t.draining[conn] = struct{}{}
	context.AfterFunc(conn.Context(), func() {
		t.mutex.Lock()
		delete(t.draining, conn)
		t.mutex.Unlock()
	})
}

// NewClientConn creates a new HTTP/3 client connection on top of a QUIC connection.
// Most users should use [Transport.RoundTrip] instead of creating a connection directly.
// Specifically, it is not needed to perform GET, POST, HEAD and CONNECT requests.
//
// Obtaining a [ClientConn] is only needed for more advanced use cases, such as
// using Extended CONNECT for WebTransport or the various MASQUE protocols.
func (t *Transport) NewClientConn(conn *quic.Conn) *ClientConn {
	c := newClientConn(
		conn,
		t.EnableDatagrams,
		t.AdditionalSettings,
		t.MaxResponseHeaderBytes,
		t.DisableCompression,
		t.Logger,
	)
	go func() {
		for {
			str, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go c.handleUnidirectionalStream(str)
		}
	}()
	return c
}

// NewRawClientConn creates a new low-level HTTP/3 client connection on top of a QUIC connection.
// Unlike [Transport.NewClientConn], the returned [RawClientConn] allows the application to take control
// of the stream accept loops by calling [RawClientConn.HandleUnidirectionalStream] for incoming
// unidirectional streams and [ClientConn.HandleBidirectionalStream] for incoming bidirectional streams.
func (t *Transport) NewRawClientConn(conn *quic.Conn) *RawClientConn {
	return &RawClientConn{
		ClientConn: newClientConn(
			conn,
			t.EnableDatagrams,
			t.AdditionalSettings,
			t.MaxResponseHeaderBytes,
			t.DisableCompression,
			t.Logger,
		),
	}
}

// Close closes the QUIC connections that this Transport has used.
// A Transport cannot be used after it has been closed.
func (t *Transport) Close() error {
	t.closeOnce.Do(func() { t.closeErr = t.close() })
	return t.closeErr
}

func (t *Transport) close() error {
	// Wait for an in-progress init, or prevent a later request from opening
	// a UDP socket after Close.
	t.initOnce.Do(func() { t.initErr = ErrTransportClosed })
	t.mutex.Lock()
	t.closed = true
	clients, draining := t.clients, t.draining
	t.clients, t.draining = nil, nil
	t.mutex.Unlock()

	// A custom Dial or a trace callback may call CloseIdleConnections
	// during cancellation. Never wait for it while holding the pool lock.
	for _, cl := range clients {
		cl.cancel()
	}
	var err error
	for _, cl := range clients {
		err = errors.Join(err, cl.Close())
	}
	for conn := range draining {
		conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
	}
	// Each detached client can still be dialing on the shared UDP socket.
	t.idleClosers.Wait()
	if t.transport != nil {
		err = errors.Join(err, t.transport.Close(), t.transport.Conn.Close())
		t.transport = nil
	}
	return err
}

func hostnameFromURL(url *url.URL) string {
	if url != nil {
		return url.Host
	}
	return ""
}

func validMethod(method string) bool {
	/*
				     Method         = "OPTIONS"                ; Section 9.2
		   		                    | "GET"                    ; Section 9.3
		   		                    | "HEAD"                   ; Section 9.4
		   		                    | "POST"                   ; Section 9.5
		   		                    | "PUT"                    ; Section 9.6
		   		                    | "DELETE"                 ; Section 9.7
		   		                    | "TRACE"                  ; Section 9.8
		   		                    | "CONNECT"                ; Section 9.9
		   		                    | extension-method
		   		   extension-method = token
		   		     token          = 1*<any CHAR except CTLs or separators>
	*/
	return len(method) > 0 && strings.IndexFunc(method, isNotToken) == -1
}

// copied from net/http/http.go
func isNotToken(r rune) bool {
	return !httpguts.IsTokenRune(r)
}

// drainIdle runs after detaching an idle client with the dial result published.
// HTTP/3 can finish both directions before QUIC has queued or acknowledged
// the final DATA and FIN. Close fully drained connections synchronously.
func (t *Transport) drainIdle(cl *roundTripperWithCount) bool {
	cc, ok := cl.clientConn.(*ClientConn)
	if !ok {
		return false
	}
	select {
	case <-cl.conn.OutgoingBidirectionalStreamsDone():
		return false
	default:
	}

	t.mutex.Lock()
	if t.closed {
		// Close is waiting for idleClosers and no longer owns this client.
		t.mutex.Unlock()
		return false
	}
	t.trackDrainingLocked(cl.conn)
	t.mutex.Unlock()
	cc.retire()
	return true
}

// CloseIdleConnections closes any QUIC connections in the transport's pool that are currently idle.
// A connection is idle once all requests on it have finished, including reading or closing their response bodies.
// This method does not interrupt any connections currently in use.
// It also does not affect connections obtained via [Transport.NewClientConn].
func (t *Transport) CloseIdleConnections() {
	var idle []*roundTripperWithCount
	t.mutex.Lock()
	for hostname, cl := range t.clients {
		if !cl.inUse() {
			delete(t.clients, hostname)
			idle = append(idle, cl)
		}
	}
	if len(idle) == 0 {
		t.mutex.Unlock()
		return
	}
	t.idleClosers.Add(1)
	t.mutex.Unlock()
	defer t.idleClosers.Done()
	for _, cl := range idle {
		select {
		case <-cl.dialing:
			if !t.drainIdle(cl) {
				cl.Close()
			}
		default:
			// The last waiter left. Dial itself might be calling this
			// method while handling cancellation. Don't wait on its stack.
			t.idleClosers.Go(func() { cl.Close() })
		}
	}
}
