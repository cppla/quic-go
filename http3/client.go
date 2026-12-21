package http3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/qlogwriter"
	"github.com/quic-go/qpack"
)

const (
	// MethodGet0RTT allows a GET request to be sent using 0-RTT.
	// Note that 0-RTT doesn't provide replay protection and should only be used for idempotent requests.
	MethodGet0RTT = "GET_0RTT"
	// MethodHead0RTT allows a HEAD request to be sent using 0-RTT.
	// Note that 0-RTT doesn't provide replay protection and should only be used for idempotent requests.
	MethodHead0RTT = "HEAD_0RTT"
)

const (
	defaultUserAgent              = "quic-go HTTP/3"
	defaultMaxResponseHeaderBytes = 10 * 1 << 20 // 10 MB
)

var errGoAway = errors.New("connection in graceful shutdown")

type errConnUnusable struct{ e error }

func (e *errConnUnusable) Unwrap() error { return e.e }
func (e *errConnUnusable) Error() string { return fmt.Sprintf("http3: conn unusable: %s", e.e.Error()) }

const max1xxResponses = 5 // arbitrary bound on number of informational responses

var defaultQuicConfig = &quic.Config{
	MaxIncomingStreams: -1, // don't allow the server to create bidirectional streams
	KeepAlivePeriod:    10 * time.Second,
}

// ClientConn is an HTTP/3 client doing requests to a single remote server.
type ClientConn struct {
	conn    *quic.Conn
	rawConn *rawConn

	decoder *qpack.Decoder

	// Additional HTTP/3 settings.
	// It is invalid to specify any settings defined by RFC 9114 (HTTP/3) and RFC 9297 (HTTP Datagrams).
	additionalSettings map[uint64]uint64

	// maxResponseHeaderBytes specifies a limit on how many response bytes are
	// allowed in the server's response header.
	maxResponseHeaderBytes int

	// disableCompression, if true, prevents the Transport from requesting compression with an
	// "Accept-Encoding: gzip" request header when the Request contains no existing Accept-Encoding value.
	// If the Transport requests gzip on its own and gets a gzipped response, it's transparently
	// decoded in the Response.Body.
	// However, if the user explicitly requested gzip it is not automatically uncompressed.
	disableCompression bool

	drainOnce    sync.Once
	maxStreamID  quic.StreamID // set once a GOAWAY frame is received
	goAwayCtx    context.Context
	goAwayCancel context.CancelFunc

	qlogger qlogwriter.Recorder
	logger  *slog.Logger

	requestWriter *requestWriter
}

var _ http.RoundTripper = &ClientConn{}

func newClientConn(
	conn *quic.Conn,
	enableDatagrams bool,
	additionalSettings map[uint64]uint64,
	maxResponseHeaderBytes int,
	disableCompression bool,
	logger *slog.Logger,
) *ClientConn {
	var qlogger qlogwriter.Recorder
	if qlogTrace := conn.QlogTrace(); qlogTrace != nil && qlogTrace.SupportsSchemas(qlog.EventSchema) {
		qlogger = qlogTrace.AddProducer()
	}
	c := &ClientConn{
		conn:               conn,
		additionalSettings: additionalSettings,
		disableCompression: disableCompression,
		maxStreamID:        invalidStreamID,
		logger:             logger,
		qlogger:            qlogger,
		decoder:            qpack.NewDecoder(),
	}
	c.goAwayCtx, c.goAwayCancel = context.WithCancel(context.Background())
	if maxResponseHeaderBytes <= 0 {
		c.maxResponseHeaderBytes = defaultMaxResponseHeaderBytes
	} else {
		c.maxResponseHeaderBytes = maxResponseHeaderBytes
	}
	c.requestWriter = newRequestWriter()
	c.rawConn = newRawConn(
		conn,
		enableDatagrams,
		c.onStreamsEmpty,
		c.handleControlStream,
		qlogger,
		c.logger,
	)
	// send the SETTINGs frame, using 0-RTT data, if possible
	go func() {
		_, err := c.rawConn.openControlStream(&settingsFrame{
			Datagram:            enableDatagrams,
			Other:               additionalSettings,
			MaxFieldSectionSize: int64(c.maxResponseHeaderBytes),
		})
		if err != nil {
			if c.logger != nil {
				c.logger.Debug("setting up connection failed", "error", err)
			}
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), "")
			return
		}
	}()
	return c
}

// OpenRequestStream opens a new request stream on the HTTP/3 connection.
func (c *ClientConn) OpenRequestStream(ctx context.Context) (*RequestStream, error) {
	return c.openRequestStream(ctx, c.requestWriter, nil, c.disableCompression, c.maxResponseHeaderBytes)
}

func (c *ClientConn) openRequestStream(
	ctx context.Context,
	requestWriter *requestWriter,
	reqDone chan<- struct{},
	disableCompression bool,
	maxHeaderBytes int,
) (*RequestStream, error) {
	// RFC 9114 Section 5.2 prohibits opening any new request streams after GOAWAY.
	// The stream ID only identifies requests that were already in flight and might still be processed.
	if c.goAwayCtx.Err() != nil {
		return nil, errGoAway
	}

	openCtx, cancel := context.WithCancelCause(ctx)
	// A request blocked in OpenStreamSync has no request stream yet, so it is not in flight.
	stop := context.AfterFunc(c.goAwayCtx, func() { cancel(errGoAway) })
	str, err := c.conn.OpenStreamSync(openCtx)
	stop()
	cancel(nil)
	if err != nil {
		if context.Cause(openCtx) == errGoAway {
			return nil, errGoAway
		}
		return nil, maybeReplaceError(err)
	}

	// Register before the last GOAWAY check so a concurrent shutdown
	// either sees this stream or makes us decline it before sending.
	hstr := c.rawConn.TrackStream(str)
	if c.goAwayCtx.Err() != nil {
		hstr.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		hstr.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		return nil, errGoAway
	}

	rsp := &http.Response{}
	trace := httptrace.ContextClientTrace(ctx)
	return newRequestStream(
		newStream(hstr, c.rawConn, trace, func(r io.Reader, hf *headersFrame) error {
			hdr, err := decodeTrailers(r, hf, maxHeaderBytes, c.decoder, c.qlogger, str.StreamID())
			if err != nil {
				return err
			}
			rsp.Trailer = hdr
			return nil
		}, c.qlogger),
		requestWriter,
		reqDone,
		c.decoder,
		disableCompression,
		maxHeaderBytes,
		rsp,
	), nil
}

func (c *ClientConn) handleUnidirectionalStream(str *quic.ReceiveStream) {
	c.rawConn.handleUnidirectionalStream(str, false)
}

func (c *ClientConn) handleControlStream(str *quic.ReceiveStream, fp *frameParser) {
	for {
		f, err := fp.ParseNext(c.qlogger)
		if err != nil {
			if errors.Is(err, errPriorityUpdateForPush) {
				c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
				return
			}
			_, isStreamError := errors.AsType[*quic.StreamError](err)
			if err == io.EOF || isStreamError {
				c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
				return
			}
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
			return
		}
		// GOAWAY is the only frame allowed at this point:
		// * unexpected frames are ignored by the frame parser
		// * we don't support any extension that might add support for more frames
		goaway, ok := f.(*goAwayFrame)
		if !ok {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			return
		}
		if goaway.StreamID%4 != 0 { // client-initiated, bidirectional streams
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
			return
		}
		// the server is not allowed to increase the Stream ID in subsequent GOAWAY frames
		if c.maxStreamID != invalidStreamID && goaway.StreamID > c.maxStreamID {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
			return
		}
		c.maxStreamID = goaway.StreamID
		if c.retire() {
			return
		}
	}
}

func (c *ClientConn) hasActiveStreams() bool { return c.rawConn.hasActiveStreams() }

// retire stops new opens. It is called for GOAWAY and after the transport
// has evicted a connection and the last RoundTrip has returned.
func (c *ClientConn) retire() bool {
	c.goAwayCancel()
	if c.hasActiveStreams() {
		return false
	}
	c.onStreamsEmpty()
	return true
}

func (c *ClientConn) onStreamsEmpty() {
	if c.goAwayCtx.Err() == nil || c.conn.Context().Err() != nil {
		return
	}
	// An upload can finish after the response. At this point Close might
	// not even have queued its FIN yet. Never wait on the stream lock.
	c.drainOnce.Do(func() {
		go func() {
			select {
			case <-c.conn.OutgoingBidirectionalStreamsDone():
			case <-c.conn.Context().Done():
				return
			case <-time.After(c.conn.Config().MaxIdleTimeout):
				// Bound cleanup even if the peer never finishes a reset.
			}
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
		}()
	})
}

// RoundTrip executes a request and returns a response.
func (c *ClientConn) RoundTrip(req *http.Request) (*http.Response, error) {
	rsp, err := c.roundTrip(req)
	if _, ok := err.(*errConnUnusable); ok {
		// Direct callers do not have a transport to retry the unused body.
		closeRequestBody(req)
	}
	return rsp, err
}

func closeRequestBody(req *http.Request) {
	if req.Body != nil {
		req.Body.Close()
	}
}

// waitFor waits for the handshake or the server's SETTINGS before opening a request stream.
func (c *ClientConn) waitFor(ctx context.Context, ready <-chan struct{}) error {
	// On an established connection, let openRequestStream report a closed connection
	// so the Transport can retry the request.
	select {
	case <-ready:
		return nil
	default:
	}

	connCtx := c.conn.Context()
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-connCtx.Done():
		return context.Cause(connCtx)
	}
}

// roundTrip takes ownership of the request body unless opening a stream
// failed with errConnUnusable. The Transport can reuse that untouched body.
func (c *ClientConn) roundTrip(req *http.Request) (rsp *http.Response, err error) {
	opened := false
	defer func() {
		if err != nil && req.Context().Err() != nil {
			err = req.Context().Err()
		}
		if !opened {
			if _, unused := err.(*errConnUnusable); !unused {
				closeRequestBody(req)
			}
		}
	}()

	// Immediately send out this request, if this is a 0-RTT request.
	switch req.Method {
	case MethodGet0RTT:
		// don't modify the original request
		reqCopy := *req
		req = &reqCopy
		req.Method = http.MethodGet
	case MethodHead0RTT:
		// don't modify the original request
		reqCopy := *req
		req = &reqCopy
		req.Method = http.MethodHead
	default:
		if err := c.waitFor(req.Context(), c.conn.HandshakeComplete()); err != nil {
			return nil, err
		}
	}

	// It is only possible to send an Extended CONNECT request once the SETTINGS were received.
	// See section 3 of RFC 8441.
	if isExtendedConnectRequest(req) {
		if err := c.waitFor(req.Context(), c.rawConn.ReceivedSettings()); err != nil {
			return nil, err
		}
		if !c.rawConn.Settings().EnableExtendedConnect {
			return nil, errors.New("http3: server didn't enable Extended CONNECT")
		}
	}

	reqDone := make(chan struct{})
	str, err := c.openRequestStream(
		req.Context(),
		c.requestWriter,
		reqDone,
		c.disableCompression,
		c.maxResponseHeaderBytes,
	)
	if err != nil {
		return nil, &errConnUnusable{e: err}
	}

	// The response can finish before the upload. Keep honoring cancellation
	// until both directions are done, without aborting a half-closed stream.
	ctx := req.Context()
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
			str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		case <-reqDone:
			if ctx.Done() != nil && str.Context().Err() == nil {
				select {
				case <-ctx.Done():
					str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
				case <-str.Context().Done():
				}
			}
		case <-c.conn.Context().Done():
		}
	}()

	opened = true
	rsp, err = c.doRequest(req, str)
	if err != nil {
		// No response was returned to the caller. Stop both directions,
		// even if the upload is waiting for data from the application.
		str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		close(reqDone)
		<-done
		return nil, err
	}
	return rsp, nil
}

// ReceivedSettings returns a channel that is closed once the server's HTTP/3 settings were received.
// The settings can be obtained from [ClientConn.Settings] after the channel is closed.
func (c *ClientConn) ReceivedSettings() <-chan struct{} {
	return c.rawConn.ReceivedSettings()
}

// Settings returns the HTTP/3 settings for this connection.
// It is only valid to call this method after the channel returned by [ClientConn.ReceivedSettings] is closed.
func (c *ClientConn) Settings() *Settings {
	return c.rawConn.Settings()
}

// CloseWithError closes the connection with the given error code and message.
// It is invalid to call this function after the connection was closed.
func (c *ClientConn) CloseWithError(code quic.ApplicationErrorCode, msg string) error {
	return c.conn.CloseWithError(code, msg)
}

// Context returns a context that is cancelled when the connection is closed.
func (c *ClientConn) Context() context.Context {
	return c.conn.Context()
}

// LocalAddr returns the local address of the underlying QUIC connection.
func (c *ClientConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr returns the remote address of the underlying QUIC connection.
func (c *ClientConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// cancelingReader reads from the io.Reader.
// It cancels writing on the stream if any error other than io.EOF occurs.
type cancelingReader struct {
	r   io.Reader
	str *RequestStream
	eof bool
}

func (r *cancelingReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if err == io.EOF {
		r.eof = true
	} else if err != nil {
		r.str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
	}
	return n, err
}

const (
	bodyCopyBufferSize = 8 << 10
	bulkBodyBufferSize = 32 << 10
	bulkBodyThreshold  = 128 << 10
)

var (
	bodyBuffers     = sync.Pool{New: func() any { return new([bodyCopyBufferSize]byte) }}
	bulkBodyBuffers = sync.Pool{New: func() any { return new([bulkBodyBufferSize]byte) }}
)

// DATA has a one-byte type and a length of at most four bytes for the
// request buffers below. Keep both arrays in their original size classes.
const bodyFramePrefix = 5

func copyBodyBuffer(dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	s, ok := dst.(*RequestStream)
	if !ok || !s.sentRequest {
		return io.CopyBuffer(dst, src, buf)
	}
	var written int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			// Only move small payloads. A full read retains the original
			// slice and never splits into a second, tiny DATA frame.
			var nw int
			var err error
			if n <= 4096 && len(buf)-n >= bodyFramePrefix {
				copy(buf[bodyFramePrefix:], buf[:n])
				nw, err = s.str.writeDataFrame(buf[:bodyFramePrefix+n], bodyFramePrefix, nil)
			} else {
				nw, err = s.str.Write(buf[:n])
				if nw != n && err == nil {
					err = io.ErrShortWrite
				}
			}
			written += int64(nw)
			if err != nil {
				return written, err
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				readErr = nil
			}
			return written, readErr
		}
	}
}

func copySmallBody(dst io.Writer, src io.Reader) (int64, error) {
	buf := bodyBuffers.Get().(*[bodyCopyBufferSize]byte)
	n, err := copyBodyBuffer(dst, src, buf[:])
	clear(buf[:])
	bodyBuffers.Put(buf)
	return n, err
}

func copyBulkBody(dst io.Writer, src io.Reader) (int64, error) {
	buf := bulkBodyBuffers.Get().(*[bulkBodyBufferSize]byte)
	n, err := copyBodyBuffer(dst, src, buf[:])
	clear(buf[:])
	bulkBodyBuffers.Put(buf)
	return n, err
}

// Don't reserve a large buffer for each idle CONNECT. Once an unknown-length
// body has carried enough data, send larger DATA frames with fewer writes.
func copyRequestBody(dst io.Writer, src *cancelingReader, contentLength int64) (int64, error) {
	if contentLength >= 0 {
		limited := io.LimitReader(src, contentLength)
		if contentLength >= bulkBodyThreshold {
			return copyBulkBody(dst, limited)
		}
		return copySmallBody(dst, limited)
	}

	n, err := copySmallBody(dst, io.LimitReader(src, bulkBodyThreshold))
	// A reader can return the last bytes together with EOF, even exactly
	// at the boundary. In that case it must not be read again.
	if err != nil || n < bulkBodyThreshold || src.eof {
		return n, err
	}
	m, err := copyBulkBody(dst, src)
	return n + m, err
}

func (c *ClientConn) sendRequestBody(str *RequestStream, body io.ReadCloser, contentLength int64) error {
	// CancelWrite unblocks stream writes, but only closing the body can
	// interrupt a blocked Read. Exactly one path owns the Close call.
	stop := context.AfterFunc(str.Context(), func() { body.Close() })
	defer func() {
		if stop() {
			body.Close()
		}
	}()
	sr := &cancelingReader{str: str, r: body}
	n, err := copyRequestBody(str, sr, contentLength)
	if err != nil || contentLength < 0 {
		return err
	}

	// Only probe if we reached the limit without observing EOF. Once a
	// read returns extra bytes, draining the rest can block on a live pipe.
	if n == contentLength && !sr.eof {
		buf := bodyBuffers.Get().(*[bodyCopyBufferSize]byte)
		extra, err := io.ReadAtLeast(sr, buf[:], 1)
		clear(buf[:])
		bodyBuffers.Put(buf)
		if err != nil && err != io.EOF {
			return err
		}
		n += int64(extra)
	}
	if n != contentLength {
		str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		return fmt.Errorf("http: ContentLength=%d with Body length %d", contentLength, n)
	}
	return nil
}

func (c *ClientConn) doRequest(req *http.Request, str *RequestStream) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	var sendingReqFailed bool
	if err := str.sendRequestHeader(req); err != nil {
		traceWroteRequest(trace, err)
		if c.logger != nil {
			c.logger.Debug("error writing request", "error", err)
		}
		closeRequestBody(req)
		// Only a peer that stopped reading may still send an early
		// response (for example, rejecting a large upload). Local header
		// errors have not opened a request at the server.
		if e, ok := errors.AsType[*quic.StreamError](err); !ok || !e.Remote {
			return nil, err
		}
		sendingReqFailed = true
	}
	if !sendingReqFailed {
		if req.Body == nil {
			traceWroteRequest(trace, nil)
			str.Close()
		} else {
			// send the request body asynchronously
			go func() {
				defer str.Close()
				contentLength := int64(-1)
				// According to the documentation for http.Request.ContentLength,
				// a value of 0 with a non-nil Body is also treated as unknown content length.
				if req.ContentLength > 0 {
					contentLength = req.ContentLength
				}
				err := c.sendRequestBody(str, req.Body, contentLength)
				traceWroteRequest(trace, err)
				if err != nil {
					if c.logger != nil {
						c.logger.Debug("error writing request", "error", err)
					}
					return
				}

				if len(req.Trailer) > 0 {
					if err := str.sendRequestTrailer(req); err != nil {
						if c.logger != nil {
							c.logger.Debug("error writing trailers", "error", err)
						}
					}
				}
			}()
		}
	}

	// copy from net/http: support 1xx responses
	var num1xx int // number of informational 1xx headers received
	var res *http.Response
	for {
		var err error
		res, err = str.ReadResponse()
		if err != nil {
			return nil, err
		}
		resCode := res.StatusCode
		is1xx := 100 <= resCode && resCode <= 199
		// treat 101 as a terminal status, see https://github.com/golang/go/issues/26161
		is1xxNonTerminal := is1xx && resCode != http.StatusSwitchingProtocols
		if is1xxNonTerminal {
			num1xx++
			if num1xx > max1xxResponses {
				str.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))
				str.CancelWrite(quic.StreamErrorCode(ErrCodeExcessiveLoad))
				return nil, errors.New("http3: too many 1xx informational responses")
			}
			traceGot1xxResponse(trace, resCode, textproto.MIMEHeader(res.Header))
			if resCode == http.StatusContinue {
				traceGot100Continue(trace)
			}
			continue
		}
		break
	}
	connState := c.conn.ConnectionState().TLS
	res.TLS = &connState
	res.Request = req
	return res, nil
}

// RawClientConn is a low-level HTTP/3 client connection.
// It allows the application to take control of the stream accept loops,
// giving the application the ability to handle streams originating from the server.
type RawClientConn struct {
	*ClientConn
}

// HandleUnidirectionalStream handles an incoming unidirectional stream.
func (c *RawClientConn) HandleUnidirectionalStream(str *quic.ReceiveStream) {
	c.rawConn.handleUnidirectionalStream(str, false)
}

// HandleBidirectionalStream handles an incoming bidirectional stream.
func (c *ClientConn) HandleBidirectionalStream(str *quic.Stream) {
	// According to RFC 9114, the server is not allowed to open bidirectional streams.
	c.rawConn.CloseWithError(
		quic.ApplicationErrorCode(ErrCodeStreamCreationError),
		fmt.Sprintf("server opened bidirectional stream %d", str.StreamID()),
	)
}
