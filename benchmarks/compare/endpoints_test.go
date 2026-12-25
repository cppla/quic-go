package compare

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	fork "github.com/apernet/quic-go"
	forkh3 "github.com/apernet/quic-go/http3"
	official "github.com/quic-go/quic-go"
	h3 "github.com/quic-go/quic-go/http3"
)

// Both clients use the same certificate, ALPN, QUIC version, payloads and
// server. Matched also fixes the flow-control limits and packet size.
func credentials(alpn string) (client, server *tls.Config) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	return &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{alpn}},
		&tls.Config{Certificates: fixture.TLS.Certificates, NextProtos: []string{alpn}, SessionTicketsDisabled: true}
}

type dataStream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}
type requestStream interface {
	dataStream
	SendRequestHeader(*http.Request) error
	ReadResponse() (*http.Response, error)
}
type session struct {
	open  func(context.Context) (dataStream, error)
	close func() error
	http  func() (http.RoundTripper, func(context.Context) (requestStream, error))
}

type implementation string

const (
	current   implementation = "Fork"
	reference implementation = "Official"
)

var implementations = []implementation{current, reference}

func officialConfig(matched bool) *official.Config {
	cfg := &official.Config{Versions: []official.Version{official.Version1}}
	if matched {
		cfg.InitialStreamReceiveWindow, cfg.InitialConnectionReceiveWindow = 512<<10, 768<<10
		cfg.MaxStreamReceiveWindow, cfg.MaxConnectionReceiveWindow = 6<<20, 15<<20
		cfg.InitialPacketSize, cfg.DisablePathMTUDiscovery = 1280, true
	}
	return cfg
}

func forkConfig(matched bool) *fork.Config {
	cfg := officialConfig(matched)
	return &fork.Config{Versions: []fork.Version{fork.Version1},
		InitialStreamReceiveWindow: cfg.InitialStreamReceiveWindow, InitialConnectionReceiveWindow: cfg.InitialConnectionReceiveWindow,
		MaxStreamReceiveWindow: cfg.MaxStreamReceiveWindow, MaxConnectionReceiveWindow: cfg.MaxConnectionReceiveWindow,
		InitialPacketSize: cfg.InitialPacketSize, DisablePathMTUDiscovery: cfg.DisablePathMTUDiscovery}
}

func (impl implementation) dial(ctx context.Context, pc net.PacketConn, addr net.Addr, tlsConf *tls.Config, matched bool) (session, error) {
	var closeCode uint64
	if tlsConf.NextProtos[0] == h3.NextProtoH3 {
		closeCode = uint64(h3.ErrCodeNoError)
	}
	if impl == current {
		var c *fork.Conn
		var err error
		cfg := forkConfig(matched)
		if pc == nil {
			c, err = fork.DialAddr(ctx, addr.String(), tlsConf, cfg)
		} else {
			c, err = fork.Dial(ctx, pc, addr, tlsConf, cfg)
		}
		if err != nil {
			return session{}, err
		}
		return session{
			open:  func(ctx context.Context) (dataStream, error) { return c.OpenStreamSync(ctx) },
			close: func() error { return c.CloseWithError(fork.ApplicationErrorCode(closeCode), "") },
			http: func() (http.RoundTripper, func(context.Context) (requestStream, error)) {
				client := (&forkh3.Transport{DisableCompression: true}).NewClientConn(c)
				return client, func(ctx context.Context) (requestStream, error) { return client.OpenRequestStream(ctx) }
			},
		}, nil
	}
	var c *official.Conn
	var err error
	cfg := officialConfig(matched)
	if pc == nil {
		c, err = official.DialAddr(ctx, addr.String(), tlsConf, cfg)
	} else {
		c, err = official.Dial(ctx, pc, addr, tlsConf, cfg)
	}
	if err != nil {
		return session{}, err
	}
	return session{
		open:  func(ctx context.Context) (dataStream, error) { return c.OpenStreamSync(ctx) },
		close: func() error { return c.CloseWithError(official.ApplicationErrorCode(closeCode), "") },
		http: func() (http.RoundTripper, func(context.Context) (requestStream, error)) {
			client := (&h3.Transport{DisableCompression: true}).NewClientConn(c)
			return client, func(ctx context.Context) (requestStream, error) { return client.OpenRequestStream(ctx) }
		},
	}, nil
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func writeFull(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

func expectEOF(r io.Reader) error {
	var b [1]byte
	if n, err := r.Read(b[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("expected EOF, got %d, %v", n, err)
	}
	return nil
}

func serveConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.ProtoMajor != 3 {
		w.WriteHeader(400)
		return
	}
	w.WriteHeader(200)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	if _, err := io.Copy(w, r.Body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func httpPair(t testing.TB, ctx context.Context, client, server implementation) session {
	ct, st := credentials(h3.NextProtoH3)
	var addr net.Addr
	var accept func() (func() error, error)
	if server == reference {
		ln, err := official.ListenAddr("127.0.0.1:0", st, officialConfig(true))
		check(t, err)
		t.Cleanup(func() { ln.Close() })
		addr = ln.Addr()
		accept = func() (func() error, error) {
			c, err := ln.Accept(ctx)
			if err != nil {
				return nil, err
			}
			s := &h3.Server{Handler: http.HandlerFunc(serveConnect)}
			t.Cleanup(func() { c.CloseWithError(0, ""); s.Close() })
			return func() error { return s.ServeQUICConn(c) }, nil
		}
	} else {
		ln, err := fork.ListenAddr("127.0.0.1:0", st, forkConfig(true))
		check(t, err)
		t.Cleanup(func() { ln.Close() })
		addr = ln.Addr()
		accept = func() (func() error, error) {
			c, err := ln.Accept(ctx)
			if err != nil {
				return nil, err
			}
			s := &forkh3.Server{Handler: http.HandlerFunc(serveConnect)}
			t.Cleanup(func() { c.CloseWithError(0, ""); s.Close() })
			return func() error { return s.ServeQUICConn(c) }, nil
		}
	}
	c, err := client.dial(ctx, nil, addr, ct, true)
	check(t, err)
	serve, err := accept()
	check(t, err)
	done := make(chan error, 1)
	go func() { done <- serve() }()
	t.Cleanup(func() {
		c.close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Logf("server shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("HTTP/3 server did not terminate")
		}
	})
	return c
}
