package self_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"github.com/stretchr/testify/require"
)

func BenchmarkHandshake(b *testing.B) {
	benchmarkHandshake(b, tlsConfig, tlsClientConfig, nil)
}

func BenchmarkChromeParrotHandshake(b *testing.B) {
	server, client := chromeCompatibleTLSConfigs(b)
	benchmarkHandshake(b, server, client, &quic.Config{ChromeParrot: true})
}

func benchmarkHandshake(b *testing.B, serverTLS, clientTLS *tls.Config, clientConfig *quic.Config) {
	b.ReportAllocs()

	ln, err := quic.Listen(newUDPConnLocalhost(b), serverTLS, nil)
	require.NoError(b, err)
	defer ln.Close()

	connChan := make(chan *quic.Conn, 1)
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			connChan <- conn
		}
	}()

	tr := &quic.Transport{Conn: newUDPConnLocalhost(b)}
	defer tr.Close()

	for b.Loop() {
		c, err := tr.Dial(context.Background(), ln.Addr(), clientTLS, clientConfig)
		if err != nil {
			b.Fatalf("error dialing: %v", err)
		}
		serverConn := <-connChan
		serverConn.CloseWithError(0, "")
		c.CloseWithError(0, "")
	}
}

// BenchmarkHTTP3Connect measures one round trip on an established CONNECT
// stream. Every response is checked and handshake time is excluded.
func BenchmarkHTTP3Connect(b *testing.B) {
	for _, size := range []int{64, 4096, 32 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			serverTLS, clientTLS := chromeCompatibleTLSConfigs(b)
			ln, err := quic.ListenEarly(newUDPConnLocalhost(b), http3.ConfigureTLSConfig(serverTLS), nil)
			require.NoError(b, err)
			defer ln.Close()
			s := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				buf := make([]byte, size)
				for {
					if _, err := io.ReadFull(r.Body, buf); err != nil {
						return
					}
					if _, err := w.Write(buf); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				}
			})}
			go s.ServeListener(ln)
			defer s.Close()
			tr := &http3.Transport{TLSClientConfig: clientTLS, QUICConfig: &quic.Config{ChromeParrot: true}}
			defer tr.Close()
			reader, writer := io.Pipe()
			defer writer.Close()
			req, err := http.NewRequestWithContext(b.Context(), http.MethodConnect, "https://"+ln.Addr().String(), reader)
			require.NoError(b, err)
			resp, err := tr.RoundTrip(req)
			require.NoError(b, err)
			defer resp.Body.Close()
			require.Equal(b, http.StatusOK, resp.StatusCode)
			payload, got := GeneratePRData(size), make([]byte, size)
			b.ReportAllocs()
			for b.Loop() {
				payload[0]++
				if _, err := writer.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(resp.Body, got); err != nil || !bytes.Equal(got, payload) {
					b.Fatalf("incorrect CONNECT echo: %v", err)
				}
			}
		})
	}
}

func BenchmarkStreamChurn(b *testing.B) {
	b.ReportAllocs()

	ln, err := quic.Listen(newUDPConnLocalhost(b), tlsConfig, &quic.Config{MaxIncomingStreams: 1e10})
	require.NoError(b, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, newUDPConnLocalhost(b), ln.Addr(), tlsClientConfig, nil)
	require.NoError(b, err)
	defer conn.CloseWithError(0, "")

	serverConn, err := ln.Accept(context.Background())
	require.NoError(b, err)
	defer serverConn.CloseWithError(0, "")

	go func() {
		for {
			str, err := serverConn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			str.Close()
		}
	}()

	for b.Loop() {
		str, err := conn.OpenStreamSync(context.Background())
		if err != nil {
			b.Fatalf("error opening stream: %v", err)
		}
		if err := str.Close(); err != nil {
			b.Fatalf("error closing stream: %v", err)
		}
	}
}

func BenchmarkTransfer(b *testing.B) {
	b.Run(fmt.Sprintf("%d kb", len(PRData)/1024), func(b *testing.B) { benchmarkTransfer(b, PRData) })
	b.Run(fmt.Sprintf("%d kb", len(PRDataLong)/1024), func(b *testing.B) { benchmarkTransfer(b, PRDataLong) })
}

func benchmarkTransfer(b *testing.B, data []byte) {
	b.ReportAllocs()

	ln, err := quic.Listen(newUDPConnLocalhost(b), tlsConfig, nil)
	require.NoError(b, err)
	defer ln.Close()

	connChan := make(chan *quic.Conn, 1)
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			connChan <- conn
			str, err := conn.OpenUniStream()
			if err != nil {
				b.Logf("error opening stream: %v", err)
				return
			}
			if _, err := str.Write(data); err != nil {
				b.Logf("error writing data: %v", err)
				return
			}
			if err := str.Close(); err != nil {
				b.Logf("error closing stream: %v", err)
				return
			}
		}
	}()

	tr := &quic.Transport{Conn: newUDPConnLocalhost(b)}
	defer tr.Close()

	buf := make([]byte, len(data))

	for b.Loop() {
		c, err := tr.Dial(context.Background(), ln.Addr(), tlsClientConfig, nil)
		if err != nil {
			b.Fatalf("error dialing: %v", err)
		}

		str, err := c.AcceptUniStream(context.Background())
		if err != nil {
			b.Fatalf("error accepting stream: %v", err)
		}
		if _, err := io.ReadFull(str, buf); err != nil {
			b.Fatalf("error reading data: %v", err)
		}
		if _, err := str.Read([]byte{0}); err != io.EOF {
			b.Fatalf("error reading EOF: %v", err)
		}
		if !bytes.Equal(buf, data) {
			b.Fatalf("data mismatch: got %x, expected %x", buf, data)
		}

		serverConn := <-connChan
		serverConn.CloseWithError(0, "")
		c.CloseWithError(0, "")
	}
}
