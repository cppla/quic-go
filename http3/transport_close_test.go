package http3

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/stretchr/testify/require"
)

func TestTransportDialCleanupCanCloseIdle(t *testing.T) {
	for _, cause := range []string{"transport close", "last waiter canceled"} {
		t.Run(cause, func(t *testing.T) {
			var tr Transport
			started := make(chan struct{})
			callback := make(chan bool, 1)
			tr.Dial = func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
				close(started)
				<-ctx.Done()
				// Run the nested call on a separate goroutine so a regression
				// can unwind the cycle and finish the test.
				done := make(chan struct{})
				go func() {
					tr.CloseIdleConnections()
					close(done)
				}()
				select {
				case <-done:
					callback <- true
				case <-time.After(scaleDuration(time.Second)):
					callback <- false
				}
				return nil, ctx.Err()
			}
			defer tr.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil)
			result := make(chan error, 1)
			go func() {
				_, err := tr.RoundTrip(req)
				result <- err
			}()
			<-started
			if cause == "transport close" {
				require.NoError(t, tr.Close())
			} else {
				cancel()
			}
			require.ErrorIs(t, <-result, context.Canceled)
			require.True(t, <-callback, "CloseIdleConnections blocked waiting for its calling Dial")
		})
	}
}

func TestTransportCloseWaitsForDetachedDial(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	tr := &Transport{
		Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
			close(started)
			<-ctx.Done()
			<-release
			return nil, ctx.Err()
		},
	}
	defer tr.Close()
	defer resume()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil)
	result := make(chan error, 1)
	go func() {
		_, err := tr.RoundTrip(req)
		result <- err
	}()
	<-started
	cancel()
	require.ErrorIs(t, <-result, context.Canceled)
	idleDone := make(chan struct{})
	go func() {
		tr.CloseIdleConnections()
		close(idleDone)
	}()
	select {
	case <-idleDone:
	case <-time.After(scaleDuration(time.Second)):
		t.Fatal("CloseIdleConnections waited for an abandoned dial")
	}
	const closers = 4
	done := make(chan error, closers)
	for range closers {
		go func() { done <- tr.Close() }()
	}
	require.Eventually(t, func() bool {
		if !tr.mutex.TryLock() {
			return false
		}
		defer tr.mutex.Unlock()
		return tr.closed
	}, scaleDuration(time.Second), time.Millisecond)
	_, err := tr.RoundTripOpt(req.WithContext(t.Context()), RoundTripOpt{OnlyCachedConn: true})
	require.ErrorIs(t, err, ErrTransportClosed)
	select {
	case err := <-done:
		t.Fatalf("Close returned before the detached dial completed: %v", err)
	default:
	}
	resume()
	for range closers {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(scaleDuration(time.Second)):
			t.Fatal("Close failed to finish after the detached dial completed")
		}
	}
}

func TestTransportConcurrentCloseOwnedUDP(t *testing.T) {
	var tr Transport
	defer tr.Close()
	req := httptest.NewRequest(http.MethodGet, "https://localhost/", nil)
	_, err := tr.RoundTripOpt(req, RoundTripOpt{OnlyCachedConn: true})
	require.ErrorIs(t, err, ErrNoCachedConn)
	require.NotNil(t, tr.transport)
	udp := tr.transport.Conn
	require.NoError(t, udp.SetDeadline(time.Time{}))

	const closers = 8
	start := make(chan struct{})
	done := make(chan error, closers)
	for range closers {
		go func() {
			<-start
			done <- tr.Close()
		}()
	}
	close(start)
	for range closers {
		require.NoError(t, <-done)
		require.ErrorIs(t, udp.SetDeadline(time.Time{}), net.ErrClosed)
	}
	require.Nil(t, tr.transport)
	_, err = tr.RoundTrip(req)
	require.ErrorIs(t, err, ErrTransportClosed)
}
