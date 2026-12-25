package compare

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"

	fork "github.com/apernet/quic-go"
	forkh3 "github.com/apernet/quic-go/http3"
	official "github.com/quic-go/quic-go"
	h3 "github.com/quic-go/quic-go/http3"
)

type roundTripper interface {
	http.RoundTripper
	Close() error
}

func TestSharedDialLifecycle(t *testing.T) {
	for _, which := range []string{"Fork", "Official"} {
		t.Run(which, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := make(chan context.Context, 1)
				release := make(chan struct{})
				var count atomic.Int32
				abandoned := errors.New("first dial finished cleanup")
				fresh := errors.New("fresh dial selected")
				dial := func(ctx context.Context) error {
					if count.Add(1) > 1 {
						return fresh
					}
					started <- ctx
					<-release
					return abandoned
				}
				var tr roundTripper
				if which == "Fork" {
					tr = &forkh3.Transport{Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *fork.Config) (*fork.Conn, error) {
						return nil, dial(ctx)
					}}
				} else {
					tr = &h3.Transport{Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *official.Config) (*official.Conn, error) {
						return nil, dial(ctx)
					}}
				}
				defer tr.Close()
				request := func(ctx context.Context) <-chan error {
					rc := make(chan error, 1)
					go func() {
						_, err := tr.RoundTrip(httptest.NewRequestWithContext(ctx, http.MethodGet, "https://localhost/", nil))
						rc <- err
					}()
					return rc
				}
				a, cancelA := context.WithCancel(t.Context())
				b, cancelB := context.WithCancel(t.Context())
				defer cancelA()
				defer cancelB()
				first := request(a)
				dialCtx := <-started
				second := request(b)
				synctest.Wait()
				if count.Load() != 1 {
					t.Error("requests did not share the dial")
				}
				cancelA()
				if !errors.Is(<-first, context.Canceled) {
					t.Error("first request was not canceled")
				}
				synctest.Wait()
				if dialCtx.Err() != nil {
					t.Error("shared dial canceled while still in use")
				}
				cancelB()
				if !errors.Is(<-second, context.Canceled) {
					t.Error("second request was not canceled")
				}
				synctest.Wait()
				canceled := errors.Is(dialCtx.Err(), context.Canceled)
				next := request(t.Context())
				synctest.Wait()
				beforeRelease := count.Load()
				close(release)
				err := <-next
				wantFresh := which == "Fork"
				if !errors.Is(err, fresh) && !errors.Is(err, abandoned) {
					t.Fatal(err)
				}
				if canceled != wantFresh || beforeRelease != 1 || (count.Load() == 2) != wantFresh || errors.Is(err, fresh) != wantFresh {
					t.Fatalf("abandoned dial canceled=%t, dials before cleanup=%d, next result=%v", canceled, beforeRelease, err)
				}
			})
		})
	}
}
