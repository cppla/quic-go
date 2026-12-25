package qlog

import (
	"context"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"
)

// DefaultConnectionTracer writes QUIC and HTTP/3 events to QLOGDIR.
//
// Deprecated: use [qlog.DefaultConnectionTracer]. Importing this package
// automatically registers the HTTP/3 schema.
func DefaultConnectionTracer(ctx context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
	return qlog.DefaultConnectionTracer(ctx, isClient, connID)
}
