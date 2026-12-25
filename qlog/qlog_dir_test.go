package qlog

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/qlogwriter"
	"github.com/stretchr/testify/require"
)

func TestQLOGDIRSet(t *testing.T) {
	tmpDir := t.TempDir()

	connID, _ := protocol.GenerateConnectionIDForInitial()
	qlogDir := filepath.Join(tmpDir, "qlogs")
	t.Setenv("QLOGDIR", qlogDir)

	tracer := DefaultConnectionTracer(context.Background(), true, connID)
	testQLOGDIRSet(t, qlogDir, tracer, []string{EventSchema})
}

func testQLOGDIRSet(t *testing.T, qlogDir string, tracer qlogwriter.Trace, expectedEventSchemas []string) {
	require.NotNil(t, tracer)

	// adding and closing a producer makes the tracer close the file
	recorder := tracer.AddProducer()
	recorder.Close()

	require.DirExists(t, qlogDir)

	entries, err := os.ReadDir(qlogDir)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	data, err := os.ReadFile(filepath.Join(qlogDir, entries[0].Name()))
	require.NoError(t, err)

	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.Split(string(data), "\n")[0])[1:], &obj))
	require.Contains(t, obj, "trace")
	require.IsType(t, obj["trace"], map[string]any{})
	require.Contains(t, obj["trace"], "event_schemas")
	var eventSchemas []string
	for _, v := range obj["trace"].(map[string]any)["event_schemas"].([]any) {
		eventSchemas = append(eventSchemas, v.(string))
	}
	require.Equal(t, eventSchemas, expectedEventSchemas)
}

func TestQLOGDIRNotSet(t *testing.T) {
	connID, _ := protocol.GenerateConnectionIDForInitial()
	t.Setenv("QLOGDIR", "")

	tracer := DefaultConnectionTracer(context.Background(), true, connID)
	require.Nil(t, tracer)
}

func TestQLOGDIRAdditionalSchemas(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("QLOGDIR", dir)
	connID := protocol.ParseConnectionID([]byte{1, 2, 3})
	const custom = "urn:ietf:params:qlog:events:custom"
	schemas := []string{EventSchema, custom, custom}
	tr := DefaultConnectionTracerWithSchemas(t.Context(), true, connID, schemas)
	require.NotNil(t, tr)
	schemas[1] = "changed"
	file := tr.(*qlogwriter.FileSeq)
	require.True(t, file.SupportsSchemas(custom))
	require.False(t, file.SupportsSchemas("changed"))
	testQLOGDIRSet(t, dir, tr, []string{EventSchema, custom})

	// Extra schemas only apply to the trace that requested them.
	dir = t.TempDir()
	t.Setenv("QLOGDIR", dir)
	tr = DefaultConnectionTracer(t.Context(), false, connID)
	require.NotNil(t, tr)
	require.False(t, tr.(*qlogwriter.FileSeq).SupportsSchemas(custom))
	testQLOGDIRSet(t, dir, tr, []string{EventSchema})
}
