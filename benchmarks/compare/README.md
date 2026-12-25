# Comparing the fork with upstream QUIC

Run from this directory using Go 1.27.5 or later and Python 3.9 or later.
This nested module keeps the benchmark's direct upstream import and local
replacement out of the library and the two applications.

```sh
GOWORK=off go test -mod=readonly -race -count=1 -v ./...
python3 run.py --previous --rounds 6 --procs 4 --benchtime 2s --out /tmp/quic-results
```

Choose a new output directory for each experiment. For a quick smoke test,
use `--rounds 1 --benchtime 5x`. Omit `--previous` for the two-client run.
The optional third client is the published fork at `713ba981dd54`. The
runner builds it with a temporary module file. Nothing in either application's
module graph changes. It stops on a failed check, a partial round or a changed
Go source digest. Preserve a failed run separately.

## What is timed

Each trial runs one client at a time against the same **official v0.67.0**
server implementation in a separate loopback process. This prevents the
official client from sharing a Go runtime and packet pools with its peer.
Each process inherits `GOMAXPROCS`. Both endpoints still share the machine's
CPU and kernel. Run on an idle host, without the race detector or parallel
builds. Six rounds cover all six orders when using three clients.

Both endpoints use QUIC v1, the same trusted loopback certificate, ALPN and
ordinary TLS with session tickets disabled. All cases except `Default1MiB`
use 512 KiB / 768 KiB initial and 6 MiB / 15 MiB maximum stream / connection
windows. They use 1280-byte packets with path MTU discovery off. The
default case leaves both the windows and path MTU behavior at their
respective defaults. No optional TLS profile or custom congestion controller
is enabled.

| Workload | Timed operation |
| --- | --- |
| `HandshakeClose` | Open a fresh UDP client, complete a handshake, receive confirmation of server accept through a pipe, close locally. |
| `Echo64` | Send 64 bytes and verify a 64-byte echo on a warm stream. |
| `Download1MiB` | Request and verify 1 MiB on a fresh stream of a warm connection. |
| `Download8x128KiB` | Run eight concurrent 128 KiB downloads on one connection, including goroutine scheduling. |
| `Default1MiB` | Repeat the single-stream download with default configuration. |
| `H3RoundTrip` | Start CONNECT with a live pipe, receive 200, send 32 KiB and verify the echo and FIN, as in Moto. |
| `H3RequestStream` | Use an explicit request stream for the same CONNECT exchange, as in AutoCAR. |

A warm-up operation precedes sampling. Each download checks the bytes and
EOF. CONNECT throughput counts both directions. Times include application
checks and scheduling. These results apply to loopback. A WAN link or a full proxy deployment
requires a separate measurement.

## Reading the output

- `environment.json` records the Go version, source digest and run settings.
  `functional.log` records the functional comparisons. Numbered logs and
  `timings.csv` retain each trial, including samples and order. The previous
  executable also calls its local client `Fork` in raw output. Use the file
  name or CSV label to identify it.
- `median.csv` contains medians across trials, including the medians of
  individual p50/p95/p99 estimates. Each trial has equal weight.
  Positive values in `time_vs_official_pct` mean longer operation time.
  MB/s is decimal. Allocations and Linux/macOS user + system CPU time
  come from the client process only. No timing threshold gates CI.
- `recovery.csv` and `recovery-median.csv` are separate simulated-link
  measurements. Both endpoints run inside Go's test clock with 5 ms each way.
  A 1 MiB upload runs clean, with a burst loss of three datagrams or with the
  reverse path muted for 100 ms. The 512-byte case measures a single tail
  loss against a clean control. Injection starts after handshake and warm-up.
  Each run checks the injected loss count, payload and FIN. Elapsed values are
  virtual microseconds, independent of loopback throughput.

## Functional controls

`TestMixedReceivers` fixes the official sender and varies only the receiver.
Two streams each receive 30 KiB in a 60 KiB connection window. The application
reads a 6,145-byte prefix from each and peeks at the rest. With both readers
paused, the fork returns accumulated credit for a third 4 KiB transfer.
The upstream receiver reaches the deadline. Consuming another 4 KiB makes
both succeed. This result applies to the specific flow-control boundary above.

`TestOneShotReserve` compares Moto's 15 MiB connection window with and
without a one-time 12 MiB increase. `TestSharedDialLifecycle` checks shared
cancellation and a subsequent request. `TestConnectInterop` checks live
CONNECT in both directions between the fork and the official library.
