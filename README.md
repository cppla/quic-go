# cppla/quic-go

[cppla](https://github.com/cppla) independently maintains this Go implementation
of QUIC and HTTP/3 on `main`. It supports [cppla/utls](https://github.com/cppla/utls),
shared HTTP/3 connections, and flow control for long-lived streams.

## Using this library

Build with Go 1.27.5 or later. Keep imports under `github.com/apernet/quic-go`
and `github.com/refraction-networking/utls`. Go applies the main module's
replacement directives, so include both replacements in your application's
`go.mod` and commit the resulting `go.sum`.

| Module | Replacement |
| --- | --- |
| `github.com/apernet/quic-go` | `github.com/cppla/quic-go` at a published commit's Go pseudo-version |
| `github.com/refraction-networking/utls` | `github.com/cppla/utls` at the version in this revision's [go.mod](go.mod) |

When multiple requests share a dial, canceling one leaves the others running.
A retired HTTP/3 connection can finish active requests and uploads. Applications
can opt into a single connection window increase with
`Config.ReserveConnectionWindowIncrease()` before dialing or listening.

The QUIC adapter calls uTLS through a Go module. The implementation and
session APIs still live in the separate `cppla/utls` repository, which Moto
and AutoCAR also use for HTTP/2. Builds with both published pins need no
local uTLS checkout. Keep the uTLS pin identical in the main module and the
nested test modules when updating it.

## Changes from the v0.67.0 port

The transport and HTTP/3 code now incorporate changes from
[quic-go v0.67.0](https://github.com/quic-go/quic-go/tree/a5535ff8c5dc8ebbd030f62134720f7cbab85353).
This is a selective source port. The module path, history and fork-specific
APIs remain independent of the upstream tag.

- NewReno is the default. `Config.CongestionControl` can select experimental
  Prague on ECN-capable sockets. `Conn.SetCongestionControl` still accepts a
  custom controller. Reinstall it after migration if needed, using the current
  `Conn.InitialPacketSize()`. The initial size tracks the automatic 1200-byte
  fallback and path changes.
- QUIC v1 and v2 carry version information (RFC 9368). The transport includes
  upstream ACK handling, ECN feedback, stream priority, flow-controlled writes,
  partial resets and per-path loss recovery. The fork retains its receive gap
  tree, early credit return and optional one-time connection window reserve.
- Equal-priority incremental streams keep their rotation across connection
  window updates. Opening a queued stream respects existing grants.
  Re-probing a transport after closing its previous path updates the
  receiver used to route path responses.
- HTTP/3 handles informational responses, CONNECT tunnels, trailers, header
  deadlines and GOAWAY retries alongside the fork's shared dial cancellation,
  stream handoff and partial-write handling. The [comparison suite](benchmarks/compare/)
  exercises both client APIs and uses a separate official server process
  for timed workloads.

### Upgrading callers

- The default initial stream and connection receive windows here are 2 MiB
  and 3 MiB. Set explicit limits when comparing deployments.
- When `RequireStreamCreditRelease` is enabled, call `ReleaseStreamCredit`
  for each accepted stream, including streams taken by `Server.StreamDispatcher`.
  The peer regains a slot after completion **and** release. HTTP/3 releases
  the streams it processes itself, including rejected requests.
- `HTTPStreamer.HTTPStream` still flushes response headers by default. With
  `Server.ManualHTTPStreamFlush`, flush explicitly using
  `http.NewResponseController(w).Flush()` and check the result before sending
  tunnel data. Successful CONNECT responses omit `Content-Length`. A clean
  response FIN can leave a request upload open. On a peer close with
  H3_NO_ERROR or code zero, a CONNECT reader can finish consuming DATA if
  QUIC already received every byte through FIN. Missing data, resets and
  other connection errors still fail. The raw QUIC API keeps its usual
  shutdown behavior unless a caller opts in with `Stream.ReadWithGracefulClose`.
- qlog now uses the upstream `quic-16` and `http3-16` event schemas. Update
  filters such as `transport:packet_sent` to `quic:packet_sent`. Check the
  new loss-timer events, tuple fields and numeric HTTP/3 settings if you
  consume typed events. The `qlogwriter.Trace` interface requires only
  `AddProducer`. To inspect schema support, use the optional
  `interface{ SupportsSchemas(string) bool }` on the concrete trace.
  `qlog.DefaultConnectionTracer` includes registered HTTP/3 events. The older
  tracer helpers and four-argument `NewConnectionFileSeq` remain callable.
  Extra schemas apply only to the trace that requests them.

## Source history and implementation notes

This project retains the history and MIT license of its starting point,
`HyNetworks/quic-go@a10df75c260cee8161f3261d63a37bd125a6bb2a` on
`v0.63.0-mod-rename`, published as
`github.com/apernet/quic-go v0.63.1-0.20261004180939-a10df75c260c`.
That history includes [quic-go v0.63.0](https://github.com/quic-go/quic-go/tree/v0.63.0).

<details>
<summary>Transport changes, HTTP/3 behavior and TLS session handling</summary>

- Cap the server's automatic starting packet size at the client's first
  Initial datagram length. This lets the handshake finish on smaller paths
  before MTU discovery begins. Explicit sizes and fixed profiles take
  precedence, including configs selected by GetConfigForClient.
- Let the maintained uTLS transport-parameter setter update the active
  ClientHello directly. The root, FIPS and vendor modules use the same
  `cppla/utls` revision. Handshake tests read the emitted bytes, including
  empty parameters, repeated setters and non-minimal varint encodings.
- HTTP/3 owns shared dials. Canceling a request preserves a dial while other
  waiters remain. The last waiter cancels pending setup. A later request can
  reuse a successful late connection. Failed dials evict themselves, late
  failures only evict their own client, and idle cleanup preserves active
  response streams. A retired connection drains the remaining uploads and
  response bodies before closing. The final acknowledgment wait is bounded
  by the configured idle timeout. Explicit Transport.Close interrupts it.
- Canceling a blocked upload closes its body. Requests waiting for SETTINGS
  also observe cancellation. Each retry owns its own body. A partially
  written DATA frame aborts the send side for both requests and responses.
  A deadline before the first frame byte still permits a retry. See
  [partial write tests](http3/stream_partial_write_test.go).
- Reject new DATAGRAM sends after the connection closes, including after a
  blocked sender wakes up. Connection shutdown also wakes an HTTP/3
  datagram reader even when it never reads stream data. Sending a local
  FIN alone still permits reception. See [queue tests](datagram_queue_test.go)
  and [HTTP/3 connection tests](http3/conn_test.go).
- Split queued TryWriteAll data by copying the prefix for each packet.
  Pending reliable resets respect stream and connection credit. A blocked
  scheduler head yields to streams with already reserved data or a FIN.
  Abandoning a reliable receive prefix returns its unread credit and wakes
  the connection when a window update is due. CancelRead releases the
  current receive buffer and queued frames even if the send side stays
  open. See [receive stream tests](receive_stream_test.go).
- A successful empty UDP batch is retried up to the no-progress limit.
  A zero-length UDP datagram still counts as a received message.
- Serialize complete HTTP/3 DATA frames across concurrent writers. A
  competing TryWriteAll returns ErrWouldBlock without queueing any bytes.
- Read HTTP/3 frame headers in exact-width chunks. Streaming bodies start
  with 8 KiB buffers and switch to 32 KiB after 128 KiB. Known large bodies
  start at 32 KiB. Both buffers are cleared before reuse.
- Advance a single in-order receive gap in place. Serialize simultaneous
  stream operations without allocating a channel per direction for this
  purpose. A UDP batch retry refills from the socket after a temporary error.
  Retain custom socket methods and Linux batch reads.
- Return pending connection credit at the receive limit even if the
  usual update threshold is not met. When the available credit falls to
  a quarter of the window or less, a batch of at least 64 KiB can be
  returned early if it would at least double the remaining credit.
- Call `Config.ReserveConnectionWindowIncrease()` before dialing or
  listening to hold the difference between the initial and maximum
  connection windows for one growth attempt. This opts out of normal
  connection window auto-tuning. The attempt requires full exhaustion
  with no read credit to return and honors `AllowConnectionWindowIncrease`.
  The peer's DATA_BLOCKED signal alone cannot trigger it.
- Add opt-in `Config.ChromeParrotSessionCache`, a caller-owned uTLS-native
  session cache. A nil cache or `TLSConfig.SessionTicketsDisabled` retains
  full handshakes. No standard-library session state is converted or shared.
- Handle native session-store/resume events inside the TLS adapter, retain
  the opaque native state, clear its early-data permission before advancing
  the handshake, and propagate failures through QUIC error events.
- Add a real PSK extension at the end of the custom ClientHello only when a
  valid session is available. The empty-cache cold profile is preserved.
- Reject unexpected early secrets/data and unsupported real-ECH plus custom
  resumption. Translate native TLS alerts without losing the original error.
- Preserve the CRYPTO stream offset after the first ClientHello sends its tail
  before its middle, so a HelloRetryRequest's second ClientHello cannot overlap
  old bytes. Keep the in-flight tail immutable when a later flight is queued.
  This repairs stream bookkeeping without changing the cold packet layout.
- Keep upstream certificate verification and callback restrictions. Do not
  weaken trust roots, hostname verification or TLS version requirements.
- Synchronize active send-connection replacement during client path migration
  with exported address accessors, remote-address updates and ConnectionState.
  This repairs unsafe publication of the new path without caching stale
  addresses, disabling migration or changing handshake profiles. Regression
  tests cover gated publication and concurrent metadata access on real paths.
- Backport the upstream send-queue wake-up and blocked-write reset fixes
  ([#6223](https://github.com/quic-go/quic-go/pull/6223),
  [#6157](https://github.com/quic-go/quic-go/pull/6157)), and ignore
  Content-Length for tunnel framing on successful HTTP/3 CONNECT
  ([#6238](https://github.com/quic-go/quic-go/pull/6238)).
- Count lost packets and bytes in the ACK handler, independently of the
  congestion controller. ECN congestion marks are excluded
  ([#6169](https://github.com/quic-go/quic-go/pull/6169)). Reordered ACKs
  and ACKs covering only previously lost packets can correct both totals
  while the loss is still in the bounded application-data history
  ([#5895](https://github.com/quic-go/quic-go/pull/5895),
  [#5900](https://github.com/quic-go/quic-go/pull/5900)).

The native cache is opt-in. The standard
`tls.Config.ClientSessionCache` is not translated. Callers should allocate a
bounded cache per configured client/security context and never reuse one across
different verification policies. Concurrent use requires a concurrency-safe
cache, such as `utls.NewLRUClientSessionCache`. A cloned QUIC config shares its
cache intentionally. Servers and non-Chrome connections ignore this field.
Applications must still authenticate a new physical connection. TLS resumption
does not authorize replaying application credentials or using QUIC 0-RTT.

The existing dynamic `GetClientCertificate` adapter converts public request
fields but cannot preserve the standard library's unexported callback context.
It is not a promise of full standard-library callback equivalence. Applications
that need that callback context should use the non-Chrome TLS path.

Session resumption changes the warm handshake. Applications with fixed
profiles should version this choice explicitly. The tests verify protocol
behavior and make no claims about matching a particular browser.

</details>

## Testing and maintenance

Run `go mod verify`, `go mod tidy -diff`, `go build ./...`, and the unit and
race suites. Check both QUIC versions in `integrationtests/self` and the
separate modules in `integrationtests/fips`, `integrationtests/gomodvendor`, and
[`benchmarks/compare`](benchmarks/compare/README.md).
Check handshake, cancellation, shutdown and flow control in consumers too.

Review changes against the original quic-go and uTLS source revisions.
Advisories can be filed under the original module paths. The root and
integration modules select klauspost/compress v1.20.2 for GO-2026-6865.
The minimum Go version includes fixes for GO-2026-6809 and GO-2026-6859.

## Protocol support

quic-go is an implementation of the QUIC protocol ([RFC 9000](https://datatracker.ietf.org/doc/html/rfc9000), [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001), [RFC 9002](https://datatracker.ietf.org/doc/html/rfc9002)) in Go.

Other QUIC specifications:

* Unreliable Datagram Extension ([RFC 9221](https://datatracker.ietf.org/doc/html/rfc9221))
* Datagram Packetization Layer Path MTU Discovery (DPLPMTUD, [RFC 8899](https://datatracker.ietf.org/doc/html/rfc8899))
* QUIC Version 2 ([RFC 9369](https://datatracker.ietf.org/doc/html/rfc9369))
* QUIC Event Logging using qlog ([draft-ietf-quic-qlog-main-schema](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/) and [draft-ietf-quic-qlog-quic-events](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-quic-events/))
* QUIC Stream Resets with Partial Delivery ([draft-ietf-quic-reliable-stream-reset-07](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-07) and [draft-ietf-quic-reliable-stream-reset-09](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-09))

quic-go also supports HTTP/3 ([RFC 9114](https://datatracker.ietf.org/doc/html/rfc9114)).

Other HTTP/3 specifications:

* QPACK: Field Compression for HTTP/3 ([RFC 9204](https://datatracker.ietf.org/doc/html/rfc9204))
* Extensible Prioritization Scheme for HTTP ([RFC 9218](https://datatracker.ietf.org/doc/html/rfc9218))
* HTTP Datagrams and the Capsule Protocol ([RFC 9297](https://datatracker.ietf.org/doc/html/rfc9297))

Related projects:

* [webtransport-go](https://github.com/quic-go/webtransport-go) implements WebTransport over HTTP/3 ([draft-ietf-webtrans-http3](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/)).
* [masque-go](https://github.com/quic-go/masque-go) implements CONNECT-UDP ([RFC 9298](https://datatracker.ietf.org/doc/html/rfc9298)).
* [connect-ip-go](https://github.com/quic-go/connect-ip-go) implements CONNECT-IP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)).

General documentation for the original library is available on [quic-go.net](https://quic-go.net/docs/).

## FIPS 140-3

See [FIPS140.md](FIPS140.md) for the original library's guidance on QUIC
code paths that use Go standard library cryptography.

<details>
<summary>Projects using the original quic-go library</summary>

| Project                                                   | Description                                                                                                                                                       | Stars                                                                                               |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| [AdGuardHome](https://github.com/AdguardTeam/AdGuardHome) | Free and open source, powerful network-wide ads & trackers blocking DNS server.                                                                                   | ![GitHub Repo stars](https://img.shields.io/github/stars/AdguardTeam/AdGuardHome?style=flat-square) |
| [algernon](https://github.com/xyproto/algernon)           | Small self-contained pure-Go web server with Lua, Markdown, HTTP/2, QUIC, Redis and PostgreSQL support                                                            | ![GitHub Repo stars](https://img.shields.io/github/stars/xyproto/algernon?style=flat-square)        |
| [caddy](https://github.com/caddyserver/caddy/)            | Fast, multi-platform web server with automatic HTTPS                                                                                                              | ![GitHub Repo stars](https://img.shields.io/github/stars/caddyserver/caddy?style=flat-square)       |
| [cloudflared](https://github.com/cloudflare/cloudflared)  | A tunneling daemon that proxies traffic from the Cloudflare network to your origins                                                                               | ![GitHub Repo stars](https://img.shields.io/github/stars/cloudflare/cloudflared?style=flat-square)  |
| [frp](https://github.com/fatedier/frp)                    | A fast reverse proxy to help you expose a local server behind a NAT or firewall to the internet                                                                   | ![GitHub Repo stars](https://img.shields.io/github/stars/fatedier/frp?style=flat-square)            |
| [go-libp2p](https://github.com/libp2p/go-libp2p)          | libp2p implementation in Go, powering [Kubo](https://github.com/ipfs/kubo) (IPFS) and [Lotus](https://github.com/filecoin-project/lotus) (Filecoin), among others | ![GitHub Repo stars](https://img.shields.io/github/stars/libp2p/go-libp2p?style=flat-square)     |
| [gost](https://github.com/go-gost/gost)                   | A simple security tunnel written in Go                                                                                                                        | ![GitHub Repo stars](https://img.shields.io/github/stars/go-gost/gost?style=flat-square)            |
| [Hysteria](https://github.com/apernet/hysteria)           | A powerful, lightning fast and censorship resistant proxy                                                                                                         | ![GitHub Repo stars](https://img.shields.io/github/stars/apernet/hysteria?style=flat-square)        |
| [Mercure](https://github.com/dunglas/mercure)             | An open, easy, fast, reliable and battery-efficient solution for real-time communications                                                                         | ![GitHub Repo stars](https://img.shields.io/github/stars/dunglas/mercure?style=flat-square)         |
| [nodepass](https://github.com/NodePassProject/nodepass) | A secure, efficient TCP/UDP tunneling solution that delivers fast, reliable access across network restrictions using pre-established TCP/QUIC/WebSocket or HTTP/2 connections. | ![GitHub Repo stars](https://img.shields.io/github/stars/NodePassProject/nodepass?style=flat-square)  |
| [OONI Probe](https://github.com/ooni/probe-cli)           | Next generation OONI Probe. Library and CLI tool.                                                                                                                 | ![GitHub Repo stars](https://img.shields.io/github/stars/ooni/probe-cli?style=flat-square)          |
| [reverst](https://github.com/flipt-io/reverst)            | Reverse Tunnels in Go over HTTP/3 and QUIC                                                                                                                        | ![GitHub Repo stars](https://img.shields.io/github/stars/flipt-io/reverst?style=flat-square) |
| [RoadRunner](https://github.com/roadrunner-server/roadrunner) | High-performance PHP application server, process manager written in Go and powered with plugins | ![GitHub Repo stars](https://img.shields.io/github/stars/roadrunner-server/roadrunner?style=flat-square) |
| [syncthing](https://github.com/syncthing/syncthing/)      | Open Source Continuous File Synchronization                                                                                                                       | ![GitHub Repo stars](https://img.shields.io/github/stars/syncthing/syncthing?style=flat-square)     |
| [traefik](https://github.com/traefik/traefik)             | The Cloud Native Application Proxy                                                                                                                                | ![GitHub Repo stars](https://img.shields.io/github/stars/traefik/traefik?style=flat-square)         |
| [v2ray-core](https://github.com/v2fly/v2ray-core)         | A platform for building proxies to bypass network restrictions                                                                                                    | ![GitHub Repo stars](https://img.shields.io/github/stars/v2fly/v2ray-core?style=flat-square)        |
| [YoMo](https://github.com/yomorun/yomo)                   | Streaming Serverless Framework for Geo-distributed System                                                                                                         | ![GitHub Repo stars](https://img.shields.io/github/stars/yomorun/yomo?style=flat-square)            |

</details>

## Contact and license

Use [cppla/quic-go issues](https://github.com/cppla/quic-go/issues) for bug
reports and questions. Report sensitive issues privately to the maintainer.
[SECURITY.md](SECURITY.md) contains reporting information for the source project.

The code retains its [MIT license](LICENSE). The original logo and brand assets
are covered separately by [assets/LICENSE.md](assets/LICENSE.md).
