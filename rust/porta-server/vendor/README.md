# Vendored Rust dependencies

Porta carries focused patches that are not available from the locked upstream
releases:

- `h3` is based on hyperium/h3 commit
  `1f3d5295833ad454343f25d55633fb6bee1027b2`. Porta creates request-completion
  bookkeeping before header resolution and exposes whether the peer SETTINGS
  frame has arrived, preventing reset leaks and distinguishing capsule-only
  peers from delayed Datagram settings. `client::Builder::control_layout`
  opens the control stream with exactly the given SETTINGS, an optional
  Chromium-style reserved setting, a reserved frame in Chromium's or
  Firefox's style, and the QPACK streams opened or not, and a request
  carrying `ext::AuthorityBeforeScheme` sends `:authority` before `:scheme`.
- `hyper` is based on crates.io release `1.11.1`. Porta keeps the HTTP/2
  upgraded send task alive until graceful shutdown is acknowledged, while an
  abandoned or cancelled flow-control-blocked upgrade resets its stream
  immediately.
- `rustls` is based on crates.io release `0.23.46`. `ClientConfig` gains
  `client_hello_customizer`, a `client::ClientHelloCustomizer` that may
  rewrite the cipher suites and encoded extensions of each ClientHello
  before it enters the transcript, and start extra key exchanges that rustls
  completes if the server picks their group. `pre_shared_key` stays last,
  with its binders computed over the customized encoding.
- `quinn-proto` is based on crates.io release `0.11.19`.
  `TransportConfig::handshake_shape` takes a `HandshakeShape` that can add
  transport parameters, write them in ascending order or shuffled with or
  without the reserved parameter, leave out `min_ack_delay`, advertise an
  exact `max_datagram_frame_size`, `max_ack_delay` and
  `active_connection_id_limit`, number a client's Initial packets from a
  chosen value with fixed number lengths, lay out Initial CRYPTO data with
  Chrome's chaos protection or Firefox's SNI slicing, pad Initial datagrams
  with zeros after their packets, send one Initial probe per timeout
  after a skipped packet number, and advertise another `max_idle_timeout`
  than the one the connection keeps. `TransportConfig::remote_stream_receive_window`
  gives streams the peer opens their own window. Connection ID storage grows
  from five to eight, while five stays the default advertised limit.
- `h2` is based on crates.io release `0.4.20`. A request carrying an
  `ext::HeadersLayout` extension sends its pseudo-headers in the given order,
  an RFC 7540 priority block, and optionally a WINDOW_UPDATE growing its
  stream window right after its HEADERS frame; `client::Builder::initial_stream_id`
  is available without the `unstable` feature.

The additions are opt-in, so the gateway's behavior is unchanged: the larger
connection ID storage only matters to a peer advertising more than five, and
h2 can send a stream WINDOW_UPDATE before the response's headers only after a
layout grew the window. The client uses them for its browser-like handshakes
(`porta-client/src/fingerprint`). Each
directory retains its upstream license and source metadata. The root
`Cargo.toml` selects these copies with Cargo patch entries, so a Dependabot
update of `rustls`, `quinn-proto` or `h2` changes nothing until the patch is
carried onto a fresh copy of the new release.

Android's native build inputs include the vendored sources so a patch
invalidates cached JNI artifacts.

An earlier copy of `quinn-proto` 0.11.17 carried the datagram eviction
accounting fix of [quinn-rs/quinn#2806](https://github.com/quinn-rs/quinn/pull/2806),
which double-subtracted evicted payload bytes and panicked connections under
sustained queue pressure. Releases from 0.11.19 include it. The client
integration test `quic_datagrams` still saturates both directions of a real
loopback QUIC connection, verifies that the newest datagrams survive, and
checks that traffic continues after the queue drains, so a regression in a
later release fails CI.
