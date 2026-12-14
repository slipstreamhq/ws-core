# `ws-core`

> [!WARNING]
> **NB: Beta software — use with caution.** This crate is in beta and under active development; public APIs and interfaces may change without further notice prior to `1.0`.

Pure-Rust, runtime-agnostic, sans-IO **RFC 6455 WebSocket** framing, reassembly, incremental fail-fast UTF-8 validation, and HTTP/1.1 upgrade handshake core (`#![forbid(unsafe_code)]`, zero async runtime, zero `http` or `serde` dependencies).

Powers [`glommio-http`](https://github.com/glommio/glommio-http) (Autobahn|Testsuite verified) and can be paired with any async or blocking transport (`glommio`, `tokio`, `std::net`, TLS, or custom I/O loops).

---

## Components

- **RFC 6455 wire framing (`frame`):**
  - `encode_ws_frame`, `encode_ws_message`, `decode_ws_frame` with pre-allocation `max_frame_bytes` checks, strict client-to-server masking enforcement, reserved RSV/opcode rejection, 64-bit MSB rejection, and control-frame length/fragmentation validation.
- **Fragmented message reassembly & Autobahn incremental UTF-8 validation (`frame`):**
  - `WsMessageAssembler` handles interleaved control frames (`Ping`, `Pong`, `Close`) inside fragmented `Text`/`Binary` sequences under a strict `max_message_bytes` memory ceiling.
  - `PartialTextValidator` incrementally validates UTF-8 bytes *inside* partially received frames before the full frame arrives, enabling RFC 6455 / Autobahn fail-fast rejection on invalid UTF-8 split across TCP segments or continuation boundaries.
- **Strict RFC 6455 §7.4 close-code & reason handling (`frame`):**
  - `is_valid_close_code`, `decode_close_payload`, and UTF-8 char-boundary-safe 123-byte close reason clamping.
- **Transport-agnostic RFC 6455 HTTP/1.1 handshake helpers (`handshake`):**
  - `compute_websocket_accept`, `verify_websocket_accept`, `validate_client_handshake_headers`, `encode_client_handshake_request` (with CRLF header-injection protection), `find_http_header_end`, and `validate_server_handshake_response`.

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
