//! Pure-Rust, runtime-agnostic, sans-IO RFC 6455 WebSocket core.
//!
//! Provides RFC 6455 HTTP/1.1 upgrade handshake helpers, wire frame encoding/decoding,
//! fragmented message reassembly, incremental fail-fast UTF-8 validation for partial
//! frames, and strict RFC 6455 §7.4 close-code verification without any async runtime
//! or HTTP crate lock-in.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod frame;
pub mod handshake;
pub mod session;

pub use crate::{
    frame::{
        DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_MAX_WS_MESSAGE_BYTES, DEFAULT_WS_OUTBOUND_CAPACITY,
        OPCODE_BINARY, OPCODE_CLOSE, OPCODE_CONTINUATION, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT,
        PartialTextValidator, RawWsFrame, WsCloseFrame, WsConfig, WsError, WsMessage,
        WsMessageAssembler, decode_close_payload, decode_ws_frame, encode_ws_frame,
        encode_ws_message, is_valid_close_code, validate_utf8_streaming,
    },
    handshake::{
        WS_ACCEPT_GUID, WsHandshakeError, compute_websocket_accept,
        encode_client_handshake_request, find_http_header_end, validate_client_handshake_headers,
        validate_server_handshake_response, verify_websocket_accept,
    },
    session::{WsRole, WsSession, WsStep},
};
