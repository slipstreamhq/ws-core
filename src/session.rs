//! Pure `#![no_std]` sans-IO RFC 6455 WebSocket session state machine
//! ([`WsSession`]) shared across WebSocket servers and clients.
//!
//! Unifies frame decoding, incremental fail-fast UTF-8 validation
//! ([`PartialTextValidator`]), continuation reassembly ([`WsMessageAssembler`]),
//! automatic `Ping` -> `Pong` replies, symmetric `Close` handshake tracking,
//! and protocol-error `Close` emission without coupling to any async runtime
//! or random number generator (callers pass an explicit client mask key when
//! [`WsRole::Client`] emits frames).

use alloc::{string::ToString as _, vec::Vec};

use bytes::BytesMut;

use crate::frame::{
    OPCODE_CLOSE, PartialTextValidator, WsCloseFrame, WsConfig, WsError, WsMessage,
    WsMessageAssembler, decode_ws_frame, encode_ws_frame, encode_ws_message,
};

/// RFC 6455 endpoint role determining mandatory masking rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsRole {
    /// Server endpoint: requires masked inbound frames, emits unmasked outbound frames.
    Server,
    /// Client endpoint: requires unmasked inbound frames, emits masked outbound frames.
    Client,
}

impl WsRole {
    /// Returns `true` if inbound frames from the peer MUST be masked (`Server` role).
    #[inline]
    #[must_use]
    pub const fn expect_inbound_masked(self) -> bool {
        matches!(self, Self::Server)
    }
}

/// Outcome returned by one step of [`WsSession::step_inbound`].
#[derive(Debug)]
pub enum WsStep {
    /// More bytes must be read from the transport before another frame completes.
    NeedMoreBytes,
    /// Complete application or control [`WsMessage`] ready for delivery (excluding `Close`
    /// and auto-answered `Ping`).
    Message(WsMessage),
    /// An automatic control reply frame (`Pong`) ready to transmit onto the wire.
    SendFrame(Vec<u8>),
    /// The peer sent a valid `Close` frame (with optional automatic reply frame to flush).
    CloseReceived {
        /// Close frame payload received from the peer.
        frame: Option<WsCloseFrame>,
        /// Automatic symmetric `Close` reply bytes if this endpoint had not yet sent `Close`.
        reply: Option<Vec<u8>>,
    },
    /// A wire or UTF-8 protocol violation occurred (with optional best-effort error `Close`
    /// frame to transmit before tearing down the socket).
    ProtocolError {
        /// Detected RFC 6455 protocol violation.
        error: WsError,
        /// Encoded RFC 6455 `Close` frame carrying `error.close_code()`, if not already sent.
        close_frame: Option<Vec<u8>>,
    },
}

/// Pure sans-IO RFC 6455 WebSocket session driver encapsulating framing limits,
/// continuation assembly, incremental fail-fast UTF-8 validation, auto-pong,
/// and symmetric close handshake state.
#[derive(Debug)]
pub struct WsSession {
    role: WsRole,
    config: WsConfig,
    assembler: WsMessageAssembler,
    partial_utf8: PartialTextValidator,
    close_sent: bool,
    peer_closed: bool,
}

impl WsSession {
    /// Creates a new [`WsSession`] for `role` and `config`.
    #[must_use]
    pub fn new(role: WsRole, config: WsConfig) -> Self {
        let max_msg = config.max_message_bytes;
        Self {
            role,
            config,
            assembler: WsMessageAssembler::new(max_msg),
            partial_utf8: PartialTextValidator::new(),
            close_sent: false,
            peer_closed: false,
        }
    }

    /// Returns this session's [`WsRole`].
    #[inline]
    #[must_use]
    pub const fn role(&self) -> WsRole {
        self.role
    }

    /// Returns the active [`WsConfig`].
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &WsConfig {
        &self.config
    }

    /// Returns `true` if a `Close` frame has already been encoded for transmission.
    #[inline]
    #[must_use]
    pub const fn close_sent(&self) -> bool {
        self.close_sent
    }

    /// Returns `true` if the peer has sent a `Close` frame, triggered a protocol error,
    /// or reached transport EOF.
    #[inline]
    #[must_use]
    pub const fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Returns `true` if either side has initiated close or hit an error.
    #[inline]
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.close_sent || self.peer_closed
    }

    /// Marks the peer half-closed (for example when transport read returns EOF).
    #[inline]
    pub fn mark_peer_eof(&mut self) {
        self.peer_closed = true;
    }

    /// Encodes one outbound [`WsMessage`] (unmasked for [`WsRole::Server`], masked with
    /// `mask` for [`WsRole::Client`]), returning `None` if a `Close` frame was already sent.
    pub fn encode_outbound(&mut self, msg: &WsMessage, mask: Option<[u8; 4]>) -> Option<Vec<u8>> {
        if self.close_sent {
            return None;
        }
        if matches!(msg, WsMessage::Close(_)) {
            self.close_sent = true;
        }
        let wire_mask = match self.role {
            WsRole::Server => None,
            WsRole::Client => mask,
        };
        Some(encode_ws_message(msg, wire_mask))
    }

    /// Encodes one raw RFC 6455 outbound frame, returning `None` if `Close` was already sent.
    pub fn encode_raw_outbound(
        &mut self,
        fin: bool,
        opcode: u8,
        payload: &[u8],
        mask: Option<[u8; 4]>,
    ) -> Option<Vec<u8>> {
        if self.close_sent {
            return None;
        }
        if opcode == OPCODE_CLOSE {
            self.close_sent = true;
        }
        let wire_mask = match self.role {
            WsRole::Server => None,
            WsRole::Client => mask,
        };
        Some(encode_ws_frame(fin, opcode, wire_mask, payload))
    }

    /// Encodes a graceful `Close` frame if one has not yet been sent.
    pub fn encode_close(&mut self, frame: WsCloseFrame, mask: Option<[u8; 4]>) -> Option<Vec<u8>> {
        self.encode_outbound(&WsMessage::Close(Some(frame)), mask)
    }

    /// Advances the inbound state machine by at most one RFC 6455 event from `read_buf`.
    ///
    /// Callers should loop until [`WsStep::NeedMoreBytes`] (or terminal close/error)
    /// before reading more bytes from the underlying socket. For [`WsRole::Client`],
    /// `reply_mask` is used if this step emits an automatic `Pong` or symmetric `Close` reply.
    pub fn step_inbound(
        &mut self,
        read_buf: &mut BytesMut,
        reply_mask: Option<[u8; 4]>,
    ) -> WsStep {
        if self.peer_closed {
            return WsStep::NeedMoreBytes;
        }
        let expect_masked = self.role.expect_inbound_masked();
        let wire_mask = match self.role {
            WsRole::Server => None,
            WsRole::Client => reply_mask,
        };

        loop {
            match decode_ws_frame(read_buf, expect_masked, self.config.max_frame_bytes) {
                Ok(Some(raw_frame)) => {
                    self.partial_utf8.reset();
                    match self.assembler.push(raw_frame) {
                        Ok(Some(WsMessage::Ping(payload))) if self.config.auto_pong => {
                            if !self.close_sent {
                                let pong = encode_ws_message(&WsMessage::Pong(payload), wire_mask);
                                return WsStep::SendFrame(pong);
                            }
                            continue;
                        }
                        Ok(Some(WsMessage::Close(cf))) => {
                            self.peer_closed = true;
                            let reply = if !self.close_sent {
                                self.close_sent = true;
                                let echo = cf
                                    .clone()
                                    .unwrap_or_else(|| WsCloseFrame::normal("closed"));
                                Some(encode_ws_message(&WsMessage::Close(Some(echo)), wire_mask))
                            } else {
                                None
                            };
                            return WsStep::CloseReceived { frame: cf, reply };
                        }
                        Ok(Some(msg)) => return WsStep::Message(msg),
                        Ok(None) => continue,
                        Err(error) => {
                            return self.fail_protocol(error, wire_mask);
                        }
                    }
                }
                Ok(None) => {
                    if let Err(error) =
                        self.partial_utf8
                            .check_partial(read_buf, expect_masked, &self.assembler)
                    {
                        self.partial_utf8.reset();
                        return self.fail_protocol(error, wire_mask);
                    }
                    return WsStep::NeedMoreBytes;
                }
                Err(error) => {
                    self.partial_utf8.reset();
                    return self.fail_protocol(error, wire_mask);
                }
            }
        }
    }

    fn fail_protocol(&mut self, error: WsError, wire_mask: Option<[u8; 4]>) -> WsStep {
        self.peer_closed = true;
        let close_frame = if !self.close_sent {
            self.close_sent = true;
            let cf = WsCloseFrame::new(error.close_code(), error.to_string());
            Some(encode_ws_message(&WsMessage::Close(Some(cf)), wire_mask))
        } else {
            None
        };
        WsStep::ProtocolError { error, close_frame }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::frame::{OPCODE_CONTINUATION, OPCODE_TEXT};

    #[test]
    fn server_and_client_sessions_handle_data_auto_pong_and_symmetric_close() {
        let mut server = WsSession::new(WsRole::Server, WsConfig::default());
        let mut client = WsSession::new(WsRole::Client, WsConfig::default());
        let mask = Some([0x12, 0x34, 0x56, 0x78]);

        // Client -> Server text message
        let wire = client
            .encode_outbound(&WsMessage::Text("hello".into()), mask)
            .expect("client frame");
        let mut sbuf = BytesMut::from(&wire[..]);
        match server.step_inbound(&mut sbuf, None) {
            WsStep::Message(WsMessage::Text(txt)) => assert_eq!(txt, "hello"),
            other => panic!("expected Text hello, got {other:?}"),
        }
        assert!(matches!(
            server.step_inbound(&mut sbuf, None),
            WsStep::NeedMoreBytes
        ));

        // Server -> Client Ping triggers auto-Pong on client
        let ping = server
            .encode_outbound(&WsMessage::Ping(Bytes::from_static(b"hi")), None)
            .expect("server ping");
        let mut cbuf = BytesMut::from(&ping[..]);
        let pong_wire = match client.step_inbound(&mut cbuf, mask) {
            WsStep::SendFrame(b) => b,
            other => panic!("expected SendFrame Pong, got {other:?}"),
        };
        sbuf.extend_from_slice(&pong_wire);
        match server.step_inbound(&mut sbuf, None) {
            WsStep::Message(WsMessage::Pong(p)) => assert_eq!(p, Bytes::from_static(b"hi")),
            other => panic!("expected Pong hi, got {other:?}"),
        }

        // Client initiates Close -> Server echoes Close and marks both sides closed
        let close_wire = client
            .encode_close(WsCloseFrame::normal("bye"), mask)
            .expect("client close");
        assert!(client.close_sent());
        assert!(client.encode_outbound(&WsMessage::Text("after".into()), mask).is_none());

        sbuf.extend_from_slice(&close_wire);
        let reply = match server.step_inbound(&mut sbuf, None) {
            WsStep::CloseReceived { frame, reply } => {
                assert_eq!(frame.expect("close").code, 1000);
                reply.expect("server close reply")
            }
            other => panic!("expected CloseReceived, got {other:?}"),
        };
        assert!(server.close_sent() && server.peer_closed());

        // Client receives server's Close reply without echoing a second Close
        cbuf.extend_from_slice(&reply);
        match client.step_inbound(&mut cbuf, mask) {
            WsStep::CloseReceived { frame, reply } => {
                assert_eq!(frame.expect("close").code, 1000);
                assert!(reply.is_none());
            }
            other => panic!("expected CloseReceived on client, got {other:?}"),
        }
        assert!(client.peer_closed());
    }

    #[test]
    fn session_fails_fast_on_partial_invalid_utf8_and_emits_1007_close() {
        let mut server = WsSession::new(WsRole::Server, WsConfig::default());
        // Fragmented text frame starting with invalid UTF-8 byte 0xFF (masked, incomplete payload).
        let mask = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut partial = BytesMut::new();
        // FIN=0, opcode=TEXT, MASK=1, len=4, mask key, only first 2 bytes of payload (first byte 0xFF ^ 0xAA)
        partial.extend_from_slice(&[OPCODE_TEXT, 0x80 | 4]);
        partial.extend_from_slice(&mask);
        partial.extend_from_slice(&[0xFF ^ mask[0], 0xFE ^ mask[1]]);
        match server.step_inbound(&mut partial, None) {
            WsStep::ProtocolError { error, close_frame } => {
                assert_eq!(error.close_code(), 1007);
                assert!(close_frame.is_some());
            }
            other => panic!("expected immediate 1007 ProtocolError, got {other:?}"),
        }
        assert!(server.close_sent() && server.peer_closed());
        let _ = OPCODE_CONTINUATION;
    }
}
