//! RFC 6455 WebSocket wire framing, continuation reassembly, close-code verification,
//! and incremental fail-fast UTF-8 validation.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};
use core::{fmt, time::Duration};
#[cfg(feature = "std")]
use std::io;

use bytes::{Buf, Bytes, BytesMut};

/// Default maximum payload bytes for a single WebSocket frame (1 MiB).
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 1024 * 1024;

/// Default maximum assembled payload bytes for a fragmented WebSocket message (4 MiB).
pub const DEFAULT_MAX_WS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Default bounded outbound/inbound message queue depth per WebSocket connection.
pub const DEFAULT_WS_OUTBOUND_CAPACITY: usize = 64;

/// RFC 6455 continuation frame opcode (`0x0`).
pub const OPCODE_CONTINUATION: u8 = 0x0;

/// RFC 6455 UTF-8 text data frame opcode (`0x1`).
pub const OPCODE_TEXT: u8 = 0x1;

/// RFC 6455 binary data frame opcode (`0x2`).
pub const OPCODE_BINARY: u8 = 0x2;

/// RFC 6455 connection close control frame opcode (`0x8`).
pub const OPCODE_CLOSE: u8 = 0x8;

/// RFC 6455 ping control frame opcode (`0x9`).
pub const OPCODE_PING: u8 = 0x9;

/// RFC 6455 pong control frame opcode (`0xA`).
pub const OPCODE_PONG: u8 = 0xA;

/// Configuration for RFC 6455 WebSocket sessions and frame limits.
#[derive(Debug, Clone)]
pub struct WsConfig {
    /// Maximum payload bytes accepted in a single RFC 6455 frame.
    pub max_frame_bytes: usize,
    /// Maximum total bytes accepted across fragmented continuation frames.
    pub max_message_bytes: usize,
    /// Bounded outbound/inbound message queue depth per connection.
    pub outbound_capacity: usize,
    /// Optional periodic server keep-alive `Ping` interval.
    pub ping_interval: Option<Duration>,
    /// Automatically reply with a `Pong` frame upon receiving a `Ping` (default: `true`).
    pub auto_pong: bool,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
            max_message_bytes: DEFAULT_MAX_WS_MESSAGE_BYTES,
            outbound_capacity: DEFAULT_WS_OUTBOUND_CAPACITY,
            ping_interval: Some(Duration::from_secs(30)),
            auto_pong: true,
        }
    }
}

impl WsConfig {
    /// Sets the maximum payload size for a single WebSocket frame.
    #[must_use]
    pub const fn with_max_frame_bytes(mut self, bytes: usize) -> Self {
        self.max_frame_bytes = bytes;
        self
    }

    /// Sets the maximum reassembled message size across continuation frames.
    #[must_use]
    pub const fn with_max_message_bytes(mut self, bytes: usize) -> Self {
        self.max_message_bytes = bytes;
        self
    }

    /// Sets the bounded outbound and inbound queue depth.
    #[must_use]
    pub const fn with_outbound_capacity(mut self, capacity: usize) -> Self {
        self.outbound_capacity = if capacity == 0 { 1 } else { capacity };
        self
    }

    /// Configures periodic server `Ping` keep-alive frames (`None` disables).
    #[must_use]
    pub const fn with_ping_interval(mut self, interval: Option<Duration>) -> Self {
        self.ping_interval = interval;
        self
    }

    /// Enables or disables automatic `Pong` replies to client `Ping` frames.
    #[must_use]
    pub const fn with_auto_pong(mut self, enabled: bool) -> Self {
        self.auto_pong = enabled;
        self
    }
}

/// WebSocket close frame payload (`code` + UTF-8 `reason`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsCloseFrame {
    /// RFC 6455 §7.4 close status code (e.g., `1000` normal closure, `1002` protocol error).
    pub code: u16,
    /// Human-readable UTF-8 close reason (at most 123 bytes on the wire).
    pub reason: String,
}

impl WsCloseFrame {
    /// Creates a new [`WsCloseFrame`].
    pub fn new(code: u16, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    /// Normal closure (`1000`).
    pub fn normal(reason: impl Into<String>) -> Self {
        Self::new(1000, reason)
    }
}

/// High-level RFC 6455 WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    /// UTF-8 text message (opcode `0x1`).
    Text(String),
    /// Arbitrary binary message (opcode `0x2`).
    Binary(Bytes),
    /// Control `Ping` frame (opcode `0x9`, payload <= 125 bytes).
    Ping(Bytes),
    /// Control `Pong` frame (opcode `0xA`, payload <= 125 bytes).
    Pong(Bytes),
    /// Control `Close` frame (opcode `0x8`).
    Close(Option<WsCloseFrame>),
}

/// Errors returned by WebSocket frame parsing, message sending, or client connections.
#[derive(Debug)]
pub enum WsError {
    /// RFC 6455 wire protocol violation (corresponds to close code `1002`).
    Protocol(String),
    /// Frame or reassembled message exceeded configured byte ceiling (close code `1009`).
    PayloadTooLarge,
    /// Text or close-reason payload was not valid UTF-8 (close code `1007`).
    InvalidUtf8,
    /// Bounded outbound queue is currently full (non-blocking backpressure signal).
    Full,
    /// WebSocket connection or outbound channel is closed.
    Closed,
    /// Underlying socket I/O failure.
    #[cfg(feature = "std")]
    Io(io::Error),
}

impl WsError {
    /// Maps this error to the canonical RFC 6455 §7.4.1 close status code.
    #[inline]
    pub const fn close_code(&self) -> u16 {
        match self {
            Self::PayloadTooLarge => 1009,
            Self::InvalidUtf8 => 1007,
            Self::Protocol(_) | Self::Full | Self::Closed => 1002,
            #[cfg(feature = "std")]
            Self::Io(_) => 1002,
        }
    }
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(msg) => write!(f, "WebSocket protocol error: {msg}"),
            Self::PayloadTooLarge => write!(f, "WebSocket payload exceeded configured limit"),
            Self::InvalidUtf8 => write!(f, "WebSocket text payload is not valid UTF-8"),
            Self::Full => write!(f, "WebSocket outbound queue is full"),
            Self::Closed => write!(f, "WebSocket connection closed"),
            #[cfg(feature = "std")]
            Self::Io(err) => write!(f, "WebSocket I/O error: {err}"),
        }
    }
}

impl core::error::Error for WsError {}

#[cfg(feature = "std")]
impl From<io::Error> for WsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// One decoded raw RFC 6455 frame prior to continuation reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawWsFrame {
    /// Whether this frame completes a message (`FIN` bit).
    pub fin: bool,
    /// 4-bit RFC 6455 opcode.
    pub opcode: u8,
    /// Whether the incoming frame had the RFC 6455 `MASK` bit set.
    pub masked: bool,
    /// Unmasked payload bytes.
    pub payload: Bytes,
}

/// Encodes one RFC 6455 WebSocket frame.
///
/// Server-to-client frames MUST pass `mask_key = None`; client-to-server frames MUST pass
/// `mask_key = Some(random_4_bytes)` per RFC 6455 §5.1.
pub fn encode_ws_frame(
    fin: bool,
    opcode: u8,
    mask_key: Option<[u8; 4]>,
    payload: &[u8],
) -> Vec<u8> {
    let len = payload.len();
    let header_extra = if len < 126 {
        0
    } else if len <= usize::from(u16::MAX) {
        2
    } else {
        8
    };
    let mask_extra = if mask_key.is_some() { 4 } else { 0 };
    let mut out = Vec::with_capacity(2 + header_extra + mask_extra + len);

    let b0 = (if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F);
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0x00 };
    out.push(b0);

    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        for (idx, &byte) in payload.iter().enumerate() {
            out.push(byte ^ mask[idx & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Encodes a high-level [`WsMessage`] into one RFC 6455 frame.
pub fn encode_ws_message(msg: &WsMessage, mask_key: Option<[u8; 4]>) -> Vec<u8> {
    match msg {
        WsMessage::Text(text) => encode_ws_frame(true, OPCODE_TEXT, mask_key, text.as_bytes()),
        WsMessage::Binary(data) => encode_ws_frame(true, OPCODE_BINARY, mask_key, data),
        WsMessage::Ping(data) => {
            let clamped = &data[..data.len().min(125)];
            encode_ws_frame(true, OPCODE_PING, mask_key, clamped)
        }
        WsMessage::Pong(data) => {
            let clamped = &data[..data.len().min(125)];
            encode_ws_frame(true, OPCODE_PONG, mask_key, clamped)
        }
        WsMessage::Close(None) => encode_ws_frame(true, OPCODE_CLOSE, mask_key, &[]),
        WsMessage::Close(Some(cf)) => {
            let reason_bytes = cf.reason.as_bytes();
            let clamped_len = truncate_utf8_prefix(reason_bytes, 123);
            let mut payload = Vec::with_capacity(2 + clamped_len);
            payload.extend_from_slice(&cf.code.to_be_bytes());
            payload.extend_from_slice(&reason_bytes[..clamped_len]);
            encode_ws_frame(true, OPCODE_CLOSE, mask_key, &payload)
        }
    }
}

fn truncate_utf8_prefix(bytes: &[u8], max_bytes: usize) -> usize {
    if bytes.len() <= max_bytes {
        return bytes.len();
    }
    let mut end = max_bytes;
    while end > 0 && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    end
}

/// Decodes at most one RFC 6455 frame from `buf`, enforcing masking rules, RSV/opcode rules,
/// and `max_frame_bytes` before allocating or buffering oversized payloads.
pub fn decode_ws_frame(
    buf: &mut BytesMut,
    require_masked: bool,
    max_frame_bytes: usize,
) -> Result<Option<RawWsFrame>, WsError> {
    if buf.len() < 2 {
        return Ok(None);
    }

    let b0 = buf[0];
    let b1 = buf[1];
    if (b0 & 0x70) != 0 {
        return Err(WsError::Protocol(
            "non-zero reserved RSV bits without negotiated extension".into(),
        ));
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let is_control = opcode >= 0x8;
    let valid_opcode = matches!(
        opcode,
        OPCODE_CONTINUATION
            | OPCODE_TEXT
            | OPCODE_BINARY
            | OPCODE_CLOSE
            | OPCODE_PING
            | OPCODE_PONG
    );
    if !valid_opcode {
        return Err(WsError::Protocol(format!(
            "unsupported WebSocket opcode 0x{opcode:x}"
        )));
    }
    if is_control && !fin {
        return Err(WsError::Protocol("fragmented control frame".into()));
    }

    let masked = (b1 & 0x80) != 0;
    if masked != require_masked {
        return Err(WsError::Protocol(if require_masked {
            "client frame missing RFC 6455 masking bit".into()
        } else {
            "server frame unexpectedly masked".into()
        }));
    }

    let len_code = b1 & 0x7F;
    let mut header_len = 2usize;
    let payload_len_u64: u64 = if len_code < 126 {
        u64::from(len_code)
    } else if len_code == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        header_len = 4;
        u64::from(u16::from_be_bytes([buf[2], buf[3]]))
    } else {
        if buf.len() < 10 {
            return Ok(None);
        }
        header_len = 10;
        let raw_len = u64::from_be_bytes([
            buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
        ]);
        if (raw_len & (1u64 << 63)) != 0 {
            return Err(WsError::Protocol(
                "64-bit WebSocket payload length had MSB set".into(),
            ));
        }
        raw_len
    };

    if is_control && payload_len_u64 > 125 {
        return Err(WsError::Protocol(
            "control frame payload exceeded 125 bytes".into(),
        ));
    }

    let payload_len = usize::try_from(payload_len_u64).map_err(|_| WsError::PayloadTooLarge)?;
    if payload_len > max_frame_bytes {
        return Err(WsError::PayloadTooLarge);
    }

    let mask_len = if masked { 4 } else { 0 };
    let total_len = header_len
        .checked_add(mask_len)
        .and_then(|v| v.checked_add(payload_len))
        .ok_or(WsError::PayloadTooLarge)?;

    if buf.len() < total_len {
        return Ok(None);
    }

    buf.advance(header_len);
    let mask_key = if masked {
        let key = [buf[0], buf[1], buf[2], buf[3]];
        buf.advance(4);
        Some(key)
    } else {
        None
    };

    let mut payload_buf = buf.split_to(payload_len);
    if let Some(mask) = mask_key {
        for (idx, byte) in payload_buf.iter_mut().enumerate() {
            *byte ^= mask[idx & 3];
        }
    }

    Ok(Some(RawWsFrame {
        fin,
        opcode,
        masked,
        payload: payload_buf.freeze(),
    }))
}

/// Stateful RFC 6455 fragmented message reassembler with strict memory ceiling and
/// incremental fail-fast UTF-8 validation.
#[derive(Debug)]
pub struct WsMessageAssembler {
    max_message_bytes: usize,
    pending_opcode: Option<u8>,
    pending_bytes: BytesMut,
    utf8_valid_up_to: usize,
}

impl WsMessageAssembler {
    /// Creates a new reassembler enforcing `max_message_bytes`.
    pub fn new(max_message_bytes: usize) -> Self {
        Self {
            max_message_bytes,
            pending_opcode: None,
            pending_bytes: BytesMut::new(),
            utf8_valid_up_to: 0,
        }
    }

    /// Resets any partially assembled fragmented message state.
    pub fn reset(&mut self) {
        self.pending_opcode = None;
        self.pending_bytes.clear();
        self.utf8_valid_up_to = 0;
    }

    /// Returns `true` if a fragmented UTF-8 text message is currently in progress.
    #[inline]
    pub fn is_pending_text(&self) -> bool {
        self.pending_opcode == Some(OPCODE_TEXT)
    }

    /// Returns `true` if any fragmented message (`Text` or `Binary`) is currently in progress.
    #[inline]
    pub fn has_pending(&self) -> bool {
        self.pending_opcode.is_some()
    }

    /// Returns the incomplete trailing multi-byte UTF-8 prefix (0..=3 bytes) of an in-progress
    /// fragmented text message, used by [`PartialTextValidator`] across continuation frames.
    #[inline]
    pub fn pending_utf8_tail(&self) -> &[u8] {
        if self.pending_opcode == Some(OPCODE_TEXT)
            && self.utf8_valid_up_to < self.pending_bytes.len()
        {
            &self.pending_bytes[self.utf8_valid_up_to..]
        } else {
            &[]
        }
    }

    /// Consumes one decoded [`RawWsFrame`] and returns a complete [`WsMessage`] when ready.
    pub fn push(&mut self, frame: RawWsFrame) -> Result<Option<WsMessage>, WsError> {
        match frame.opcode {
            OPCODE_PING => Ok(Some(WsMessage::Ping(frame.payload))),
            OPCODE_PONG => Ok(Some(WsMessage::Pong(frame.payload))),
            OPCODE_CLOSE => {
                decode_close_payload(&frame.payload).map(|cf| Some(WsMessage::Close(cf)))
            }
            OPCODE_TEXT | OPCODE_BINARY => {
                if self.pending_opcode.is_some() {
                    return Err(WsError::Protocol(
                        "received new data frame while fragmented message in progress".into(),
                    ));
                }
                if frame.payload.len() > self.max_message_bytes {
                    return Err(WsError::PayloadTooLarge);
                }
                if frame.fin {
                    finalize_data_message(frame.opcode, frame.payload).map(Some)
                } else {
                    self.pending_opcode = Some(frame.opcode);
                    self.pending_bytes.clear();
                    self.utf8_valid_up_to = 0;
                    self.pending_bytes.extend_from_slice(&frame.payload);
                    if frame.opcode == OPCODE_TEXT
                        && let Err(err) = validate_utf8_streaming(
                            &self.pending_bytes,
                            &mut self.utf8_valid_up_to,
                            false,
                        )
                    {
                        self.reset();
                        return Err(err);
                    }
                    Ok(None)
                }
            }
            OPCODE_CONTINUATION => {
                let Some(start_opcode) = self.pending_opcode else {
                    return Err(WsError::Protocol(
                        "unexpected continuation frame without initial data frame".into(),
                    ));
                };
                if self.pending_bytes.len().saturating_add(frame.payload.len())
                    > self.max_message_bytes
                {
                    self.reset();
                    return Err(WsError::PayloadTooLarge);
                }
                self.pending_bytes.extend_from_slice(&frame.payload);
                if start_opcode == OPCODE_TEXT
                    && let Err(err) = validate_utf8_streaming(
                        &self.pending_bytes,
                        &mut self.utf8_valid_up_to,
                        frame.fin,
                    )
                {
                    self.reset();
                    return Err(err);
                }
                if frame.fin {
                    self.pending_opcode = None;
                    self.utf8_valid_up_to = 0;
                    let combined = self.pending_bytes.split().freeze();
                    finalize_data_message(start_opcode, combined).map(Some)
                } else {
                    Ok(None)
                }
            }
            other => Err(WsError::Protocol(format!(
                "invalid WebSocket opcode 0x{other:x}"
            ))),
        }
    }
}

/// Validates UTF-8 incrementally over `buf[*valid_up_to..]`, advancing `valid_up_to` across
/// completed codepoints and permitting a trailing incomplete multi-byte prefix when `!is_final`.
pub fn validate_utf8_streaming(
    buf: &[u8],
    valid_up_to: &mut usize,
    is_final: bool,
) -> Result<(), WsError> {
    match core::str::from_utf8(&buf[*valid_up_to..]) {
        Ok(_) => {
            *valid_up_to = buf.len();
            Ok(())
        }
        Err(err) => {
            *valid_up_to += err.valid_up_to();
            if is_final || err.error_len().is_some() {
                Err(WsError::InvalidUtf8)
            } else {
                Ok(())
            }
        }
    }
}

/// Incremental fail-fast UTF-8 validator operating directly on partially received wire frames
/// in a read buffer before [`decode_ws_frame`] has enough bytes to yield a complete frame.
///
/// Required for strict RFC 6455 / Autobahn fail-fast compliance when invalid UTF-8 arrives
/// inside an unfinished text frame or split across continuation frame boundaries.
#[derive(Debug, Default)]
pub struct PartialTextValidator {
    active: bool,
    unmasked_offset: usize,
    carry: [u8; 4],
    carry_len: usize,
}

impl PartialTextValidator {
    /// Creates a fresh idle partial-frame UTF-8 validator.
    pub const fn new() -> Self {
        Self {
            active: false,
            unmasked_offset: 0,
            carry: [0u8; 4],
            carry_len: 0,
        }
    }

    /// Resets per-frame validation state (call whenever [`decode_ws_frame`] completes a frame
    /// or returns an error).
    pub fn reset(&mut self) {
        self.active = false;
        self.unmasked_offset = 0;
        self.carry_len = 0;
    }

    /// Inspects newly received payload bytes of an incomplete frame at the head of `buf`,
    /// failing immediately with [`WsError::InvalidUtf8`] on invalid UTF-8 sequences.
    pub fn check_partial(
        &mut self,
        buf: &[u8],
        require_masked: bool,
        assembler: &WsMessageAssembler,
    ) -> Result<(), WsError> {
        let Some(hdr) = peek_partial_frame(buf, require_masked) else {
            return Ok(());
        };
        let PartialFrameHeader {
            payload_offset,
            mask_key,
            declared_len,
            fin,
            opcode,
        } = hdr;

        let is_text_payload = match opcode {
            OPCODE_TEXT => !assembler.has_pending(),
            OPCODE_CONTINUATION => assembler.is_pending_text(),
            _ => false,
        };
        if !is_text_payload {
            return Ok(());
        }

        if !self.active {
            self.active = true;
            self.unmasked_offset = 0;
            let tail = if opcode == OPCODE_CONTINUATION {
                assembler.pending_utf8_tail()
            } else {
                &[]
            };
            let take = tail.len().min(self.carry.len());
            self.carry[..take].copy_from_slice(&tail[..take]);
            self.carry_len = take;
        }

        let avail_payload = buf.len().saturating_sub(payload_offset).min(declared_len);
        if avail_payload <= self.unmasked_offset {
            return Ok(());
        }

        let mut scratch = [0u8; 4096];
        while self.unmasked_offset < avail_payload {
            let max_chunk = scratch.len() - self.carry_len;
            let take = (avail_payload - self.unmasked_offset).min(max_chunk);
            scratch[..self.carry_len].copy_from_slice(&self.carry[..self.carry_len]);
            let dst = &mut scratch[self.carry_len..self.carry_len + take];
            let src = &buf[payload_offset + self.unmasked_offset
                ..payload_offset + self.unmasked_offset + take];
            dst.copy_from_slice(src);
            if let Some(mask) = mask_key {
                let base = self.unmasked_offset;
                for (i, byte) in dst.iter_mut().enumerate() {
                    *byte ^= mask[(base + i) & 3];
                }
            }
            let total = self.carry_len + take;
            self.unmasked_offset += take;
            let is_end_of_message = fin && self.unmasked_offset == declared_len;
            let mut valid = 0usize;
            validate_utf8_streaming(&scratch[..total], &mut valid, is_end_of_message)?;
            let rem = total - valid;
            debug_assert!(rem < 4);
            self.carry[..rem].copy_from_slice(&scratch[valid..total]);
            self.carry_len = rem;
        }
        Ok(())
    }
}

struct PartialFrameHeader {
    payload_offset: usize,
    mask_key: Option<[u8; 4]>,
    declared_len: usize,
    fin: bool,
    opcode: u8,
}

fn peek_partial_frame(buf: &[u8], require_masked: bool) -> Option<PartialFrameHeader> {
    if buf.len() < 2 {
        return None;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if (b0 & 0x70) != 0 {
        return None;
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    if masked != require_masked {
        return None;
    }
    let len_code = b1 & 0x7F;
    let (header_len, declared_len_u64) = if len_code < 126 {
        (2usize, u64::from(len_code))
    } else if len_code == 126 {
        if buf.len() < 4 {
            return None;
        }
        (4usize, u64::from(u16::from_be_bytes([buf[2], buf[3]])))
    } else {
        if buf.len() < 10 {
            return None;
        }
        let raw = u64::from_be_bytes([
            buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
        ]);
        if (raw & (1u64 << 63)) != 0 {
            return None;
        }
        (10usize, raw)
    };
    let declared_len = usize::try_from(declared_len_u64).ok()?;
    let mask_len = if masked { 4 } else { 0 };
    let payload_offset = header_len + mask_len;
    if buf.len() < payload_offset {
        return None;
    }
    let mask_key = if masked {
        Some([
            buf[header_len],
            buf[header_len + 1],
            buf[header_len + 2],
            buf[header_len + 3],
        ])
    } else {
        None
    };
    Some(PartialFrameHeader {
        payload_offset,
        mask_key,
        declared_len,
        fin,
        opcode,
    })
}

fn finalize_data_message(opcode: u8, payload: Bytes) -> Result<WsMessage, WsError> {
    match opcode {
        OPCODE_TEXT => {
            let text = String::from_utf8(payload.to_vec()).map_err(|_| WsError::InvalidUtf8)?;
            Ok(WsMessage::Text(text))
        }
        OPCODE_BINARY => Ok(WsMessage::Binary(payload)),
        other => Err(WsError::Protocol(format!(
            "unexpected data opcode 0x{other:x}"
        ))),
    }
}

/// Returns `true` if `code` is a valid wire close status code per RFC 6455 §7.4.1 / §7.4.2.
pub const fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Decodes and validates an RFC 6455 §5.5.1 `Close` frame payload.
pub fn decode_close_payload(payload: &[u8]) -> Result<Option<WsCloseFrame>, WsError> {
    if payload.is_empty() {
        return Ok(None);
    }
    if payload.len() == 1 {
        return Err(WsError::Protocol(
            "close frame payload of 1 byte is invalid per RFC 6455".into(),
        ));
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    if !is_valid_close_code(code) {
        return Err(WsError::Protocol(format!(
            "invalid RFC 6455 close status code {code}"
        )));
    }
    let reason = core::str::from_utf8(&payload[2..])
        .map_err(|_| WsError::InvalidUtf8)?
        .to_owned();
    Ok(Some(WsCloseFrame { code, reason }))
}
