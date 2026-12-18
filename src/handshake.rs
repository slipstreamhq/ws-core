//! Transport-agnostic RFC 6455 HTTP/1.1 WebSocket upgrade handshake helpers.

use alloc::{borrow::ToOwned, format, string::String};
use core::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use sha1::{Digest as _, Sha1};

/// RFC 6455 §1.3 fixed WebSocket handshake GUID.
pub const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Errors returned while validating or formatting an RFC 6455 HTTP/1.1 upgrade handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsHandshakeError {
    /// Missing or invalid `Upgrade: websocket` request header.
    MissingUpgradeHeader,
    /// Missing `Connection: Upgrade` request header token.
    MissingConnectionUpgrade,
    /// `Sec-WebSocket-Version` header was missing or not `"13"`.
    UnsupportedVersion,
    /// Missing or empty `Sec-WebSocket-Key` request header.
    MissingSecWebSocketKey,
    /// Caller supplied an invalid client handshake request parameter (e.g. CRLF injection).
    InvalidRequestParameter(String),
    /// Server upgrade response headers were malformed or non-UTF-8.
    InvalidResponseHeaders(String),
    /// Server rejected the WebSocket upgrade with a non-`101` HTTP status line.
    RejectedStatus(String),
    /// Server response lacked a valid matching `Sec-WebSocket-Accept` header.
    InvalidAcceptHeader,
}

impl fmt::Display for WsHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingUpgradeHeader => {
                write!(f, "missing or invalid Upgrade: websocket header")
            }
            Self::MissingConnectionUpgrade => write!(f, "missing Connection: Upgrade header"),
            Self::UnsupportedVersion => write!(f, "Sec-WebSocket-Version must be 13"),
            Self::MissingSecWebSocketKey => write!(f, "missing Sec-WebSocket-Key header"),
            Self::InvalidRequestParameter(msg) => {
                write!(f, "invalid WebSocket handshake request parameter: {msg}")
            }
            Self::InvalidResponseHeaders(msg) => {
                write!(f, "invalid WebSocket handshake response headers: {msg}")
            }
            Self::RejectedStatus(line) => write!(f, "WebSocket upgrade rejected: {line}"),
            Self::InvalidAcceptHeader => {
                write!(f, "invalid or missing Sec-WebSocket-Accept header")
            }
        }
    }
}

impl core::error::Error for WsHandshakeError {}

/// Computes the RFC 6455 §4.2.2 `Sec-WebSocket-Accept` header value for `sec_websocket_key`.
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_websocket_key.trim().as_bytes());
    hasher.update(WS_ACCEPT_GUID.as_bytes());
    let digest = hasher.finalize();
    BASE64_STANDARD.encode(digest)
}

/// Verifies that `accept_header` matches the RFC 6455 §4.2.2 accept digest for `sec_websocket_key`.
pub fn verify_websocket_accept(sec_websocket_key: &str, accept_header: &str) -> bool {
    compute_websocket_accept(sec_websocket_key) == accept_header.trim()
}

/// Validates RFC 6455 §4.2.1 client upgrade request headers and returns the computed
/// `Sec-WebSocket-Accept` value.
pub fn validate_client_handshake_headers<'a, I>(headers: I) -> Result<String, WsHandshakeError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    let mut version_ok = false;
    let mut sec_key: Option<&'a str> = None;

    for (name, val) in headers {
        if name.eq_ignore_ascii_case("upgrade") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            {
                has_upgrade_ws = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_conn_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            if val.trim() == "13" {
                version_ok = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && sec_key.is_none() {
                sec_key = Some(trimmed);
            }
        }
    }

    if !has_upgrade_ws {
        return Err(WsHandshakeError::MissingUpgradeHeader);
    }
    if !has_conn_upgrade {
        return Err(WsHandshakeError::MissingConnectionUpgrade);
    }
    if !version_ok {
        return Err(WsHandshakeError::UnsupportedVersion);
    }
    let key = sec_key.ok_or(WsHandshakeError::MissingSecWebSocketKey)?;
    Ok(compute_websocket_accept(key))
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Formats an RFC 6455 HTTP/1.1 client WebSocket upgrade request while rejecting CRLF or NUL
/// header-injection characters.
pub fn encode_client_handshake_request(
    host: &str,
    path: &str,
    sec_key: &str,
    extra_headers: &[(&str, &str)],
) -> Result<String, WsHandshakeError> {
    if host.is_empty() || contains_crlf_or_nul(host) {
        return Err(WsHandshakeError::InvalidRequestParameter(
            "host must be non-empty and free of CRLF/NUL".into(),
        ));
    }
    if path.is_empty() || contains_crlf_or_nul(path) || path.contains(' ') {
        return Err(WsHandshakeError::InvalidRequestParameter(
            "request path must be non-empty and free of whitespace/CRLF/NUL".into(),
        ));
    }
    if sec_key.is_empty() || contains_crlf_or_nul(sec_key) {
        return Err(WsHandshakeError::InvalidRequestParameter(
            "Sec-WebSocket-Key must be non-empty and free of CRLF/NUL".into(),
        ));
    }

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in extra_headers {
        if k.is_empty() || contains_crlf_or_nul(k) || k.contains(':') {
            return Err(WsHandshakeError::InvalidRequestParameter(format!(
                "invalid extra header name '{k}'"
            )));
        }
        if contains_crlf_or_nul(v) {
            return Err(WsHandshakeError::InvalidRequestParameter(format!(
                "invalid extra header value for '{k}'"
            )));
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    Ok(req)
}

/// Finds the byte offset of the terminating `\r\n\r\n` sequence in an HTTP/1.1 header buffer.
pub fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Validates a raw HTTP/1.1 server upgrade response header block against `expected_accept`.
pub fn validate_server_handshake_response(
    header_block: &[u8],
    expected_accept: &str,
) -> Result<(), WsHandshakeError> {
    let header_str = core::str::from_utf8(header_block).map_err(|_| {
        WsHandshakeError::InvalidResponseHeaders("non-UTF8 WebSocket handshake response".into())
    })?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut status_parts = status_line.split_ascii_whitespace();
    let version_ok = status_parts
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.1"));
    let code_ok = status_parts.next() == Some("101");
    if !(version_ok && code_ok) {
        return Err(WsHandshakeError::RejectedStatus(status_line.to_owned()));
    }

    let mut accept_ok = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("sec-websocket-accept")
            && val.trim() == expected_accept
        {
            accept_ok = true;
        }
    }
    if !accept_ok {
        return Err(WsHandshakeError::InvalidAcceptHeader);
    }
    Ok(())
}
