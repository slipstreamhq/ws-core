//! Comprehensive RFC 6455 handshake, framing, fragmentation, Autobahn fail-fast UTF-8,
//! close-code, and hostile-fuzz verification tests for `ws-core`.

use bytes::{Bytes, BytesMut};
use ws_core::{
    DEFAULT_MAX_WS_FRAME_BYTES, OPCODE_BINARY, OPCODE_CLOSE, OPCODE_CONTINUATION, OPCODE_PING,
    OPCODE_PONG, OPCODE_TEXT, PartialTextValidator, RawWsFrame, WsCloseFrame, WsConfig, WsError,
    WsHandshakeError, WsMessage, WsMessageAssembler, compute_websocket_accept,
    decode_close_payload, decode_ws_frame, encode_client_handshake_request, encode_ws_frame,
    encode_ws_message, find_http_header_end, is_valid_close_code,
    validate_client_handshake_headers, validate_server_handshake_response, verify_websocket_accept,
};

#[test]
fn rfc6455_official_accept_vector_and_handshake_validation() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let expected = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    assert_eq!(compute_websocket_accept(key), expected);
    assert!(verify_websocket_accept(key, expected));
    assert!(!verify_websocket_accept(key, "wrong"));

    let ok_headers = [
        ("Host", "example.com"),
        ("Upgrade", "WebSocket"),
        ("Connection", "keep-alive, Upgrade"),
        ("Sec-WebSocket-Key", key),
        ("Sec-WebSocket-Version", "13"),
    ];
    assert_eq!(
        validate_client_handshake_headers(ok_headers),
        Ok(expected.to_owned())
    );

    assert_eq!(
        validate_client_handshake_headers([
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Key", key),
            ("Sec-WebSocket-Version", "13"),
        ]),
        Err(WsHandshakeError::MissingUpgradeHeader)
    );
    assert_eq!(
        validate_client_handshake_headers([
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Key", key),
            ("Sec-WebSocket-Version", "13"),
        ]),
        Err(WsHandshakeError::MissingConnectionUpgrade)
    );
    assert_eq!(
        validate_client_handshake_headers([
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Key", key),
            ("Sec-WebSocket-Version", "8"),
        ]),
        Err(WsHandshakeError::UnsupportedVersion)
    );
    assert_eq!(
        validate_client_handshake_headers([
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Version", "13"),
        ]),
        Err(WsHandshakeError::MissingSecWebSocketKey)
    );

    let req = encode_client_handshake_request(
        "127.0.0.1:8080",
        "/ws/chat",
        key,
        &[("Authorization", "Bearer tok")],
    )
    .expect("valid request");
    assert!(req.starts_with("GET /ws/chat HTTP/1.1\r\n"));
    assert!(req.ends_with("\r\n\r\n"));
    assert!(find_http_header_end(req.as_bytes()).is_some());

    assert!(matches!(
        encode_client_handshake_request("bad\r\nhost", "/ws", key, &[]),
        Err(WsHandshakeError::InvalidRequestParameter(_))
    ));
    assert!(matches!(
        encode_client_handshake_request("ok", "/ws HTTP/1.1", key, &[]),
        Err(WsHandshakeError::InvalidRequestParameter(_))
    ));
    assert!(matches!(
        encode_client_handshake_request("ok", "/ws", key, &[("X-Bad", "v\r\nEvil: 1")]),
        Err(WsHandshakeError::InvalidRequestParameter(_))
    ));

    let resp_ok = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {expected}\r\n\r\n"
    );
    assert_eq!(
        validate_server_handshake_response(resp_ok.as_bytes(), expected),
        Ok(())
    );
    assert!(matches!(
        validate_server_handshake_response(b"HTTP/1.1 403 Forbidden\r\n\r\n", expected),
        Err(WsHandshakeError::RejectedStatus(_))
    ));
    assert_eq!(
        validate_server_handshake_response(
            b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: bad\r\n\r\n",
            expected
        ),
        Err(WsHandshakeError::InvalidAcceptHeader)
    );
}

#[test]
fn frame_length_tiers_masking_and_protocol_violations() {
    let mask = [0x37, 0xFA, 0x21, 0x3D];
    for len in [0usize, 1, 125, 126, 127, 1024, 65_535, 65_536] {
        let payload: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
        for use_mask in [Some(mask), None] {
            let wire = encode_ws_frame(true, OPCODE_BINARY, use_mask, &payload);
            let mut buf = BytesMut::from(wire.as_slice());
            let frame = decode_ws_frame(&mut buf, use_mask.is_some(), DEFAULT_MAX_WS_FRAME_BYTES)
                .expect("decode valid frame")
                .expect("complete frame");
            assert!(buf.is_empty());
            assert!(frame.fin);
            assert_eq!(frame.opcode, OPCODE_BINARY);
            assert_eq!(frame.masked, use_mask.is_some());
            assert_eq!(frame.payload.as_ref(), payload.as_slice());
        }
    }

    let unmasked = encode_ws_frame(true, OPCODE_TEXT, None, b"hi");
    let mut b1 = BytesMut::from(unmasked.as_slice());
    assert!(matches!(
        decode_ws_frame(&mut b1, true, 1024),
        Err(WsError::Protocol(_))
    ));

    let masked = encode_ws_frame(true, OPCODE_TEXT, Some(mask), b"hi");
    let mut b2 = BytesMut::from(masked.as_slice());
    assert!(matches!(
        decode_ws_frame(&mut b2, false, 1024),
        Err(WsError::Protocol(_))
    ));

    let mut rsv = BytesMut::from(&[0xC1u8, 0x80, 0, 0, 0, 0][..]);
    assert!(matches!(
        decode_ws_frame(&mut rsv, true, 1024),
        Err(WsError::Protocol(_))
    ));

    let mut bad_op = BytesMut::from(&[0x83u8, 0x80, 0, 0, 0, 0][..]);
    assert!(matches!(
        decode_ws_frame(&mut bad_op, true, 1024),
        Err(WsError::Protocol(_))
    ));

    let mut frag_ping = BytesMut::from(&[0x09u8, 0x80, 0, 0, 0, 0][..]);
    assert!(matches!(
        decode_ws_frame(&mut frag_ping, true, 1024),
        Err(WsError::Protocol(_))
    ));

    let mut big_ping = BytesMut::from(&[0x89u8, 0xFE, 0x00, 0x7E][..]);
    assert!(matches!(
        decode_ws_frame(&mut big_ping, true, 1024),
        Err(WsError::Protocol(_))
    ));

    let mut msb64 = BytesMut::from(&[0x82u8, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 1][..]);
    assert!(matches!(
        decode_ws_frame(&mut msb64, true, 1024),
        Err(WsError::Protocol(_))
    ));

    let mut too_large = BytesMut::from(&[0x82u8, 0xFE, 0x04, 0x01][..]);
    assert!(matches!(
        decode_ws_frame(&mut too_large, true, 1024),
        Err(WsError::PayloadTooLarge)
    ));
}

#[test]
fn close_codes_utf8_clamping_and_fragmentation_with_interleaved_controls() {
    for invalid in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 1100, 2999, 5000] {
        assert!(!is_valid_close_code(invalid));
        assert!(matches!(
            decode_close_payload(&invalid.to_be_bytes()),
            Err(WsError::Protocol(_))
        ));
    }
    for valid in [1000u16, 1001, 1002, 1003, 1007, 1011, 1014, 3000, 4999] {
        assert!(is_valid_close_code(valid));
        assert_eq!(
            decode_close_payload(&valid.to_be_bytes()).expect("valid code"),
            Some(WsCloseFrame::new(valid, ""))
        );
    }
    assert_eq!(decode_close_payload(&[]).expect("empty close"), None);
    let mut close_asm = WsMessageAssembler::new(1024);
    assert_eq!(
        close_asm
            .push(RawWsFrame {
                fin: true,
                opcode: OPCODE_CLOSE,
                masked: true,
                payload: Bytes::copy_from_slice(&1000u16.to_be_bytes()),
            })
            .expect("assemble close frame"),
        Some(WsMessage::Close(Some(WsCloseFrame::new(1000, ""))))
    );
    assert!(matches!(
        decode_close_payload(&[0x03]),
        Err(WsError::Protocol(_))
    ));
    assert!(matches!(
        decode_close_payload(&[0x03, 0xE8, 0xFF, 0xFE]),
        Err(WsError::InvalidUtf8)
    ));

    let long_emoji_reason = "\u{1F680}".repeat(40);
    let encoded_close = encode_ws_message(
        &WsMessage::Close(Some(WsCloseFrame::new(1000, long_emoji_reason))),
        None,
    );
    let mut cbuf = BytesMut::from(encoded_close.as_slice());
    let cframe = decode_ws_frame(&mut cbuf, false, 1024)
        .expect("decode close")
        .expect("frame");
    assert!(cframe.payload.len() <= 125);
    let decoded_close = decode_close_payload(&cframe.payload)
        .expect("valid UTF-8 after truncation")
        .expect("close payload");
    assert_eq!(decoded_close.code, 1000);
    assert!(decoded_close.reason.len() <= 123);

    let mut asm = WsMessageAssembler::new(1024);
    let rocket = "\u{1F680}".as_bytes();
    assert_eq!(
        asm.push(RawWsFrame {
            fin: false,
            opcode: OPCODE_TEXT,
            masked: true,
            payload: Bytes::copy_from_slice(&[b'h', b'i', rocket[0], rocket[1]]),
        })
        .expect("first fragment"),
        None
    );
    assert!(asm.is_pending_text());
    assert_eq!(asm.pending_utf8_tail(), &rocket[..2]);
    assert_eq!(
        asm.push(RawWsFrame {
            fin: true,
            opcode: OPCODE_PING,
            masked: true,
            payload: Bytes::from_static(b"p"),
        })
        .expect("interleaved ping"),
        Some(WsMessage::Ping(Bytes::from_static(b"p")))
    );
    assert_eq!(
        asm.push(RawWsFrame {
            fin: true,
            opcode: OPCODE_PONG,
            masked: true,
            payload: Bytes::from_static(b"q"),
        })
        .expect("interleaved pong"),
        Some(WsMessage::Pong(Bytes::from_static(b"q")))
    );
    assert_eq!(
        asm.push(RawWsFrame {
            fin: true,
            opcode: OPCODE_CONTINUATION,
            masked: true,
            payload: Bytes::copy_from_slice(&rocket[2..]),
        })
        .expect("final fragment"),
        Some(WsMessage::Text(String::from("hi\u{1F680}")))
    );
    assert!(!asm.has_pending());

    assert!(matches!(
        asm.push(RawWsFrame {
            fin: true,
            opcode: OPCODE_CONTINUATION,
            masked: true,
            payload: Bytes::from_static(b"stray"),
        }),
        Err(WsError::Protocol(_))
    ));
}

#[test]
fn autobahn_partial_frame_fail_fast_utf8_validation() {
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut asm = WsMessageAssembler::new(4096);
    let mut partial = PartialTextValidator::new();

    let mut bad_frame = encode_ws_frame(true, OPCODE_TEXT, Some(mask), b"hello\xFFworld12345");
    bad_frame.truncate(bad_frame.len() - 6);
    assert!(matches!(
        partial.check_partial(&bad_frame, true, &asm),
        Err(WsError::InvalidUtf8)
    ));
    partial.reset();

    let first_half = [0xF0u8, 0x9F];
    assert_eq!(
        asm.push(RawWsFrame {
            fin: false,
            opcode: OPCODE_TEXT,
            masked: true,
            payload: Bytes::copy_from_slice(&first_half),
        })
        .expect("valid incomplete prefix"),
        None
    );
    let mut bad_cont = encode_ws_frame(
        false,
        OPCODE_CONTINUATION,
        Some(mask),
        &[0x20, b'a', b'b', b'c'],
    );
    bad_cont.truncate(bad_cont.len() - 2);
    assert!(matches!(
        partial.check_partial(&bad_cont, true, &asm),
        Err(WsError::InvalidUtf8)
    ));

    assert_eq!(WsError::PayloadTooLarge.close_code(), 1009);
    assert_eq!(WsError::InvalidUtf8.close_code(), 1007);
    assert_eq!(WsError::Protocol("x".into()).close_code(), 1002);
    let cfg = WsConfig::default()
        .with_max_frame_bytes(512)
        .with_max_message_bytes(2048)
        .with_outbound_capacity(0)
        .with_ping_interval(None)
        .with_auto_pong(false);
    assert_eq!(cfg.outbound_capacity, 1);
    assert!(!cfg.auto_pong);
}

#[test]
fn hostile_fuzz_decoder_assembler_and_partial_validator_never_panic() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u8 = || -> u8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    for iter in 0..5_000usize {
        let len = (next_u8() as usize) % 64;
        let mut raw = BytesMut::with_capacity(len);
        for _ in 0..len {
            raw.extend_from_slice(&[next_u8()]);
        }
        let require_masked = (iter & 1) == 0;
        let mut asm = WsMessageAssembler::new(256);
        let mut partial = PartialTextValidator::new();
        let _ = partial.check_partial(&raw, require_masked, &asm);
        let mut steps = 0usize;
        while !raw.is_empty() && steps < 8 {
            steps += 1;
            match decode_ws_frame(&mut raw, require_masked, 128) {
                Ok(Some(frame)) => {
                    partial.reset();
                    let _ = asm.push(frame);
                }
                Ok(None) => {
                    let _ = partial.check_partial(&raw, require_masked, &asm);
                    break;
                }
                Err(_) => {
                    partial.reset();
                    break;
                }
            }
        }
        let _ = decode_close_payload(&raw);
    }
}
