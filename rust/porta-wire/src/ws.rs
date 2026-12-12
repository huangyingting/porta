//! Minimal, strict RFC 6455 WebSocket binary frame codec for `/v1/ws`.
//!
//! Used by Porta's CDN-compatible rescue transport so clients behind strict
//! middleboxes or IP blocks can reach a gateway through standard HTTP/1.1
//! `Upgrade: websocket` reverse proxies (such as Cloudflare Anycast + ECH).

use thiserror::Error;

pub const WS_TUNNEL_PATH: &str = "/v1/ws";
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Maximum payload accepted in a single WebSocket frame (64 KiB).
pub const MAX_WS_FRAME_PAYLOAD: usize = 64 << 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Opcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl Opcode {
    pub fn from_u8(value: u8) -> Result<Self, WsError> {
        match value {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            _ => Err(WsError::UnsupportedOpcode(value)),
        }
    }

    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: Opcode,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum WsError {
    #[error("reserved WebSocket header bits must be zero")]
    ReservedBitsSet,
    #[error("unsupported WebSocket opcode {0:#x}")]
    UnsupportedOpcode(u8),
    #[error("WebSocket control frame is fragmented or exceeds 125 bytes")]
    InvalidControlFrame,
    #[error("WebSocket frame mask bit violates peer role")]
    InvalidMaskBit,
    #[error("WebSocket frame uses non-minimal payload length encoding")]
    NonMinimalLength,
    #[error("WebSocket frame payload exceeds {MAX_WS_FRAME_PAYLOAD} bytes")]
    PayloadTooLarge,
    #[error("invalid WebSocket Close frame payload")]
    InvalidClosePayload,
}

/// Appends an RFC 6455 frame to `out`. Client-to-server frames MUST pass
/// `Some(mask)`; server-to-client frames MUST pass `None`.
pub fn encode_frame(
    opcode: Opcode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
    out: &mut Vec<u8>,
) -> Result<(), WsError> {
    if payload.len() > MAX_WS_FRAME_PAYLOAD {
        return Err(WsError::PayloadTooLarge);
    }
    if opcode.is_control() && payload.len() > 125 {
        return Err(WsError::InvalidControlFrame);
    }
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    out.reserve(14 + payload.len());
    out.push(0x80 | (opcode as u8));
    match payload.len() {
        len @ 0..=125 => out.push(mask_bit | (len as u8)),
        len @ 126..=65535 => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    if let Some(key) = mask {
        out.extend_from_slice(&key);
        let start = out.len();
        out.extend_from_slice(payload);
        apply_mask(&mut out[start..], key);
    } else {
        out.extend_from_slice(payload);
    }
    Ok(())
}

/// Attempts to decode one frame from `input`, returning `Ok(None)` when more
/// bytes are needed, or `Ok(Some((frame, consumed_bytes)))`.
pub fn decode_frame(
    input: &[u8],
    expect_masked: bool,
) -> Result<Option<(WsFrame, usize)>, WsError> {
    if input.len() < 2 {
        return Ok(None);
    }
    let b0 = input[0];
    let b1 = input[1];
    if b0 & 0x70 != 0 {
        return Err(WsError::ReservedBitsSet);
    }
    let fin = b0 & 0x80 != 0;
    let opcode = Opcode::from_u8(b0 & 0x0f)?;
    let masked = b1 & 0x80 != 0;
    if masked != expect_masked {
        return Err(WsError::InvalidMaskBit);
    }
    let len_code = b1 & 0x7f;
    if opcode.is_control() && (!fin || len_code > 125) {
        return Err(WsError::InvalidControlFrame);
    }
    let (payload_len, mut offset) = match len_code {
        0..=125 => (usize::from(len_code), 2),
        126 => {
            if input.len() < 4 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([input[2], input[3]]) as usize;
            if len < 126 {
                return Err(WsError::NonMinimalLength);
            }
            (len, 4)
        }
        127 => {
            if input.len() < 10 {
                return Ok(None);
            }
            let raw = u64::from_be_bytes(input[2..10].try_into().expect("8-byte length"));
            if raw < 65536 || (raw >> 63) != 0 {
                return Err(WsError::NonMinimalLength);
            }
            let len = usize::try_from(raw).map_err(|_| WsError::PayloadTooLarge)?;
            (len, 10)
        }
        _ => unreachable!(),
    };
    if payload_len > MAX_WS_FRAME_PAYLOAD {
        return Err(WsError::PayloadTooLarge);
    }
    let mask_key = if masked {
        if input.len() < offset + 4 {
            return Ok(None);
        }
        let key = [
            input[offset],
            input[offset + 1],
            input[offset + 2],
            input[offset + 3],
        ];
        offset += 4;
        Some(key)
    } else {
        None
    };
    if input.len() < offset + payload_len {
        return Ok(None);
    }
    let mut payload = input[offset..offset + payload_len].to_vec();
    if let Some(key) = mask_key {
        apply_mask(&mut payload, key);
    }
    if opcode == Opcode::Close {
        validate_close_payload(&payload)?;
    }
    Ok(Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        offset + payload_len,
    )))
}

fn validate_close_payload(payload: &[u8]) -> Result<(), WsError> {
    match payload.len() {
        0 => Ok(()),
        1 => Err(WsError::InvalidClosePayload),
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            let valid_code = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
            if !valid_code || std::str::from_utf8(&payload[2..]).is_err() {
                return Err(WsError::InvalidClosePayload);
            }
            Ok(())
        }
    }
}

pub fn apply_mask(bytes: &mut [u8], key: [u8; 4]) {
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte ^= key[index & 3];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_and_unmasked_frames_round_trip() {
        for length in [0_usize, 1, 125, 126, 1500, 32_768] {
            let payload: Vec<u8> = (0..length).map(|i| (i & 0xff) as u8).collect();
            let mut client_wire = Vec::new();
            encode_frame(
                Opcode::Binary,
                &payload,
                Some([0x12, 0x34, 0x56, 0x78]),
                &mut client_wire,
            )
            .unwrap();
            assert_eq!(
                decode_frame(&client_wire[..1], true).unwrap(),
                None,
                "partial header returns None"
            );
            assert_eq!(
                decode_frame(&client_wire, false),
                Err(WsError::InvalidMaskBit)
            );
            let (decoded, used) = decode_frame(&client_wire, true).unwrap().unwrap();
            assert_eq!(used, client_wire.len());
            assert!(decoded.fin);
            assert_eq!(decoded.opcode, Opcode::Binary);
            assert_eq!(decoded.payload, payload);

            let mut server_wire = Vec::new();
            encode_frame(Opcode::Binary, &payload, None, &mut server_wire).unwrap();
            let (decoded_srv, used_srv) = decode_frame(&server_wire, false).unwrap().unwrap();
            assert_eq!(used_srv, server_wire.len());
            assert_eq!(decoded_srv.payload, payload);
        }
    }

    #[test]
    fn close_frames_validate_rfc6455_status_code_and_utf8_reason() {
        // Empty Close payload and 1000 + UTF-8 reason are valid.
        assert!(decode_frame(&[0x88, 0x00], false).unwrap().is_some());
        assert!(decode_frame(&[0x88, 0x04, 0x03, 0xe8, b'o', b'k'], false)
            .unwrap()
            .is_some());

        // 1-byte Close payload, wire-forbidden 1005/1006, and invalid UTF-8 reason are rejected.
        assert_eq!(
            decode_frame(&[0x88, 0x01, 0x00], false),
            Err(WsError::InvalidClosePayload)
        );
        assert_eq!(
            decode_frame(&[0x88, 0x02, 0x03, 0xed], false),
            Err(WsError::InvalidClosePayload)
        );
        assert_eq!(
            decode_frame(&[0x88, 0x03, 0x03, 0xe8, 0xff], false),
            Err(WsError::InvalidClosePayload)
        );
    }
}
