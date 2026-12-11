//! Chaos protection for client Initial packets (Porta patch)
//!
//! This follows Chrome's QUIC stack (`QuicPacketCreator::MultiPacketChaosProtect` and
//! `QuicChaosProtector`). A ClientHello too large for one packet is split so that the first
//! packet carries the hello's fixed header and first extension along with its end, leaving the
//! middle to later packets. Each Initial packet carrying CRYPTO data then has that data cut into
//! more frames, PING frames added, the free space spread as PADDING between frames, and the
//! frames shuffled, filling the packet.
//!
//! Firefox's QUIC stack instead slices the ClientHello at the middle of its server name
//! (`neqo_transport::crypto::CryptoStreams::write_frame`): the first packet carries the part
//! after the cut, trimmed from its start, then the part before it, sized so that the hello
//! spreads evenly across packets, and later packets carry the rest in order.

use bytes::Bytes;
use rand::{RngExt, rngs::StdRng};

use super::{SentFrames, spaces::PacketSpace, stats::FrameStats};
use crate::{VarInt, coding::BufMutExt, frame};

enum Item {
    Crypto(frame::Crypto),
    Ping,
    Padding(usize),
}

/// The encoded size of a CRYPTO frame header for data at `offset` of `len` bytes
fn overhead(offset: u64, len: usize) -> usize {
    1 + VarInt::from_u64(offset).map_or(8, |x| x.size())
        + VarInt::from_u64(len as u64).map_or(8, |x| x.size())
}

/// Maximum byte end offset for a decoy CRYPTO frame so it stays well below
/// quinn-proto's 16 KiB `crypto_buffer_size` (and conservative RFC 9000 servers).
const DECOY_CRYPTO_MAX_END: u64 = 12_288;

/// Builds a single bounded high-offset decoy CRYPTO frame for the very first
/// Initial flight (`pending.len() == 1 && pending[0].offset == 0`).
///
/// The offset is placed `1024..=2048` bytes past the end of the real
/// ClientHello and capped so `offset + len <= DECOY_CRYPTO_MAX_END`. Returns
/// `None` if this is not the first flight or the ClientHello is already too
/// large to leave a safe gap below [`DECOY_CRYPTO_MAX_END`].
fn build_decoy_crypto(rng: &mut StdRng, space: &PacketSpace) -> Option<frame::Crypto> {
    let pending = &space.pending.crypto;
    if pending.len() != 1 || pending[0].offset != 0 {
        return None;
    }
    let total_hello_len = pending[0].data.len() as u64;
    let decoy_len = rng.random_range(24..=48_usize);
    // Reserve space for a potential HelloRetryRequest second ClientHello before
    // placing the decoy offset, while staying well under 16 KiB crypto_buffer_size.
    let min_offset = total_hello_len.saturating_mul(2).saturating_add(1024);
    let max_offset = DECOY_CRYPTO_MAX_END.checked_sub(decoy_len as u64)?;
    if min_offset > max_offset {
        return None;
    }
    let upper = min_offset.saturating_add(1024).min(max_offset);
    let offset = rng.random_range(min_offset..=upper);
    let mut payload = vec![0_u8; decoy_len];
    rng.fill(&mut payload[..]);
    Some(frame::Crypto {
        offset,
        data: Bytes::from(payload),
    })
}

/// Emits one non-retransmitted decoy CRYPTO frame before regular Initial CRYPTO
/// frames when neither `chaos_protection` nor `sni_slicing` handled the packet.
pub(super) fn emit_decoy_crypto(
    rng: &mut StdRng,
    space: &PacketSpace,
    stats: &mut FrameStats,
    buf: &mut Vec<u8>,
    max_size: usize,
) -> bool {
    let Some(budget) = max_size.checked_sub(buf.len()) else {
        return false;
    };
    let Some(decoy) = build_decoy_crypto(rng, space) else {
        return false;
    };
    let decoy_cost = overhead(decoy.offset, decoy.data.len()) + decoy.data.len();
    // Leave at least room for one real CRYPTO frame in the same packet.
    if budget <= decoy_cost + frame::Crypto::SIZE_BOUND + 16 {
        return false;
    }
    decoy.encode(buf);
    stats.crypto += 1;
    true
}

/// Writes the pending CRYPTO data of a client Initial packet with chaos protection
///
/// `max_size` is where the packet's frames must end; the frames fill the packet to it. Returns
/// `false`, writing nothing, if there is too little room, leaving the caller to write the data
/// as usual.
pub(super) fn populate_crypto(
    rng: &mut StdRng,
    space: &mut PacketSpace,
    sent: &mut SentFrames,
    stats: &mut FrameStats,
    buf: &mut Vec<u8>,
    max_size: usize,
    decoy_crypto: bool,
) -> bool {
    let Some(budget) = max_size.checked_sub(buf.len()) else {
        return false;
    };
    if budget <= frame::Crypto::SIZE_BOUND {
        return false;
    }

    let decoy = if decoy_crypto {
        build_decoy_crypto(rng, space).filter(|frame| {
            let cost = overhead(frame.offset, frame.data.len()) + frame.data.len();
            budget > cost + frame::Crypto::SIZE_BOUND + 16
        })
    } else {
        None
    };
    let decoy_cost = decoy
        .as_ref()
        .map_or(0, |f| overhead(f.offset, f.data.len()) + f.data.len());
    let crypto_budget = budget - decoy_cost;

    let mut items = match split_across_packets(rng, space, crypto_budget) {
        Some(items) => items,
        None => take_crypto(space, crypto_budget),
    };
    let used: usize = items
        .iter()
        .map(|item| match item {
            Item::Crypto(crypto) => overhead(crypto.offset, crypto.data.len()) + crypto.data.len(),
            _ => 0,
        })
        .sum();
    let mut remaining = crypto_budget - used;
    if remaining > 0 {
        split_crypto(rng, &mut items, &mut remaining);
        for _ in 0..rng.random_range(2..=10_usize).min(remaining) {
            items.push(Item::Ping);
            remaining -= 1;
        }
        items = spread_padding(rng, items, &mut remaining);
        for i in (1..items.len()).rev() {
            items.swap(i, rng.random_range(0..=i));
        }
    }

    // Emit any decoy CRYPTO frame BEFORE all real CRYPTO frames so receivers
    // always observe it while still in Initial encryption level, and never
    // queue it in `sent.retransmits`.
    if let Some(decoy) = decoy {
        decoy.encode(buf);
        stats.crypto += 1;
    }

    for item in items {
        match item {
            Item::Crypto(crypto) => {
                crypto.encode(buf);
                stats.crypto += 1;
                sent.retransmits.get_or_create().crypto.push_back(crypto);
            }
            Item::Ping => {
                buf.write(frame::FrameType::PING);
                stats.ping += 1;
            }
            Item::Padding(len) => buf.resize(buf.len() + len, 0),
        }
    }
    true
}

/// Takes the start and end of a ClientHello too large for this packet, leaving its middle for
/// later packets, or returns `None` when the hello fits or has already been partly sent
fn split_across_packets(
    rng: &mut StdRng,
    space: &mut PacketSpace,
    budget: usize,
) -> Option<Vec<Item>> {
    let pending = &mut space.pending.crypto;
    if pending.len() != 1 || pending[0].offset != 0 {
        return None;
    }
    let total = pending[0].data.len();
    let min_frame = overhead(total as u64 - 1, total);
    let first_packet = budget.checked_sub(2 * min_frame)?;
    if total <= first_packet {
        return None;
    }
    // A later packet's header is a byte longer for its two-byte packet number.
    let other_packets = budget.checked_sub(1 + min_frame)?;
    let occupied = other_packets.checked_sub(first_packet)?;
    let packets = (total + occupied).div_ceil(other_packets);
    let in_other_packets = (total + occupied).div_ceil(packets);
    let in_first_packet = in_other_packets.checked_sub(occupied)?;
    // The fixed header and the first extension's type and length take 55 bytes with three
    // cipher suites; Chrome adds up to 31 for good measure.
    let first_len = 55 + rng.random_range(0..32_usize);
    if total <= first_len || in_first_packet <= first_len {
        return None;
    }
    let last_len = in_first_packet - first_len;

    let mut hello = pending.pop_front().unwrap().data;
    let last = hello.split_off(total - last_len);
    let middle = hello.split_off(first_len);
    pending.push_back(frame::Crypto {
        offset: first_len as u64,
        data: middle,
    });
    Some(vec![
        Item::Crypto(frame::Crypto {
            offset: 0,
            data: hello,
        }),
        Item::Crypto(frame::Crypto {
            offset: (total - last_len) as u64,
            data: last,
        }),
    ])
}

/// Takes as much pending CRYPTO data as fits `budget`
fn take_crypto(space: &mut PacketSpace, budget: usize) -> Vec<Item> {
    let mut items = Vec::new();
    let mut left = budget;
    while left > frame::Crypto::SIZE_BOUND {
        let Some(mut crypto) = space.pending.crypto.pop_front() else {
            break;
        };
        // Reserve two bytes for the length, enough for any frame in a packet.
        let room = left - 1 - VarInt::from_u64(crypto.offset).map_or(8, |x| x.size()) - 2;
        let len = crypto.data.len().min(room);
        let data: Bytes = crypto.data.split_to(len);
        left -= overhead(crypto.offset, len) + len;
        let taken = frame::Crypto {
            offset: crypto.offset,
            data,
        };
        if !crypto.data.is_empty() {
            crypto.offset += len as u64;
            space.pending.crypto.push_front(crypto);
        }
        items.push(Item::Crypto(taken));
    }
    items
}

/// Splits random CRYPTO frames in two, paying for the extra headers out of `remaining`
fn split_crypto(rng: &mut StdRng, items: &mut Vec<Item>, remaining: &mut usize) {
    let (start, end) = items.iter().fold((u64::MAX, 0), |(start, end), item| match item {
        Item::Crypto(crypto) => (
            start.min(crypto.offset),
            end.max(crypto.offset + crypto.data.len() as u64),
        ),
        _ => (start, end),
    });
    let max_added = overhead(end, (end - start) as usize);
    for _ in 0..rng.random_range(2..=10_usize) {
        if *remaining < max_added {
            break;
        }
        let index = rng.random_range(0..items.len());
        let Item::Crypto(crypto) = &mut items[index] else {
            continue;
        };
        if crypto.data.len() <= 1 {
            continue;
        }
        let old = overhead(crypto.offset, crypto.data.len());
        let keep = rng.random_range(1..crypto.data.len());
        let tail = frame::Crypto {
            offset: crypto.offset + keep as u64,
            data: crypto.data.split_off(keep),
        };
        let added = overhead(crypto.offset, keep) + overhead(tail.offset, tail.data.len()) - old;
        *remaining -= added;
        items.push(Item::Crypto(tail));
    }
}

/// Inserts random runs of padding before frames, and the rest at the end
fn spread_padding(rng: &mut StdRng, items: Vec<Item>, remaining: &mut usize) -> Vec<Item> {
    let mut spread = Vec::with_capacity(items.len() * 2 + 1);
    for item in items {
        let len = rng.random_range(0..=*remaining);
        if len > 0 {
            spread.push(Item::Padding(len));
            *remaining -= len;
        }
        spread.push(item);
    }
    if *remaining > 0 {
        spread.push(Item::Padding(*remaining));
        *remaining = 0;
    }
    spread
}

/// Writes the start of a ClientHello sliced at its server name, as Firefox does
///
/// Returns `false`, writing nothing, unless the pending CRYPTO data is a whole unsent hello with
/// a server name.
pub(super) fn populate_sliced(
    rng: &mut StdRng,
    space: &mut PacketSpace,
    sent: &mut SentFrames,
    stats: &mut FrameStats,
    buf: &mut Vec<u8>,
    max_size: usize,
    decoy_crypto: bool,
) -> bool {
    let Some(budget) = max_size.checked_sub(buf.len()) else {
        return false;
    };
    let decoy = if decoy_crypto {
        build_decoy_crypto(rng, space).filter(|frame| {
            let cost = overhead(frame.offset, frame.data.len()) + frame.data.len();
            budget > cost + frame::Crypto::SIZE_BOUND + 16
        })
    } else {
        None
    };
    let decoy_cost = decoy
        .as_ref()
        .map_or(0, |f| overhead(f.offset, f.data.len()) + f.data.len());
    let crypto_budget = budget - decoy_cost;

    let pending = &mut space.pending.crypto;
    if pending.len() != 1 || pending[0].offset != 0 {
        return false;
    }
    let hello = pending[0].data.clone();
    let Some(sni) = find_sni(&hello) else {
        return false;
    };
    let total = hello.len();
    let mid = (sni.start + sni.end) / 2;
    let limit = total / total.div_ceil(crypto_budget);
    let (mut left, mut right) = ((0, mid), (mid, total));
    if mid + (total - mid) <= limit {
        // Both halves fit: they are only swapped.
    } else if mid <= limit {
        right.0 = total - (limit - mid);
    } else if total - mid <= limit {
        left.1 = limit - (total - mid);
    } else {
        left.1 = limit / 2;
        right.1 = mid + limit / 2;
    }
    let chunks = [right, left];
    let needed: usize = chunks
        .iter()
        .map(|(start, end)| overhead(*start as u64, end - start) + end - start)
        .sum();
    if needed > crypto_budget {
        return false;
    }

    pending.clear();
    // Emit decoy CRYPTO frame before real sliced CRYPTO frames so the server
    // processes it while still in Initial space, and never queue for retransmit.
    if let Some(decoy) = decoy {
        decoy.encode(buf);
        stats.crypto += 1;
    }
    for (start, end) in chunks {
        let crypto = frame::Crypto {
            offset: start as u64,
            data: hello.slice(start..end),
        };
        crypto.encode(buf);
        stats.crypto += 1;
        sent.retransmits.get_or_create().crypto.push_back(crypto);
    }
    // Queue what is left in order.
    let mut unsent = vec![(left.1, right.0)];
    if right.1 < total {
        unsent.push((right.1, total));
    }
    for (start, end) in unsent {
        if start < end {
            pending.push_back(frame::Crypto {
                offset: start as u64,
                data: hello.slice(start..end),
            });
        }
    }
    true
}

/// The byte range of the host name in a ClientHello's server name extension
fn find_sni(hello: &[u8]) -> Option<std::ops::Range<usize>> {
    fn u16_at(data: &[u8], at: usize) -> Option<usize> {
        Some(usize::from(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?])))
    }
    if *hello.first()? != 1 {
        return None;
    }
    // Type, length, version and random, then the session ID, cipher suites and compression.
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(*hello.get(at)?);
    at += 2 + u16_at(hello, at)?;
    at += 1 + usize::from(*hello.get(at)?);
    at += 2;
    while at + 4 <= hello.len() {
        let kind = u16_at(hello, at)?;
        let len = u16_at(hello, at + 2)?;
        if kind == 0 {
            // List length, name type and host name length precede the name.
            let start = at + 4 + 5;
            let end = start + u16_at(hello, at + 4 + 3)?;
            return (end <= hello.len()).then_some(start..end);
        }
        at += 4 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn sample_hello_with_sni(host: &str) -> Bytes {
        let mut ext_sni = Vec::new();
        let host_bytes = host.as_bytes();
        let list_len = (3 + host_bytes.len()) as u16;
        ext_sni.extend_from_slice(&0_u16.to_be_bytes());
        ext_sni.extend_from_slice(&(2 + list_len).to_be_bytes());
        ext_sni.extend_from_slice(&list_len.to_be_bytes());
        ext_sni.push(0);
        ext_sni.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        ext_sni.extend_from_slice(host_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2_u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(ext_sni.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_sni);
        // Pad out to realistic ClientHello size (~512 bytes) inside a custom extension.
        let mut msg = Vec::new();
        msg.push(1); // ClientHello
        let len = body.len();
        msg.push(((len >> 16) & 0xff) as u8);
        msg.push(((len >> 8) & 0xff) as u8);
        msg.push((len & 0xff) as u8);
        msg.extend_from_slice(&body);
        Bytes::from(msg)
    }

    fn parse_crypto_frames(buf: &[u8]) -> Vec<frame::Crypto> {
        let mut frames = Vec::new();
        let mut cursor = Bytes::copy_from_slice(buf);
        let iter = frame::Iter::new(cursor.split_to(cursor.len())).unwrap();
        for f in iter {
            if let frame::Frame::Crypto(c) = f.unwrap() {
                frames.push(c);
            }
        }
        frames
    }

    #[test]
    fn decoy_crypto_bounds_and_non_retransmission() {
        let hello = sample_hello_with_sni("edge.porta.example");
        let hello_len = hello.len() as u64;
        let mut rng = StdRng::seed_from_u64(7);

        let mut space = PacketSpace::new(crate::Instant::now());
        space.pending.crypto.push_back(frame::Crypto {
            offset: 0,
            data: hello.clone(),
        });
        let decoy = build_decoy_crypto(&mut rng, &space).expect("decoy frame built");
        assert!(decoy.offset >= hello_len * 2 + 1024);
        assert!(decoy.offset + decoy.data.len() as u64 <= DECOY_CRYPTO_MAX_END);
        assert!((24..=48).contains(&decoy.data.len()));

        let mut sent = SentFrames::default();
        let mut stats = FrameStats::default();
        let mut buf = Vec::new();
        assert!(populate_crypto(
            &mut rng,
            &mut space,
            &mut sent,
            &mut stats,
            &mut buf,
            1200,
            true,
        ));
        let wire_frames = parse_crypto_frames(&buf);
        assert!(
            wire_frames.len() >= 2,
            "expected decoy + at least one real CRYPTO frame"
        );
        // First CRYPTO frame on wire must be the high-offset decoy.
        assert!(wire_frames[0].offset >= hello_len * 2 + 1024);
        // Retransmit queue must never include the decoy frame.
        let retransmits = &sent.retransmits.get_or_create().crypto;
        assert!(retransmits.iter().all(|c| c.offset < hello_len));
        // Reassembling real frames reproduces the exact ClientHello.
        let mut real_frames: Vec<_> = wire_frames[1..].to_vec();
        real_frames.sort_by_key(|c| c.offset);
        let reassembled: Vec<u8> = real_frames.into_iter().flat_map(|c| c.data).collect();
        assert_eq!(reassembled, hello.as_ref());
    }

    #[test]
    fn decoy_crypto_disabled_emits_only_real_frames() {
        let hello = sample_hello_with_sni("edge.porta.example");
        let hello_len = hello.len() as u64;
        let mut rng = StdRng::seed_from_u64(99);
        let mut space = PacketSpace::new(crate::Instant::now());
        space.pending.crypto.push_back(frame::Crypto {
            offset: 0,
            data: hello.clone(),
        });
        let mut sent = SentFrames::default();
        let mut stats = FrameStats::default();
        let mut buf = Vec::new();
        assert!(populate_crypto(
            &mut rng,
            &mut space,
            &mut sent,
            &mut stats,
            &mut buf,
            1200,
            false,
        ));
        let wire_frames = parse_crypto_frames(&buf);
        assert!(wire_frames.iter().all(|c| c.offset < hello_len));
    }

    #[test]
    fn populate_sliced_with_decoy_places_decoy_first_and_preserves_sni_split() {
        let hello = sample_hello_with_sni("edge.porta.example");
        let hello_len = hello.len() as u64;
        let mut rng = StdRng::seed_from_u64(42);
        let mut space = PacketSpace::new(crate::Instant::now());
        space.pending.crypto.push_back(frame::Crypto {
            offset: 0,
            data: hello.clone(),
        });
        let mut sent = SentFrames::default();
        let mut stats = FrameStats::default();
        let mut buf = Vec::new();
        assert!(populate_sliced(
            &mut rng,
            &mut space,
            &mut sent,
            &mut stats,
            &mut buf,
            1200,
            true,
        ));
        let wire_frames = parse_crypto_frames(&buf);
        assert_eq!(wire_frames.len(), 3);
        assert!(wire_frames[0].offset >= hello_len * 2 + 1024);
        assert!(wire_frames[1].offset > 0 && wire_frames[1].offset < hello_len);
        assert_eq!(wire_frames[2].offset, 0);
        assert!(
            sent.retransmits
                .get_or_create()
                .crypto
                .iter()
                .all(|c| c.offset < hello_len)
        );
    }

    #[test]
    fn decoy_crypto_skipped_for_non_initial_offset_or_oversized_hello() {
        let mut rng = StdRng::seed_from_u64(1);
        let mut space = PacketSpace::new(crate::Instant::now());
        space.pending.crypto.push_back(frame::Crypto {
            offset: 100,
            data: Bytes::from_static(&[1; 64]),
        });
        assert!(build_decoy_crypto(&mut rng, &space).is_none());

        space.pending.crypto.clear();
        space.pending.crypto.push_back(frame::Crypto {
            offset: 0,
            data: Bytes::from(vec![0xaa; 6000]),
        });
        assert!(build_decoy_crypto(&mut rng, &space).is_none());
    }
}
