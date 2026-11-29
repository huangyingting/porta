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
) -> bool {
    let Some(budget) = max_size.checked_sub(buf.len()) else {
        return false;
    };
    if budget <= frame::Crypto::SIZE_BOUND {
        return false;
    }

    let mut items = match split_across_packets(rng, space, budget) {
        Some(items) => items,
        None => take_crypto(space, budget),
    };
    let used: usize = items
        .iter()
        .map(|item| match item {
            Item::Crypto(crypto) => overhead(crypto.offset, crypto.data.len()) + crypto.data.len(),
            _ => 0,
        })
        .sum();
    let mut remaining = budget - used;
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
    space: &mut PacketSpace,
    sent: &mut SentFrames,
    stats: &mut FrameStats,
    buf: &mut Vec<u8>,
    max_size: usize,
) -> bool {
    let pending = &mut space.pending.crypto;
    if pending.len() != 1 || pending[0].offset != 0 {
        return false;
    }
    let Some(budget) = max_size.checked_sub(buf.len()) else {
        return false;
    };
    let hello = pending[0].data.clone();
    let Some(sni) = find_sni(&hello) else {
        return false;
    };
    let total = hello.len();
    let mid = (sni.start + sni.end) / 2;
    let limit = total / total.div_ceil(budget);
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
    if needed > budget {
        return false;
    }

    pending.clear();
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
