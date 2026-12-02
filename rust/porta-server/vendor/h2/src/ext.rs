//! Extensions specific to the HTTP/2 protocol.

use crate::hpack::BytesStr;

use bytes::Bytes;
use std::fmt;

/// Represents the `:protocol` pseudo-header used by
/// the [Extended CONNECT Protocol].
///
/// [Extended CONNECT Protocol]: https://datatracker.ietf.org/doc/html/rfc8441#section-4
#[derive(Clone, Eq, PartialEq)]
pub struct Protocol {
    value: BytesStr,
}

impl Protocol {
    /// Converts a static string to a protocol name.
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            value: BytesStr::from_static(value),
        }
    }

    /// Returns a str representation of the header.
    pub fn as_str(&self) -> &str {
        self.value.as_str()
    }

    pub(crate) fn try_from(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        Ok(Self {
            value: BytesStr::try_from(bytes)?,
        })
    }
}

impl<'a> From<&'a str> for Protocol {
    fn from(value: &'a str) -> Self {
        Self {
            value: BytesStr::from(value),
        }
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.value.as_ref()
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.value.fmt(f)
    }
}

/// How a client request's HEADERS frame is laid out (Porta patch).
///
/// Insert it into a request's extensions before sending the request. Without
/// it, pseudo-headers go in the order `:method`, `:scheme`, `:authority`,
/// `:path`, with no priority block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadersLayout {
    /// The order of the request pseudo-headers; `:protocol` follows them.
    pub pseudo_order: [PseudoHeader; 4],
    /// An RFC 7540 priority block to send in the HEADERS frame.
    pub priority: Option<HeadersPriority>,
    /// Grow the stream's receive window by this much right after its
    /// HEADERS frame, with a WINDOW_UPDATE.
    pub stream_window_increment: Option<u32>,
}

impl Default for HeadersLayout {
    fn default() -> Self {
        use PseudoHeader::*;
        Self {
            pseudo_order: [Method, Scheme, Authority, Path],
            priority: None,
            stream_window_increment: None,
        }
    }
}

/// A request pseudo-header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PseudoHeader {
    /// `:method`
    Method,
    /// `:scheme`
    Scheme,
    /// `:authority`
    Authority,
    /// `:path`
    Path,
}

/// An RFC 7540 stream priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadersPriority {
    /// The stream this one depends on; 0 is the root.
    pub dependency: u32,
    /// The weight, from 1 to 256.
    pub weight: u16,
    /// Whether the dependency is exclusive.
    pub exclusive: bool,
}
