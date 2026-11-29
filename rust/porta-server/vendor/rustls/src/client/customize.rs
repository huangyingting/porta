use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::enums::CipherSuite;
use crate::error::Error;
use crate::msgs::handshake::ClientHelloPayload;

/// Rewrites the wire form of each ClientHello before it is sent.
///
/// This is a Porta patch. The customizer sees the cipher suites and the
/// encoded extensions rustls would send, and may reorder, rewrite, add or
/// remove them. rustls still drives the handshake from its own state, so a
/// customizer must keep every extension rustls relies on (such as
/// `key_share`, `supported_versions` and the QUIC transport parameters)
/// semantically intact, and anything it adds must be safe for rustls to
/// ignore in the server's reply.
///
/// The customizer is called again for a second ClientHello after a
/// HelloRetryRequest, with [`ClientHelloParts::is_retry`] set and the same
/// client random, so it can derive identical choices for both hellos. It is
/// not called when real Encrypted Client Hello is in use.
pub trait ClientHelloCustomizer: fmt::Debug + Send + Sync {
    /// Edits `hello` in place.
    fn customize(&self, hello: &mut ClientHelloParts);
}

/// The customizable parts of a ClientHello.
pub struct ClientHelloParts {
    quic: bool,
    retry: bool,
    random: [u8; 32],
    key_exchanges: Vec<Box<dyn ActiveKeyExchange>>,
    /// Cipher suite codepoints, in the order they are offered.
    pub cipher_suites: Vec<u16>,
    /// Extensions in the order they are sent, as type and encoded body.
    ///
    /// `pre_shared_key` is never listed: rustls appends it last, after
    /// filling in its binders over the final encoding.
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ClientHelloParts {
    pub(crate) fn new(quic: bool, retry: bool, random: [u8; 32], hello: &ClientHelloPayload) -> Self {
        Self {
            quic,
            retry,
            random,
            key_exchanges: Vec::new(),
            cipher_suites: hello
                .cipher_suites
                .iter()
                .map(|suite| u16::from(*suite))
                .collect(),
            extensions: hello.extensions.encoded_without_psk(),
        }
    }

    /// Applies the edits to `hello`, returning the extra key exchanges started.
    pub(crate) fn apply(self, hello: &mut ClientHelloPayload) -> Vec<Box<dyn ActiveKeyExchange>> {
        hello.cipher_suites = self
            .cipher_suites
            .into_iter()
            .map(CipherSuite::from)
            .collect();
        hello.extensions.customized = Some(self.extensions);
        self.key_exchanges
    }

    /// Starts a key exchange in `group` and returns its public share.
    ///
    /// The customizer places the share in the `key_share` extension itself.
    /// If the server picks `group`, rustls completes this key exchange.
    pub fn start_key_exchange(&mut self, group: &'static dyn SupportedKxGroup) -> Result<Vec<u8>, Error> {
        let key_exchange = group.start()?;
        let share = key_exchange.pub_key().to_vec();
        self.key_exchanges.push(key_exchange);
        Ok(share)
    }

    /// Whether this hello is carried by QUIC.
    pub fn is_quic(&self) -> bool {
        self.quic
    }

    /// Whether this is the second hello, sent after a HelloRetryRequest.
    pub fn is_retry(&self) -> bool {
        self.retry
    }

    /// The hello's client random, identical for both hellos of a handshake.
    pub fn random(&self) -> &[u8; 32] {
        &self.random
    }

    /// The body of the extension of type `typ`, if present.
    pub fn extension(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, body)| body.as_slice())
    }
}

impl fmt::Debug for ClientHelloParts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientHelloParts")
            .field("quic", &self.quic)
            .field("retry", &self.retry)
            .field("cipher_suites", &self.cipher_suites)
            .field("extensions", &self.extensions)
            .field("key_exchanges", &self.key_exchanges.len())
            .finish()
    }
}
