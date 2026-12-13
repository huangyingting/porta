//! Direct paths to other devices; see [`porta_wire::peer`] for the
//! protocol. The gateway connection's socket also carries the device's
//! QUIC connections to its peers, so the public address the gateway sees
//! for it is the one peers reach. Of each pair, the device with the lower
//! tunnel address connects; the other sends connection attempts of its own
//! only to open its NAT for the first, and accepts. Packets fall back to
//! the gateway whenever no direct path is up or a packet does not fit.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use porta_wire::peer::{Fingerprint, Peer, PEER_ALPN, PEER_SERVER_NAME};

use crate::fingerprint::Browser;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::Endpoint;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as RustlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{ClientError, Inbound, Lease, Routing};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long a path must last for its loss to be retried without delay.
const STABLE_LINK: Duration = Duration::from_secs(30);
/// How long a silent direct path lasts before packets return to the
/// gateway; keep-alives make silence mean the path broke.
const IDLE_TIMEOUT: Duration = Duration::from_secs(8);
const KEEP_ALIVE: Duration = Duration::from_secs(2);

/// A device reached directly rather than through the gateway.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectPeer {
    pub address: Ipv4Addr,
    /// Where the path goes: the peer's public UDP address.
    pub endpoint: SocketAddr,
}

impl std::fmt::Display for DirectPeer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} via {}", self.address, self.endpoint)
    }
}

/// A log line for a change in the tunnel's direct paths.
pub fn direct_summary(peers: &[DirectPeer]) -> String {
    if peers.is_empty() {
        return "direct paths: none; peers are reached through the gateway".to_owned();
    }
    let peers = peers.iter().map(ToString::to_string).collect::<Vec<_>>();
    format!("direct paths: {}", peers.join(", "))
}

/// The certificate this device presents to its peers, new for each tunnel.
struct Identity {
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    fingerprint: Fingerprint,
}

impl Identity {
    fn generate() -> Result<Self, ClientError> {
        let generated = rcgen::generate_simple_self_signed(vec![PEER_SERVER_NAME.to_owned()])
            .map_err(|error| ClientError::permanent(format!("create peer certificate: {error}")))?;
        let certificate = generated.cert.der().clone();
        Ok(Self {
            fingerprint: Sha256::digest(certificate.as_ref()).into(),
            key: PrivateKeyDer::Pkcs8(generated.signing_key.serialize_der().into()),
            certificate,
        })
    }
}

#[derive(Clone)]
struct PeerLink {
    connection: quinn::Connection,
    peer_mtu: Option<u16>,
}

struct AdmitGuard<'a> {
    admitting: &'a Mutex<HashSet<Ipv4Addr>>,
    address: Ipv4Addr,
}

impl Drop for AdmitGuard<'_> {
    fn drop(&mut self) {
        self.admitting
            .lock()
            .expect("peer admit lock poisoned")
            .remove(&self.address);
    }
}

/// The tunnel's direct paths.
pub(super) struct Peers {
    /// Live paths by the peer's tunnel addresses.
    links: RwLock<HashMap<IpAddr, PeerLink>>,
    /// Incoming handshakes currently in progress, bounded to one per peer.
    admitting: Mutex<HashSet<Ipv4Addr>>,
    /// Devices the gateway listed, by tunnel address, with the token that
    /// ends their path.
    known: RwLock<HashMap<Ipv4Addr, (Peer, CancellationToken)>>,
    updates: watch::Sender<Vec<Peer>>,
    status: watch::Sender<Vec<DirectPeer>>,
    lease: Lease,
    routing: Routing,
    provider: Arc<CryptoProvider>,
    identity: Identity,
    inbound: mpsc::Sender<Inbound>,
    /// The browser whose QUIC handshake this side's connections copy.
    browser: Browser,
    /// What this side accepts: browser-shaped peers offer HTTP/3, older
    /// clients the Porta ALPN.
    server_alpn: Vec<Vec<u8>>,
}

impl Peers {
    /// Starts accepting and making direct paths on `endpoint`, and returns
    /// the fingerprint to offer the gateway.
    pub(super) fn start(
        endpoint: Endpoint,
        lease: Lease,
        routing: Routing,
        inbound: mpsc::Sender<Inbound>,
        browser: Browser,
        tasks: &TaskTracker,
        cancellation: CancellationToken,
    ) -> Result<(Arc<Self>, Fingerprint), ClientError> {
        let server_alpn = vec![b"h3".to_vec(), PEER_ALPN.to_vec()];
        Self::start_accepting(
            endpoint,
            lease,
            routing,
            inbound,
            browser,
            server_alpn,
            tasks,
            cancellation,
        )
    }

    /// Starts as [`Self::start`] does, accepting the `server_alpn` protocols.
    #[allow(clippy::too_many_arguments)]
    fn start_accepting(
        endpoint: Endpoint,
        lease: Lease,
        routing: Routing,
        inbound: mpsc::Sender<Inbound>,
        browser: Browser,
        server_alpn: Vec<Vec<u8>>,
        tasks: &TaskTracker,
        cancellation: CancellationToken,
    ) -> Result<(Arc<Self>, Fingerprint), ClientError> {
        let identity = Identity::generate()?;
        let fingerprint = identity.fingerprint;
        let peers = Arc::new(Self {
            links: RwLock::default(),
            admitting: Mutex::default(),
            known: RwLock::default(),
            updates: watch::channel(Vec::new()).0,
            status: watch::channel(Vec::new()).0,
            lease,
            routing,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            identity,
            inbound,
            browser,
            server_alpn,
        });
        // Every incoming connection is accepted with a configuration
        // pinned to the peer expected at its address.
        endpoint.set_server_config(Some(peers.server_config(None)?));
        let updates = peers.updates.subscribe();
        tasks.spawn(
            peers
                .clone()
                .manage(endpoint, updates, tasks.clone(), cancellation),
        );
        Ok((peers, fingerprint))
    }

    /// Replaces the gateway's list of peers.
    pub(super) fn update(&self, peers: Vec<Peer>) {
        self.updates.send_replace(peers);
    }

    /// Conservative fallback MTU cap for direct peer datagrams before the
    /// remote peer's MTU advertisement stream completes, preventing silent
    /// drops on heterogeneous-MTU peer links.
    const UNKNOWN_PEER_MTU: u16 = 1100;

    /// Sends `packet` directly when a path to `destination` is up and the
    /// packet fits both local/peer tunnel MTUs and the QUIC datagram budget.
    pub(super) fn send(&self, destination: IpAddr, packet: &[u8]) -> bool {
        if packet.len() > usize::from(self.lease.mtu) {
            return false;
        }
        let links = self.links.read().expect("peer links lock poisoned");
        let Some(link) = links.get(&destination) else {
            return false;
        };
        let remote_mtu = link.peer_mtu.unwrap_or(Self::UNKNOWN_PEER_MTU);
        if packet.len() > usize::from(remote_mtu) {
            return false;
        }
        link.connection
            .max_datagram_size()
            .is_some_and(|maximum| packet.len() <= maximum)
            && link
                .connection
                .send_datagram(Bytes::copy_from_slice(packet))
                .is_ok()
    }

    pub(super) fn status(&self) -> watch::Receiver<Vec<DirectPeer>> {
        self.status.subscribe()
    }

    async fn manage(
        self: Arc<Self>,
        endpoint: Endpoint,
        mut updates: watch::Receiver<Vec<Peer>>,
        tasks: TaskTracker,
        cancellation: CancellationToken,
    ) {
        let family_v6 = endpoint.local_addr().is_ok_and(|address| address.is_ipv6());
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => break,
                changed = updates.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let listed = updates.borrow_and_update().clone();
                    self.reconcile(listed, family_v6, &endpoint, &tasks, &cancellation);
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    self.clone().admit(incoming, &tasks);
                }
            }
        }
        for (_, token) in self
            .known
            .write()
            .expect("peer list lock poisoned")
            .values()
        {
            token.cancel();
        }
    }

    /// Follows a new peer list: paths to devices no longer listed, or
    /// listed differently, end; new devices get a path.
    fn reconcile(
        self: &Arc<Self>,
        listed: Vec<Peer>,
        family_v6: bool,
        endpoint: &Endpoint,
        tasks: &TaskTracker,
        cancellation: &CancellationToken,
    ) {
        let wanted = listed
            .into_iter()
            .filter(|peer| reachable(&self.lease, &self.routing, peer, family_v6))
            .map(|peer| (peer.address, peer))
            .collect::<HashMap<_, _>>();
        let mut known = self.known.write().expect("peer list lock poisoned");
        known.retain(|address, (peer, token)| {
            let keep = wanted.get(address) == Some(peer);
            if !keep {
                token.cancel();
            }
            keep
        });
        for (address, peer) in wanted {
            if known.contains_key(&address) {
                continue;
            }
            let token = cancellation.child_token();
            known.insert(address, (peer, token.clone()));
            tasks.spawn(self.clone().connect(endpoint.clone(), peer, token));
        }
    }

    fn dials(&self, peer: &Peer) -> bool {
        self.lease.address.addr() < peer.address
    }

    /// Keeps a path to `peer` up until `token` ends: connecting to it, or
    /// opening this side's NAT for its connections.
    async fn connect(self: Arc<Self>, endpoint: Endpoint, peer: Peer, token: CancellationToken) {
        let mut backoff = Duration::from_secs(1);
        // A peer running an older client accepts only the Porta ALPN.
        let mut legacy = false;
        while !token.is_cancelled() {
            if !self.dials(&peer) {
                if let Some(link) = self.link(&peer) {
                    tokio::select! {
                        _ = token.cancelled() => break,
                        _ = link.closed() => backoff = Duration::from_secs(1),
                    }
                    continue;
                }
            }
            // Like a browser dialing an address, send no server name.
            let attempt = self
                .client_config(peer.fingerprint, legacy, peer.endpoint.is_ipv6())
                .and_then(|config| {
                    endpoint
                        .connect_with(config, peer.endpoint, &peer.endpoint.ip().to_string())
                        .map_err(ClientError::unavailable)
                });
            match attempt {
                Ok(connecting) if self.dials(&peer) => {
                    // The handshake completes for this side before the peer
                    // has checked this side's certificate; both sides exchange
                    // their receive MTU on a unidirectional confirmation stream.
                    let connected = tokio::select! {
                        _ = token.cancelled() => break,
                        result = tokio::time::timeout(CONNECT_TIMEOUT, async {
                            let link = match connecting.await {
                                Ok(link) => link,
                                Err(error) => {
                                    legacy |= !legacy && rejects_alpn(&error);
                                    return None;
                                }
                            };
                            send_local_mtu(&link, self.lease.mtu).await?;
                            let peer_mtu = read_peer_mtu(&link).await?;
                            Some((link, peer_mtu))
                        }) => result,
                    };
                    if let Ok(Some((link, peer_mtu))) = connected {
                        let started = tokio::time::Instant::now();
                        self.carry(peer, link, peer_mtu, &token).await;
                        // Paths that fail right after connecting back off
                        // like failed attempts instead of redialling at once.
                        if started.elapsed() >= STABLE_LINK {
                            backoff = Duration::from_secs(1);
                            continue;
                        }
                    }
                }
                // The peer ignores this attempt; it only lets the peer's
                // own attempts through this side's NAT.
                Ok(connecting) => {
                    tokio::select! {
                        _ = token.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    drop(connecting);
                    if self.link(&peer).is_some() {
                        continue;
                    }
                }
                Err(_) => {}
            }
            tokio::select! {
                _ = token.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Accepts a connection only from the address the gateway listed for a
    /// peer that connects to this device, pinned to that peer's certificate.
    fn admit(self: Arc<Self>, incoming: quinn::Incoming, tasks: &TaskTracker) {
        let remote = canonical(incoming.remote_address());
        let expected = self
            .known
            .read()
            .expect("peer list lock poisoned")
            .values()
            .find(|(peer, _)| peer.endpoint == remote && !self.dials(peer))
            .cloned();
        let Some((peer, token)) = expected else {
            incoming.ignore();
            return;
        };
        {
            let mut admitting = self.admitting.lock().expect("peer admit lock poisoned");
            if !admitting.insert(peer.address) {
                incoming.ignore();
                return;
            }
        }
        let Ok(config) = self.server_config(Some(peer.fingerprint)) else {
            self.admitting
                .lock()
                .expect("peer admit lock poisoned")
                .remove(&peer.address);
            incoming.ignore();
            return;
        };
        let Ok(connecting) = incoming.accept_with(Arc::new(config)) else {
            self.admitting
                .lock()
                .expect("peer admit lock poisoned")
                .remove(&peer.address);
            return;
        };
        tasks.spawn(async move {
            let connected = {
                let _admit_guard = AdmitGuard {
                    admitting: &self.admitting,
                    address: peer.address,
                };
                tokio::select! {
                    _ = token.cancelled() => return,
                    result = tokio::time::timeout(CONNECT_TIMEOUT, async {
                        let link = connecting.await.ok()?;
                        send_local_mtu(&link, self.lease.mtu).await?;
                        let peer_mtu = match tokio::time::timeout(
                            Duration::from_millis(250),
                            read_peer_mtu(&link),
                        )
                        .await
                        {
                            Ok(Some(peer_mtu)) => peer_mtu,
                            Ok(None) => return None,
                            Err(_) if link.close_reason().is_some() => return None,
                            Err(_) => None,
                        };
                        Some((link, peer_mtu))
                    }) => result,
                }
            };
            if let Ok(Some((link, peer_mtu))) = connected {
                self.carry(peer, link, peer_mtu, &token).await;
            }
        });
    }

    /// Carries packets from `link` until it or `token` ends. If `peer_mtu` did
    /// not arrive within the initial 250 ms window, keeps awaiting the peer's
    /// unidirectional MTU stream in parallel and upgrades the link's MTU cap.
    async fn carry(
        &self,
        peer: Peer,
        link: quinn::Connection,
        peer_mtu: Option<u16>,
        token: &CancellationToken,
    ) {
        self.attach(&peer, &link, peer_mtu);
        let mut waiting_mtu = peer_mtu.is_none();
        loop {
            let datagram = tokio::select! {
                _ = token.cancelled() => {
                    link.close(0_u32.into(), b"peer removed");
                    break;
                }
                delayed = read_peer_mtu(&link), if waiting_mtu => {
                    waiting_mtu = false;
                    if let Some(Some(mtu)) = delayed {
                        self.update_peer_mtu(&peer, &link, mtu);
                    }
                    continue;
                }
                datagram = link.read_datagram() => datagram,
            };
            let Ok(packet) = datagram else { break };
            if self.accepts(&peer, &packet) {
                tokio::select! {
                    _ = token.cancelled() => {
                        link.close(0_u32.into(), b"peer removed");
                        break;
                    }
                    sent = self.inbound.send(Inbound::Packet(packet)) => {
                        if sent.is_err() {
                            break;
                        }
                    }
                }
            }
        }
        self.detach(&peer, &link);
    }

    /// Whether a packet from `peer` is its own, addressed to this device.
    fn accepts(&self, peer: &Peer, packet: &[u8]) -> bool {
        if packet.len() > usize::from(self.lease.mtu) {
            return false;
        }
        porta_wire::ip::parse_ip(packet).is_ok_and(|info| {
            (info.source == IpAddr::V4(peer.address)
                || peer
                    .address6
                    .is_some_and(|address| info.source == IpAddr::V6(address)))
                && self.lease.owns(info.destination)
        })
    }

    fn link(&self, peer: &Peer) -> Option<quinn::Connection> {
        self.links
            .read()
            .expect("peer links lock poisoned")
            .get(&IpAddr::V4(peer.address))
            .map(|entry| entry.connection.clone())
    }

    fn attach(&self, peer: &Peer, link: &quinn::Connection, peer_mtu: Option<u16>) {
        let entry = PeerLink {
            connection: link.clone(),
            peer_mtu,
        };
        let replaced = {
            let mut links = self.links.write().expect("peer links lock poisoned");
            let prev = links.insert(IpAddr::V4(peer.address), entry.clone());
            if let Some(address) = peer.address6.filter(|_| self.lease.ipv6().is_some()) {
                links.insert(IpAddr::V6(address), entry);
            }
            self.publish(&links);
            prev.filter(|old| old.connection.stable_id() != link.stable_id())
        };
        if let Some(old) = replaced {
            old.connection.close(0_u32.into(), b"peer replaced");
        }
    }

    fn update_peer_mtu(&self, peer: &Peer, link: &quinn::Connection, mtu: u16) {
        let mut links = self.links.write().expect("peer links lock poisoned");
        if let Some(existing) = links.get_mut(&IpAddr::V4(peer.address)) {
            if existing.connection.stable_id() == link.stable_id() {
                existing.peer_mtu = Some(mtu);
            }
        }
        if let Some(address) = peer.address6 {
            if let Some(existing) = links.get_mut(&IpAddr::V6(address)) {
                if existing.connection.stable_id() == link.stable_id() {
                    existing.peer_mtu = Some(mtu);
                }
            }
        }
    }

    fn detach(&self, peer: &Peer, link: &quinn::Connection) {
        let mut links = self.links.write().expect("peer links lock poisoned");
        links.retain(|address, current| {
            let address = match address {
                IpAddr::V4(address) => *address == peer.address,
                IpAddr::V6(address) => Some(*address) == peer.address6,
            };
            !(address && current.connection.stable_id() == link.stable_id())
        });
        self.publish(&links);
    }

    fn publish(&self, links: &HashMap<IpAddr, PeerLink>) {
        let mut direct = links
            .iter()
            .filter_map(|(address, link)| match address {
                IpAddr::V4(address) => Some(DirectPeer {
                    address: *address,
                    endpoint: canonical(link.connection.remote_address()),
                }),
                IpAddr::V6(_) => None,
            })
            .collect::<Vec<_>>();
        direct.sort_by_key(|peer| peer.address);
        self.status.send_if_modified(|current| {
            let changed = *current != direct;
            if changed {
                *current = direct;
            }
            changed
        });
    }

    /// Connects as this side's browser would, or with the Porta ALPN and
    /// quinn's own handshake to a `legacy` peer.
    fn client_config(
        &self,
        fingerprint: Fingerprint,
        legacy: bool,
        ipv6: bool,
    ) -> Result<quinn::ClientConfig, ClientError> {
        let mut tls = rustls::ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(ClientError::permanent)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned {
                provider: self.provider.clone(),
                fingerprint: Some(fingerprint),
            }))
            .with_client_auth_cert(
                vec![self.identity.certificate.clone()],
                self.identity.key.clone_key(),
            )
            .map_err(ClientError::permanent)?;
        if legacy {
            tls.alpn_protocols = vec![PEER_ALPN.to_vec()];
            let crypto = QuicClientConfig::try_from(tls).map_err(ClientError::permanent)?;
            let mut config = quinn::ClientConfig::new(Arc::new(crypto));
            config.transport_config(transport());
            return Ok(config);
        }
        let tls = self.browser.tls(&tls, true);
        let crypto = QuicClientConfig::try_from(tls).map_err(ClientError::permanent)?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        self.browser.quic_client_with_idle(
            &mut config,
            &mut transport,
            IDLE_TIMEOUT
                .try_into()
                .expect("the peer idle timeout is a valid QUIC timeout"),
        );
        if ipv6 {
            // IPv6 minimum link MTU (1280) carries at most 1232 bytes of UDP payload.
            transport.min_mtu(1200);
            transport.initial_mtu(1232);
        }
        transport
            .keep_alive_interval(Some(KEEP_ALIVE))
            .datagram_receive_buffer_size(Some(1 << 20))
            .datagram_send_buffer_size(1 << 20);
        config.transport_config(Arc::new(transport));
        Ok(config)
    }

    /// Without a fingerprint, the configuration accepts no peer.
    fn server_config(
        &self,
        fingerprint: Option<Fingerprint>,
    ) -> Result<quinn::ServerConfig, ClientError> {
        let mut tls = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(ClientError::permanent)?
            .with_client_cert_verifier(Arc::new(Pinned {
                provider: self.provider.clone(),
                fingerprint,
            }))
            .with_single_cert(
                vec![self.identity.certificate.clone()],
                self.identity.key.clone_key(),
            )
            .map_err(ClientError::permanent)?;
        tls.alpn_protocols.clone_from(&self.server_alpn);
        let crypto = QuicServerConfig::try_from(tls).map_err(ClientError::permanent)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(transport());
        Ok(config)
    }
}

/// Whether a direct path to `peer` could work: its address is of the
/// socket's family and outside the tunnel, which would otherwise carry the
/// path through the gateway.
fn reachable(lease: &Lease, routing: &Routing, peer: &Peer, family_v6: bool) -> bool {
    if peer.address == lease.address.addr() || peer.endpoint.is_ipv6() != family_v6 {
        return false;
    }
    match peer.endpoint.ip() {
        IpAddr::V4(address) => !routing.routes_address(address),
        IpAddr::V6(address) => {
            lease.ipv6().is_none()
                || !(routing.is_full_tunnel()
                    || routing.routes6.iter().any(|route| route.contains(&address)))
        }
    }
}

fn transport() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        IDLE_TIMEOUT
            .try_into()
            .expect("the peer idle timeout is a valid QUIC timeout"),
    ));
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    transport.max_concurrent_bidi_streams(0_u8.into());
    // One stream confirms the handshake to the connecting side.
    transport.max_concurrent_uni_streams(1_u8.into());
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    Arc::new(transport)
}

/// Whether `error` is a peer refusing every offered ALPN protocol, as an
/// older client does for HTTP/3.
fn rejects_alpn(error: &quinn::ConnectionError) -> bool {
    const NO_APPLICATION_PROTOCOL: u8 = 120;
    matches!(
        error,
        quinn::ConnectionError::ConnectionClosed(close)
            if close.error_code == quinn::TransportErrorCode::crypto(NO_APPLICATION_PROTOCOL)
    )
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

async fn send_local_mtu(link: &quinn::Connection, mtu: u16) -> Option<()> {
    let mut stream = link.open_uni().await.ok()?;
    stream.write_all(&mtu.to_be_bytes()).await.ok()?;
    stream.finish().ok()?;
    Some(())
}

async fn read_peer_mtu(link: &quinn::Connection) -> Option<Option<u16>> {
    let mut stream = link.accept_uni().await.ok()?;
    let bytes = stream.read_to_end(16).await.ok()?;
    if bytes.is_empty() {
        return Some(None);
    }
    if bytes.len() < 2 {
        return None;
    }
    let mtu = u16::from_be_bytes([bytes[0], bytes[1]]);
    if mtu < 576 {
        return None;
    }
    Some(Some(mtu))
}

/// Accepts exactly the certificate the gateway vouched for.
#[derive(Debug)]
struct Pinned {
    provider: Arc<CryptoProvider>,
    fingerprint: Option<Fingerprint>,
}

impl Pinned {
    fn check(&self, certificate: &CertificateDer<'_>) -> Result<(), RustlsError> {
        let actual: Fingerprint = Sha256::digest(certificate.as_ref()).into();
        match self.fingerprint {
            Some(expected) if bool::from(actual.ct_eq(&expected)) => Ok(()),
            _ => Err(RustlsError::General(
                "peer certificate does not match the gateway's".to_owned(),
            )),
        }
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls13RequiredForQuic,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        ServerCertVerifier::verify_tls12_signature(self, message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        ServerCertVerifier::verify_tls13_signature(self, message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ServerCertVerifier::supported_verify_schemes(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Device {
        peers: Arc<Peers>,
        fingerprint: Fingerprint,
        endpoint: SocketAddr,
        inbound: mpsc::Receiver<Inbound>,
        _tasks: TaskTracker,
        cancellation: CancellationToken,
    }

    impl Drop for Device {
        fn drop(&mut self) {
            self.cancellation.cancel();
        }
    }

    /// A device sharing its endpoint with a tunnel shaped as `browser`.
    fn device(address: &str, browser: Browser) -> Device {
        device_with_mtu(
            address,
            1280,
            browser,
            vec![b"h3".to_vec(), PEER_ALPN.to_vec()],
        )
    }

    fn device_accepting(address: &str, browser: Browser, server_alpn: Vec<Vec<u8>>) -> Device {
        device_with_mtu(address, 1280, browser, server_alpn)
    }

    fn device_with_mtu(
        address: &str,
        mtu: u16,
        browser: Browser,
        server_alpn: Vec<Vec<u8>>,
    ) -> Device {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let endpoint = Endpoint::new(
            browser.quic_endpoint(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let local = endpoint.local_addr().unwrap();
        let (inbound_tx, inbound) = mpsc::channel(16);
        let tasks = TaskTracker::new();
        let cancellation = CancellationToken::new();
        let (peers, fingerprint) = Peers::start_accepting(
            endpoint,
            Lease {
                address: format!("{address}/32").parse().unwrap(),
                gateway: None,
                dns: None,
                mtu,
                address6: None,
            },
            Routing {
                routes: vec!["10.66.0.0/24".parse().unwrap()],
                ..Routing::default()
            },
            inbound_tx,
            browser,
            server_alpn,
            &tasks,
            cancellation.clone(),
        )
        .unwrap();
        Device {
            peers,
            fingerprint,
            endpoint: local,
            inbound,
            _tasks: tasks,
            cancellation,
        }
    }

    fn listing(device: &Device, address: &str) -> Peer {
        Peer {
            address: address.parse().unwrap(),
            address6: None,
            endpoint: device.endpoint,
            fingerprint: device.fingerprint,
        }
    }

    fn packet(source: &str, destination: &str) -> Vec<u8> {
        let mut packet = vec![0_u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 253;
        packet[12..16].copy_from_slice(&source.parse::<Ipv4Addr>().unwrap().octets());
        packet[16..20].copy_from_slice(&destination.parse::<Ipv4Addr>().unwrap().octets());
        porta_wire::ip::set_ipv4_header_checksum(&mut packet).unwrap();
        packet
    }

    async fn direct(device: &Device) -> Vec<DirectPeer> {
        let mut status = device.peers.status();
        let peers = tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|peers| !peers.is_empty()),
        )
        .await
        .expect("direct path came up")
        .unwrap()
        .clone();
        peers
    }

    async fn next_packet(device: &mut Device) -> Option<Bytes> {
        match tokio::time::timeout(Duration::from_millis(500), device.inbound.recv()).await {
            Ok(Some(Inbound::Packet(packet))) => Some(packet),
            _ => None,
        }
    }

    #[tokio::test]
    async fn listed_devices_connect_and_exchange_only_their_own_packets() {
        let mut low = device("10.66.0.2", Browser::Firefox);
        let mut high = device("10.66.0.3", Browser::Chrome);
        low.peers.update(vec![listing(&high, "10.66.0.3")]);
        high.peers.update(vec![listing(&low, "10.66.0.2")]);
        assert_eq!(
            direct(&low).await,
            vec![DirectPeer {
                address: "10.66.0.3".parse().unwrap(),
                endpoint: high.endpoint,
            }]
        );
        direct(&high).await;
        // The dialing side offered HTTP/3 and no server name, like a browser.
        let mut accepted = 0;
        for device in [&low, &high] {
            for link in device.peers.links.read().unwrap().values() {
                if link.connection.side() == quinn::Side::Server {
                    accepted += 1;
                    let handshake = link
                        .connection
                        .handshake_data()
                        .unwrap()
                        .downcast::<quinn::crypto::rustls::HandshakeData>()
                        .unwrap();
                    assert_eq!(handshake.protocol.as_deref(), Some(&b"h3"[..]));
                    assert_eq!(handshake.server_name, None);
                }
            }
        }
        assert!(accepted > 0, "one side accepted the path");

        let forward = packet("10.66.0.2", "10.66.0.3");
        assert!(low.peers.send("10.66.0.3".parse().unwrap(), &forward));
        assert_eq!(next_packet(&mut high).await.unwrap(), forward);
        let back = packet("10.66.0.3", "10.66.0.2");
        assert!(high.peers.send("10.66.0.2".parse().unwrap(), &back));
        assert_eq!(next_packet(&mut low).await.unwrap(), back);

        // A peer cannot send as another device or to another device.
        for spoofed in [
            packet("10.66.0.9", "10.66.0.3"),
            packet("10.66.0.2", "10.66.0.9"),
        ] {
            assert!(low.peers.send("10.66.0.3".parse().unwrap(), &spoofed));
        }
        assert!(next_packet(&mut high).await.is_none());
        // Unlisted destinations and oversized packets use the gateway.
        assert!(!low.peers.send("10.66.0.4".parse().unwrap(), &forward));
        assert!(!low
            .peers
            .send("10.66.0.3".parse().unwrap(), &vec![0x45; 4000]));

        // Delisting ends the path on both sides.
        low.peers.update(Vec::new());
        let mut status = high.peers.status();
        tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|peers| peers.is_empty()),
        )
        .await
        .expect("path ended")
        .unwrap();
        assert!(!low.peers.send("10.66.0.3".parse().unwrap(), &forward));
    }

    #[tokio::test]
    async fn devices_reach_peers_running_older_clients() {
        // Older clients accept only the Porta ALPN, so a dialer falls back to it.
        let legacy = || vec![PEER_ALPN.to_vec()];
        let low = device_accepting("10.66.0.2", Browser::Firefox, legacy());
        let mut high = device_accepting("10.66.0.3", Browser::Chrome, legacy());
        low.peers.update(vec![listing(&high, "10.66.0.3")]);
        high.peers.update(vec![listing(&low, "10.66.0.2")]);
        tokio::time::timeout(Duration::from_secs(20), direct(&low))
            .await
            .expect("the path falls back to the Porta ALPN");
        let forward = packet("10.66.0.2", "10.66.0.3");
        assert!(low.peers.send("10.66.0.3".parse().unwrap(), &forward));
        assert_eq!(next_packet(&mut high).await.unwrap(), forward);
    }

    #[tokio::test]
    async fn dialers_send_their_browsers_quic_hello() {
        for browser in Browser::ALL {
            let device = device("10.66.0.2", browser);
            let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let endpoint = Endpoint::new(
                browser.quic_endpoint(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap();
            let address = listener.local_addr().unwrap();
            let _connecting = endpoint
                .connect_with(
                    device.peers.client_config([7; 32], false, false).unwrap(),
                    address,
                    &address.ip().to_string(),
                )
                .unwrap();
            let mut datagrams = Vec::new();
            let mut buffer = [0; 2048];
            for _ in 0..2 {
                let len = listener.recv(&mut buffer).await.unwrap();
                datagrams.push(buffer[..len].to_vec());
            }
            let (types, parameters) = crate::fingerprint::tests::sent_quic_hello(&datagrams);
            // A browser dialing an address sends no server name.
            let mut expected = crate::fingerprint::tests::quic_extensions(browser);
            expected.remove(&0x0000);
            let sent: std::collections::BTreeSet<_> = types.into_iter().collect();
            assert_eq!(sent, expected, "{browser}");
            assert!(
                parameters.contains(&(0x01, 30_000)),
                "{browser} advertises the browser's idle timeout"
            );
        }
    }

    #[tokio::test]
    async fn a_device_without_the_listed_certificate_is_refused() {
        let low = device("10.66.0.2", Browser::Chrome);
        let high = device("10.66.0.3", Browser::Edge);
        let impostor = Peer {
            fingerprint: [0; 32],
            ..listing(&low, "10.66.0.2")
        };
        low.peers.update(vec![listing(&high, "10.66.0.3")]);
        high.peers.update(vec![impostor]);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(low.peers.status().borrow().is_empty());
        assert!(high.peers.status().borrow().is_empty());
    }

    #[test]
    fn tunneled_endpoints_and_other_families_are_not_direct() {
        let routing = Routing {
            routes: vec!["10.0.0.0/8".parse().unwrap()],
            ..Routing::default()
        };
        let lease = Lease {
            address: "10.66.0.2/32".parse().unwrap(),
            gateway: None,
            dns: None,
            mtu: 1280,
            address6: None,
        };
        let check = |endpoint: &str, family_v6| {
            let peer = Peer {
                address: "10.66.0.3".parse().unwrap(),
                address6: None,
                endpoint: endpoint.parse().unwrap(),
                fingerprint: [1; 32],
            };
            reachable(&lease, &routing, &peer, family_v6)
        };
        assert!(check("198.51.100.7:4000", false));
        assert!(!check("10.1.2.3:4000", false));
        assert!(!check("198.51.100.7:4000", true));
        assert!(check("[2001:db8::7]:4000", true));
    }

    #[tokio::test]
    async fn asymmetric_peer_mtu_falls_back_to_gateway_above_remote_mtu() {
        let mut low = device_with_mtu(
            "10.66.0.2",
            1100,
            Browser::Firefox,
            vec![b"h3".to_vec(), PEER_ALPN.to_vec()],
        );
        let high = device_with_mtu(
            "10.66.0.3",
            1200,
            Browser::Chrome,
            vec![b"h3".to_vec(), PEER_ALPN.to_vec()],
        );
        low.peers.update(vec![listing(&high, "10.66.0.3")]);
        high.peers.update(vec![listing(&low, "10.66.0.2")]);
        direct(&low).await;
        direct(&high).await;

        let mut oversized_for_low = vec![0_u8; 1152];
        oversized_for_low[0] = 0x45;
        oversized_for_low[2..4].copy_from_slice(&1152_u16.to_be_bytes());
        oversized_for_low[8] = 64;
        oversized_for_low[9] = 253;
        oversized_for_low[12..16].copy_from_slice(&Ipv4Addr::new(10, 66, 0, 3).octets());
        oversized_for_low[16..20].copy_from_slice(&Ipv4Addr::new(10, 66, 0, 2).octets());
        porta_wire::ip::set_ipv4_header_checksum(&mut oversized_for_low).unwrap();

        // 1152 fits high's local MTU (1200) and QUIC datagram budget, but exceeds
        // low's advertised MTU (1100), so `send` must return `false` for gateway PMTU.
        assert!(!high
            .peers
            .send("10.66.0.2".parse().unwrap(), &oversized_for_low));

        let mut fits_low = oversized_for_low[..1100].to_vec();
        fits_low[2..4].copy_from_slice(&1100_u16.to_be_bytes());
        porta_wire::ip::set_ipv4_header_checksum(&mut fits_low).unwrap();
        assert!(high.peers.send("10.66.0.2".parse().unwrap(), &fits_low));
        assert_eq!(next_packet(&mut low).await.unwrap(), fits_low);
    }

    #[tokio::test]
    async fn ipv6_peer_initials_fit_minimum_1280_mtu() {
        for browser in Browser::ALL {
            let device = device("10.66.0.2", browser);
            let Ok(listener) = tokio::net::UdpSocket::bind("[::1]:0").await else {
                return;
            };
            let Ok(socket) = std::net::UdpSocket::bind("[::1]:0") else {
                return;
            };
            let endpoint = Endpoint::new(
                browser.quic_endpoint(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap();
            let address = listener.local_addr().unwrap();
            let _connecting = endpoint
                .connect_with(
                    device.peers.client_config([7; 32], false, true).unwrap(),
                    address,
                    &address.ip().to_string(),
                )
                .unwrap();
            let mut buffer = [0; 2048];
            let len = listener.recv(&mut buffer).await.unwrap();
            assert!(
                len <= 1232,
                "{browser} IPv6 Initial UDP payload {len} exceeds 1232 bytes"
            );
        }
    }
}
