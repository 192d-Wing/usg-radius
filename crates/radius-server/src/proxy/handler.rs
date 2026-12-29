//! Proxy handler for request forwarding and response routing

use crate::cache::ReplySlot;
use crate::eap_reply::{has_eap_message, remove_reply_message};
use crate::proxy::cache::{
    FirstAttempt, ProxyCache, ProxyCacheEntry, ProxyStateKey, generate_proxy_state_key,
};
use crate::proxy::conversations::Conversations;
use crate::proxy::error::{ProxyError, ProxyResult};
use crate::proxy::home_server::{HomeServer, HomeServerTransport};
use crate::proxy::identifiers::IdentifierLease;
use crate::proxy::pool::{HomeServerPool, canonical};
use crate::server::{
    MessageAuthenticatorCheck, add_message_authenticator, check_message_authenticator,
};
use radius_proto::attributes::{Attribute, AttributeType, VendorSpecific};
use radius_proto::auth::{
    calculate_response_authenticator, rekey_user_password, verify_response_authenticator,
};
use radius_proto::mppe::{
    MICROSOFT_VENDOR_ID, MS_CHAP_MPPE_KEYS, MS_MPPE_RECV_KEY, MS_MPPE_SEND_KEY, MppeError,
    decrypt_key, encrypt_key, generate_salts, rekey_ms_chap_mppe_keys,
};
use radius_proto::{Code, Packet, tunnel_password};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

/// Maximum number of Proxy-State attributes allowed (loop detection)
const MAX_PROXY_STATE_ATTRIBUTES: usize = 5;

/// Proxy handler for forwarding requests and routing responses
pub struct ProxyHandler {
    /// Proxy cache for request correlation
    cache: Arc<ProxyCache>,
    /// UDP socket for communicating with home servers
    socket: Arc<UdpSocket>,
    /// Socket the NAS talked to (the server's listening socket). Relayed
    /// responses and timeout rejects go out through it, so they come from the
    /// address and port the NAS sent its request to; a NAS whose RADIUS socket
    /// is `connect()`ed to the proxy (eapol_test, wpa_supplicant, most
    /// embedded NASes) discards datagrams from any other source port. `None`
    /// (tests, embedding) falls back to `socket`.
    nas_socket: Option<Arc<UdpSocket>>,
    /// Where the retry manager looks for another home server. Empty (tests,
    /// embedding): a request stays with its home server.
    pools: Vec<Arc<HomeServerPool>>,
    /// The home server of each conversation in progress.
    conversations: Conversations,
}

impl ProxyHandler {
    /// Create a new proxy handler
    ///
    /// # Arguments
    /// * `cache` - Proxy cache for request tracking
    /// * `bind_addr` - Address to bind the proxy socket to
    pub async fn new(cache: Arc<ProxyCache>, bind_addr: SocketAddr) -> ProxyResult<Self> {
        let socket = UdpSocket::bind(bind_addr).await?;
        info!(bind_addr = %bind_addr, "Proxy handler socket bound");

        Ok(ProxyHandler {
            cache,
            socket: Arc::new(socket),
            nas_socket: None,
            pools: Vec::new(),
            conversations: Conversations::default(),
        })
    }

    /// Reply to NASes through `socket` (the server's listening socket) instead
    /// of the home-server socket. See [`ProxyHandler::nas_socket`].
    pub fn with_nas_socket(mut self, socket: Arc<UdpSocket>) -> Self {
        self.nas_socket = Some(socket);
        self
    }

    /// The pools the router chooses from. A request that times out can move to
    /// another server of its pool (`retry.failover_on_timeout`).
    pub fn with_pools(mut self, pools: Vec<Arc<HomeServerPool>>) -> Self {
        self.pools = pools;
        self
    }

    /// The home server that sent `client` the State in `request`, if it is
    /// remembered: the State goes back there (RFC 2865 §5.24). The State is the
    /// client's word, but it can only select among what this client was sent.
    pub(crate) fn conversation_server(
        &self,
        request: &Packet,
        client: IpAddr,
    ) -> Option<Arc<HomeServer>> {
        let state = request.find_attribute(AttributeType::State as u8)?;
        self.conversations.server_for(client, &state.value)
    }

    /// Another usable server of the pool `from` is in. Two pools can have the
    /// same address, but every pool has its own `HomeServer`.
    pub(crate) fn failover_target(&self, from: &Arc<HomeServer>) -> Option<Arc<HomeServer>> {
        let pool = self.pools.iter().find(|pool| pool.contains(from))?;
        pool.failover_target(from)
    }

    /// Forward a request to a home server
    ///
    /// # Process
    /// 1. Check for proxy loops (count existing Proxy-State attributes)
    /// 2. Take an Identifier that is free on the path to the home server; if
    ///    there is none, fail without forwarding or caching anything
    /// 3. Add a unique Proxy-State to the request
    /// 4. Re-encrypt User-Password (RFC 2865 §5.2) from the client secret to
    ///    the home server secret
    /// 5. Recompute Message-Authenticator (RFC 3579 §3.2) under the home
    ///    server secret
    /// 6. Store the forwarded request in cache for correlation and retries
    /// 7. Send modified request to home server (UDP socket or RadSec link,
    ///    see [`ProxyHandler::send_to_home_server`])
    ///
    /// Steps 3–5 are [`rewrite_request_for_home_server`].
    ///
    /// A send failure (a RadSec link that is down, a socket error) is returned
    /// to the caller **with the cache entry left in place and counted as
    /// outstanding**: the retry manager resends it at the first scan after
    /// `proxy_timeout`, to this or to another server of the pool, and, after
    /// `max_retries`, answers the NAS with a signed Access-Reject. There is no
    /// second queue.
    ///
    /// The answer, whoever gives it, is also stored in `reply_slot`, so that a
    /// retransmission from the NAS gets it again (RFC 5080 §2.2.2).
    ///
    /// # Returns
    /// The Proxy-State key used for correlation
    pub async fn forward_request(
        &self,
        request: Packet,
        source: SocketAddr,
        home_server: Arc<HomeServer>,
        client_secret: impl Into<Zeroizing<Vec<u8>>>,
        reply_slot: ReplySlot,
    ) -> ProxyResult<ProxyStateKey> {
        self.forward_renamed_request(
            request,
            source,
            home_server,
            client_secret,
            reply_slot,
            None,
        )
        .await
    }

    /// [`Self::forward_request`] for a `request` whose User-Name was replaced
    /// because the realm is stripped. `nas_user_name` is the one the NAS sent;
    /// see [`restore_user_name`].
    pub(crate) async fn forward_renamed_request(
        &self,
        request: Packet,
        source: SocketAddr,
        home_server: Arc<HomeServer>,
        client_secret: impl Into<Zeroizing<Vec<u8>>>,
        reply_slot: ReplySlot,
        nas_user_name: Option<Attribute>,
    ) -> ProxyResult<ProxyStateKey> {
        let client_secret = client_secret.into();
        check_proxy_loop(&request, source)?;

        // The NAS's Identifier is unique only among that NAS's requests, so
        // the forwarded request gets one of ours (RFC 2865 §2.3 step 2).
        let nas_identifier = request.identifier;
        let identifier = home_server.identifiers().allocate().ok_or_else(|| {
            warn!(
                source = %source,
                home_server = %home_server.name,
                "No free Identifier towards the home server; request not forwarded"
            );
            ProxyError::IdentifiersExhausted(home_server.name.clone())
        })?;

        // Generate unique Proxy-State
        let proxy_state = generate_proxy_state_key();

        // Append Proxy-State and re-key the packet for the home server secret.
        let request = rewrite_request_for_home_server(
            request,
            proxy_state,
            identifier.identifier(),
            &client_secret,
            home_server.secret(),
        )
        .inspect_err(|e| {
            warn!(
                source = %source,
                home_server = %home_server.name,
                error = %e,
                "Cannot rewrite request for home server; dropping it"
            );
        })?;

        // Before the cache: a request that our Proxy-State takes over 4096
        // octets can never be sent, so it must not wait there and hold an
        // Identifier.
        let request_data = request.encode()?;

        // Create cache entry. The link generation is read here, just before
        // the send below, so the retry manager can tell whether the link is
        // still on the connection this request went out on (RFC 6613 §2.6.1).
        let entry = ProxyCacheEntry {
            original_request: request.clone(),
            nas_identifier,
            identifier: Arc::clone(&identifier),
            original_source: source,
            home_server: home_server.clone(),
            sent_at: Instant::now(),
            retry_count: 0,
            moved_from: None,
            nas_user_name,
            reject_failures: 0,
            proxy_state,
            client_secret,
            sent_on_connection: home_server.link_generation(),
            reply_slot: reply_slot.clone(),
        };

        // Store in cache (before sending to avoid race condition)
        self.cache.insert(entry)?;
        reply_slot.defer();

        // In the cache ⇒ in flight, whether or not the send below succeeds:
        // the retry manager's `record_timeout` for this entry must have a
        // `record_request` to balance, or `outstanding` would underflow.
        home_server.stats().record_request();

        self.send_leased(&request_data, &home_server, &identifier)
            .await?;

        debug!(
            source = %source,
            home_server = %home_server.name,
            identifier = nas_identifier,
            upstream_identifier = request.identifier,
            proxy_state = ?proxy_state,
            "Request forwarded to home server"
        );

        Ok(proxy_state)
    }

    /// [`Self::send_to_home_server`] for a forwarded request, recording on its
    /// lease whether the Identifier is now in flight.
    pub(crate) async fn send_leased(
        &self,
        bytes: &[u8],
        home_server: &HomeServer,
        identifier: &IdentifierLease,
    ) -> ProxyResult<()> {
        identifier.mark_sent();
        self.send_to_home_server(bytes, home_server)
            .await
            .inspect_err(|_| identifier.mark_settled())
    }

    /// Write one encoded packet to `home_server` over its transport: the
    /// shared UDP socket, or the server's RadSec link (RFC 6614). Every path
    /// that talks to a home server — forwarding, retries, health probes —
    /// goes through here. A RadSec server whose link is down fails
    /// immediately with [`ProxyError::LinkDown`]; nothing is queued.
    pub(crate) async fn send_to_home_server(
        &self,
        bytes: &[u8],
        home_server: &HomeServer,
    ) -> ProxyResult<()> {
        match home_server.transport() {
            HomeServerTransport::Udp => {
                self.socket.send_to(bytes, home_server.address).await?;
                Ok(())
            }
            HomeServerTransport::Radsec => {
                #[cfg(feature = "tls")]
                {
                    let link = home_server
                        .link()
                        .ok_or_else(|| ProxyError::LinkDown(home_server.name.clone()))?;
                    link.send(bytes.to_vec())
                        .map_err(|e| e.into_proxy_error(&home_server.name))
                }
                #[cfg(not(feature = "tls"))]
                {
                    // Unreachable after config validation, which refuses a
                    // RadSec home server in a binary without `tls`.
                    Err(ProxyError::Configuration(format!(
                        "home server {} uses transport = \"radsec\" but this binary was built \
                         without the `tls` feature",
                        home_server.name
                    )))
                }
            }
        }
    }

    /// Handle a response from a home server received on the UDP socket.
    ///
    /// # Process
    /// 1. Extract our Proxy-State attribute (last one added)
    /// 2. Look up original request in cache
    /// 3. Check that the reply is from the home server the request was last
    ///    sent to and has the forwarded request's Identifier, then validate
    ///    the Response Authenticator and the Message-Authenticator (with home
    ///    server secret). A reply that fails is dropped and the request stays
    ///    pending
    /// 4. Remove our Proxy-State attribute and restore the NAS's Identifier
    /// 5. Re-encrypt MS-CHAP-MPPE-Keys, MS-MPPE-Send-Key and MS-MPPE-Recv-Key
    ///    (RFC 2548 §2.4) and Tunnel-Password (RFC 2868 §3.5) from the home
    ///    server secret to the client secret
    /// 6. Remove Reply-Message beside EAP-Message (RFC 3579 §2.6.5)
    /// 7. Recalculate Message-Authenticator and Response-Authenticator (with
    ///    client secret)
    /// 8. Remember which home server sent an Access-Challenge
    ///    (`conversation_server`)
    /// 9. Store the result for retransmissions and forward it to original NAS
    ///
    /// Steps 3–7 are [`rewrite_response_for_nas`]. A reply that passes them
    /// counts as a sign of life of the home server for its Up/Down state
    /// (RFC 5997 §4.5), also if step 9 finds that the NAS has its answer. After a
    /// failover the first server's late reply is verified the same way and counts
    /// for that server, but is never relayed.
    ///
    /// Note: This method should be called from a background task that listens
    /// for responses on the proxy socket.
    pub async fn handle_response(
        &self,
        response: Packet,
        home_server_addr: SocketAddr,
    ) -> ProxyResult<()> {
        self.handle_response_from(response, ResponseOrigin::Udp(home_server_addr))
            .await
    }

    /// Handle a response read off a RadSec link (RFC 6614). Same processing as
    /// [`ProxyHandler::handle_response`]; the response is attributed to the
    /// link's home server by `Arc` identity instead of by source address,
    /// because the TLS peer — not an IP:port — is what authenticated it.
    /// `generation` is the link connection the frame was read on
    /// (`LinkResponse::generation`): a reply that fails authentication closes
    /// that connection and not a successor (RFC 6613 §2.6.4).
    pub async fn handle_link_response(
        &self,
        response: Packet,
        home_server: Arc<HomeServer>,
        generation: u64,
    ) -> ProxyResult<()> {
        self.handle_response_from(
            response,
            ResponseOrigin::Link {
                home_server,
                generation,
            },
        )
        .await
    }

    /// Shared body of the two `handle_*_response` entry points.
    async fn handle_response_from(
        &self,
        response: Packet,
        origin: ResponseOrigin,
    ) -> ProxyResult<()> {
        // Extract the last Proxy-State attribute (the one we added)
        let proxy_state_attr = response
            .attributes
            .iter()
            .rfind(|attr| attr.attr_type == AttributeType::ProxyState as u8)
            .ok_or(ProxyError::CorrelationFailed)?;

        // Convert to ProxyStateKey
        if proxy_state_attr.value.len() != 16 {
            return Err(ProxyError::CorrelationFailed);
        }
        let mut proxy_state = [0u8; 16];
        proxy_state.copy_from_slice(&proxy_state_attr.value);

        // Look up original request. The entry is consumed only once the
        // response is attributed to its home server, so a datagram with a
        // guessed Proxy-State from elsewhere cannot evict a live entry.
        let entry = self
            .cache
            .get(&proxy_state)
            .ok_or(ProxyError::CorrelationFailed)?;

        // Verify this response is from the expected home server: for UDP the
        // configured address of a UDP server; for a link, that very server.
        // After a failover the first server's late reply is dropped too.
        if !origin.is_from(&entry.home_server) {
            handle_unexpected_origin(&response, &entry, &origin);
            return Err(ProxyError::CorrelationFailed);
        }

        // RFC 2865 §3: the Identifier matches a reply to its request. A reply
        // under another one matches no request we have outstanding, so it is
        // discarded and a RadSec connection stays open (RFC 6613 §2.6.4).
        if response.identifier != entry.original_request.identifier {
            warn!(
                home_server = %entry.home_server.name,
                origin = %origin,
                expected = entry.original_request.identifier,
                identifier = response.identifier,
                "Response Identifier is not the forwarded request's; dropping response"
            );
            return Err(ProxyError::CorrelationFailed);
        }

        // Authenticate the reply and rewrite it for the NAS *before* the entry
        // is consumed (RFC 2865 §3, RFC 3579 §3.2, RFC 5080 §2.2.2): a forged
        // datagram with a known Proxy-State (the UDP origin's address is
        // spoofable) is dropped as if it had never arrived, and the genuine
        // reply or the retry manager still answers the NAS.
        let identifier = response.identifier;
        let response = rewrite_response_for_nas(response, &entry).inspect_err(|e| {
            warn!(
                home_server = %entry.home_server.name,
                origin = %origin,
                identifier,
                error = %e,
                "Response from home server not accepted; dropping it"
            );
            origin.close_connection_after(e);
        })?;

        // RFC 5997 §4.5: a server that answers requests is responsive, whatever
        // it does with Status-Server. The reply is authenticated here. Before
        // the claim, because a reply that comes too late to be relayed counts
        // too.
        origin.record_reply(&entry.home_server);

        let response_data = response.encode()?;

        // `None`: another copy of this reply, or the retry manager's
        // Access-Reject, answered the NAS in the meantime, or the request moved
        // to another home server, which has it now.
        let entry = self
            .cache
            .claim_same_attempt(&entry)
            .ok_or(ProxyError::CorrelationFailed)?;

        // Answered: the Identifier is free once the entry is dropped.
        entry.identifier.mark_settled();

        // Record statistics
        entry.home_server.stats().record_response();

        // Before the NAS can have the reply, or its next request could come
        // first.
        self.remember_conversation(&response, &entry);

        // RFC 5080 §2.2.2: a retransmission gets the same reply. Before the
        // send, because this is the answer even if the send fails.
        entry.reply_slot.store(&response_data);

        // Forward response to original NAS, from the address it sent to.
        self.nas_socket()
            .send_to(&response_data, entry.original_source)
            .await?;

        info!(
            nas = %entry.original_source,
            home_server = %entry.home_server.name,
            code = ?response.code,
            identifier = response.identifier,
            upstream_identifier = entry.original_request.identifier,
            "Response forwarded to NAS"
        );

        Ok(())
    }

    /// The next request with the State of this Access-Challenge goes to the
    /// home server that sent it. `response` is verified and claimed, `entry` is
    /// its request.
    fn remember_conversation(&self, response: &Packet, entry: &ProxyCacheEntry) {
        if response.code != Code::AccessChallenge {
            return;
        }
        if let Some(state) = response.find_attribute(AttributeType::State as u8) {
            self.conversations.remember(
                entry.original_source.ip(),
                &state.value,
                &entry.home_server,
            );
        }
    }

    /// Get the proxy socket for listening to responses
    pub fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }

    /// The socket responses to NASes are sent from: the one set with
    /// [`ProxyHandler::with_nas_socket`], else the home-server socket.
    pub fn nas_socket(&self) -> Arc<UdpSocket> {
        self.nas_socket
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&self.socket))
    }

    /// Get cache reference for statistics
    pub fn cache(&self) -> Arc<ProxyCache> {
        Arc::clone(&self.cache)
    }
}

/// Refuse a request with too many Proxy-State attributes (RFC 2865 §5.33).
fn check_proxy_loop(request: &Packet, source: SocketAddr) -> ProxyResult<()> {
    let proxy_state_count = request
        .attributes
        .iter()
        .filter(|attr| attr.attr_type == AttributeType::ProxyState as u8)
        .count();
    if proxy_state_count < MAX_PROXY_STATE_ATTRIBUTES {
        return Ok(());
    }
    warn!(
        source = %source,
        proxy_state_count = proxy_state_count,
        "Proxy loop detected - too many Proxy-State attributes"
    );
    Err(ProxyError::ProxyLoop(
        proxy_state_count,
        MAX_PROXY_STATE_ATTRIBUTES,
    ))
}

/// Where a home server response arrived from.
enum ResponseOrigin {
    /// A datagram on the shared UDP socket, from this address.
    Udp(SocketAddr),
    /// A frame on this home server's RadSec link, read on connection
    /// `generation` (`RadsecLinkHandle::connections()` at the time).
    Link {
        home_server: Arc<HomeServer>,
        generation: u64,
    },
}

impl ResponseOrigin {
    /// Whether `expected` sent the reply: over UDP by its configured address,
    /// over a link by identity. An IPv4 reply on a `[::]` socket comes from an
    /// IPv4-mapped address (RFC 4291 §2.5.5.2), so both are canonical first.
    fn is_from(&self, expected: &Arc<HomeServer>) -> bool {
        match self {
            Self::Udp(addr) => {
                expected.transport() == HomeServerTransport::Udp
                    && canonical(*addr) == canonical(expected.address)
            }
            Self::Link { home_server, .. } => Arc::ptr_eq(home_server, expected),
        }
    }

    /// A verified reply is a sign of life of `home_server` and, over a link, of
    /// the connection it was read on: it restarts that one's watchdog
    /// (RFC 3539 §3.4.1 [2]).
    fn record_reply(&self, home_server: &HomeServer) {
        let stats = home_server.health_stats();
        stats.record_reply();
        #[cfg(feature = "tls")]
        if let Self::Link { generation, .. } = self {
            stats.record_link_frame(*generation);
        }
    }

    /// RFC 6613 §2.6.4: "silently discard" means "silently discard and close
    /// the connection" on TCP, and a failed Response Authenticator or
    /// Message-Authenticator MUST close it: the connection the frame was read
    /// on. If the link has moved on since, the reset is dropped. The entry
    /// stays; the retry manager resends it on the next connection.
    fn close_connection_after(&self, error: &ProxyError) {
        #[cfg(feature = "tls")]
        if error.closes_connection()
            && let Self::Link {
                home_server,
                generation,
            } = self
            && let Some(link) = home_server.link()
        {
            link.reset(
                *generation,
                "response failed authentication (RFC 6613 §2.6.4)",
            );
        }
        // Without `tls` there is no connection to close.
        #[cfg(not(feature = "tls"))]
        let _ = error;
    }
}

/// A reply that is not from the home server the request waits for; the caller
/// drops it. From the server that a failover left it is normal: that one was only
/// slow.
fn handle_unexpected_origin(response: &Packet, entry: &ProxyCacheEntry, origin: &ResponseOrigin) {
    if let Some(first) = &entry.moved_from
        && origin.is_from(&first.home_server)
    {
        count_late_reply(response, entry, origin, first);
        return;
    }
    warn!(
        expected = %entry.home_server.name,
        expected_transport = %entry.home_server.transport(),
        origin = %origin,
        "Response from unexpected home server"
    );
}

/// RFC 5997 §4.5: a reply of `first`, the server that a failover left, shows that
/// it works, once it has passed the same checks as any other reply. That server
/// had the request with the same Request Authenticator. It is
/// no answer for the NAS any more, because another server has the request.
fn count_late_reply(
    response: &Packet,
    entry: &ProxyCacheEntry,
    origin: &ResponseOrigin,
    first: &FirstAttempt,
) {
    let FirstAttempt {
        home_server,
        identifier,
    } = first;
    let identifier = *identifier;
    // As for the current server: another Identifier is no reason to close a
    // RadSec connection (RFC 6613 §2.6.4).
    if response.identifier != identifier {
        warn!(
            home_server = %home_server.name,
            origin = %origin,
            expected = identifier,
            identifier = response.identifier,
            "Late response Identifier is not the forwarded request's; dropping response"
        );
        return;
    }
    let request = &entry.original_request;
    match authenticate_home_response(response, request, identifier, home_server) {
        Ok(()) => {
            origin.record_reply(home_server);
            debug!(
                expected = %entry.home_server.name,
                origin = %origin,
                "Reply for a request that another home server has now; it counts as a sign of \
                 life only"
            );
        }
        Err(e) => {
            warn!(
                home_server = %home_server.name,
                origin = %origin,
                identifier,
                error = %e,
                "Late response from home server not accepted; dropping it"
            );
            origin.close_connection_after(&e);
        }
    }
}

impl std::fmt::Display for ResponseOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp(addr) => write!(f, "udp {addr}"),
            Self::Link {
                home_server,
                generation,
            } => write!(
                f,
                "radsec link {} (connection {generation})",
                home_server.name
            ),
        }
    }
}

/// Turn the NAS's Access-Request into the request the home server expects.
///
/// The NAS encrypted User-Password and signed Message-Authenticator with *its*
/// shared secret; the home server checks both against *its own* secret, so a
/// packet relayed verbatim is rejected upstream whenever the two differ. The
/// Request Authenticator is forwarded unchanged (RFC 2865 §2.3 only requires
/// the proxy to re-encrypt User-Password), so it keys both hops and only the
/// secret changes; the response leg relies on this.
///
/// 1. Append our Proxy-State (RFC 2865 §5.33) and set our Identifier (§2.3
///    step 2), so the Message-Authenticator computed below covers both.
/// 2. User-Password (RFC 2865 §5.2) is `MD5(secret || Request-Authenticator)`
///    chained over the padded password, which is octets, not text: decrypt
///    under the client secret, re-encrypt under the home server secret, with
///    the padding kept. A value that is not 1 to 8 blocks of 16 octets fails
///    the forward.
///    CHAP-Password (RFC 2865 §5.3) is `MD5(ident || password || challenge)`
///    with the challenge taken from CHAP-Challenge or the Request
///    Authenticator; it involves no shared secret, so it is forwarded as is,
///    which is also why the Request Authenticator must not change.
/// 3. Recompute Message-Authenticator (RFC 3579 §3.2) under the home server
///    secret, zeroing it first and hashing with Authenticator = Request
///    Authenticator. An Access-Request without one gets one, as its first
///    attribute: RFC 3579 requires it with EAP-Message, and on any other
///    Access-Request it stops Blast-RADIUS (CVE-2024-3596) and lets the home
///    server see that this client supports the attribute.
///
/// The Identifier and steps 2 and 3 are [`rekey_request`].
pub(crate) fn rewrite_request_for_home_server(
    mut request: Packet,
    proxy_state: ProxyStateKey,
    identifier: u8,
    client_secret: &[u8],
    home_secret: &[u8],
) -> ProxyResult<Packet> {
    request.add_attribute(
        Attribute::new(AttributeType::ProxyState as u8, proxy_state.to_vec()).map_err(|e| {
            ProxyError::Configuration(format!("Failed to create Proxy-State attribute: {}", e))
        })?,
    );

    rekey_request(&mut request, identifier, client_secret, home_secret)?;

    Ok(request)
}

/// Give an Access-Request whose User-Password is hidden under `from_secret` the
/// Identifier `identifier`, and hide and sign it under `to_secret`. For the hop
/// from the NAS to a home server, and for the move from one home server to
/// another.
///
/// The Request Authenticator stays although the Identifier and User-Password
/// change. RFC 2865 §2.5 and §4.1 ask a client for a new one then; §2.3, for a
/// forwarding server, only re-encrypts User-Password and sets the Identifier,
/// and requires the value to stay (or to be copied to CHAP-Challenge) for CHAP.
/// The reply leg uses it for both hops.
///
/// User-Password is the only standard attribute of an Access-Request that
/// depends on the secret, besides the Message-Authenticator. Vendor attributes
/// with their own encryption are forwarded as they are. On an error `request`
/// is of no use.
pub(crate) fn rekey_request(
    request: &mut Packet,
    identifier: u8,
    from_secret: &[u8],
    to_secret: &[u8],
) -> ProxyResult<()> {
    request.identifier = identifier;

    let request_authenticator = request.authenticator;
    for attr in request
        .attributes
        .iter_mut()
        .filter(|a| a.attr_type == AttributeType::UserPassword as u8)
    {
        attr.value =
            rekey_user_password(&attr.value, from_secret, to_secret, &request_authenticator)
                .map_err(ProxyError::InvalidUserPassword)?;
    }

    recompute_message_authenticator(request, &request_authenticator, to_secret)
}

/// Turn a home server's response into the response the NAS expects.
///
/// The home server authenticated its reply against *its* shared secret and
/// the Request Authenticator of the request we forwarded; the NAS will check
/// everything against *its* secret and the Request Authenticator it sent. The
/// proxy forwards the NAS's Request Authenticator unchanged, so the same
/// 16 octets (`entry.original_request.authenticator`) serve both sides and only
/// the secret changes.
///
/// 1. [`authenticate_home_response`] with the home server secret — before
///    touching anything, since the authenticators cover the packet as received.
/// 2. Restore the NAS's Identifier, which both authenticators computed below
///    cover, and remove the Proxy-State we appended and the home server's
///    Message-Authenticator, which has done its work.
///    If the proxy stripped the realm, the User-Name of an Access-Accept is
///    restored too, see [`restore_user_name`].
/// 3. MS-MPPE-Send-Key / MS-MPPE-Recv-Key (RFC 2548 §2.4.2, §2.4.3) are
///    encrypted with `MD5(secret || Request-Authenticator || Salt)`, so they are
///    opaque to the NAS unless re-encrypted: decrypt under the home server
///    secret, re-encrypt under the client secret with fresh salts.
///    MS-CHAP-MPPE-Keys (§2.4.1) is hidden like User-Password and re-encrypted
///    the same way (§4). Each keeps its position. A key that is recognised as
///    not decryptable is dropped, see [`rekey_mppe_attributes`]. Attributes of
///    other vendors with their own encryption are relayed as they are.
/// 4. Tunnel-Password (RFC 2868 §3.5) uses the same salted chain with a Tag
///    octet in front: each one is decrypted under the home server secret and
///    re-encrypted under the client secret with a fresh salt, keeping its Tag
///    and position. One that is recognised as not decryptable is dropped.
/// 5. Remove Reply-Message from a reply that carries EAP-Message: RFC 3579
///    §2.6.5 forbids the pair in any RADIUS message, and RFC 2865 §2.3 lets a
///    proxy change every attribute but Proxy-State, State and Class.
/// 6. Message-Authenticator (RFC 3579 §3.2) under the client secret, as the
///    first attribute wherever the home server had it (see
///    [`add_message_authenticator`]).
/// 7. Recompute the Response Authenticator under the client secret.
pub(crate) fn rewrite_response_for_nas(
    mut response: Packet,
    entry: &ProxyCacheEntry,
) -> ProxyResult<Packet> {
    let request_authenticator = &entry.original_request.authenticator;

    // 1. Authenticate the home server's reply.
    let request = &entry.original_request;
    authenticate_home_response(&response, request, request.identifier, &entry.home_server)?;

    // 2. The NAS's Identifier back, our Proxy-State and the verified
    // Message-Authenticator out.
    response.identifier = entry.nas_identifier;
    let proxy_state = entry.proxy_state;
    response.attributes.retain(|attr| {
        !(attr.attr_type == AttributeType::ProxyState as u8 && attr.value == proxy_state)
            && attr.attr_type != AttributeType::MessageAuthenticator as u8
    });
    restore_user_name(&mut response, entry);

    // 3. Re-key MS-MPPE attributes from the home server secret to the client secret.
    rekey_mppe_attributes(&mut response, entry);

    // 4. Re-key Tunnel-Password attributes the same way.
    rekey_tunnel_passwords(&mut response, entry);

    // 5. No Reply-Message beside EAP-Message. A reply without EAP-Message is
    //    the home server's own answer and allowed, so it is relayed as it is.
    remove_reply_message(&mut response, false);

    // 6. Message-Authenticator under the client secret.
    recompute_message_authenticator(&mut response, request_authenticator, &entry.client_secret)?;

    // 7. Response Authenticator under the client secret.
    response.authenticator =
        calculate_response_authenticator(&response, request_authenticator, &entry.client_secret);

    Ok(response)
}

/// If the realm was stripped and the home server's Access-Accept returns exactly
/// the User-Name that the proxy sent, put back the one the NAS sent. The NAS
/// SHOULD use this name for accounting (RFC 2865 §5.1), and without the realm two
/// users of different realms can have the same one. Any other User-Name is the
/// home server's own choice and is relayed. RFC 2865 §2.3 lets a proxy change
/// this attribute.
///
/// Before the reply is signed, and without a Message-Authenticator in it.
fn restore_user_name(response: &mut Packet, entry: &ProxyCacheEntry) {
    const USER_NAME: u8 = AttributeType::UserName as u8;
    if response.code != Code::AccessAccept {
        return;
    }
    let Some(nas_name) = &entry.nas_user_name else {
        return;
    };
    let sent = entry.original_request.find_attribute(USER_NAME);

    // The longer name must not make a reply unsendable that fits now, with the
    // 18 octets of the Message-Authenticator that is still to come.
    let length: usize = response.attributes.iter().map(|a| 2 + a.value.len()).sum();
    let mut room = Packet::MAX_PACKET_SIZE.saturating_sub(Packet::MIN_PACKET_SIZE + 18 + length);
    for attr in &mut response.attributes {
        if attr.attr_type != USER_NAME || sent.is_none_or(|sent| sent.value != attr.value) {
            continue;
        }
        let growth = nas_name.value.len().saturating_sub(attr.value.len());
        if growth > room {
            warn!(
                nas = %entry.original_source,
                identifier = entry.nas_identifier,
                "No room in the Access-Accept for the User-Name with its realm; relaying the \
                 stripped one"
            );
            return;
        }
        room -= growth;
        attr.value.clone_from(&nas_name.value);
    }
}

/// Check that `response`, as received, is the answer of `home_server` to the
/// forwarded `request`, which it got as `identifier`, under the home server's secret and the Request
/// Authenticator of that request:
///
/// 1. Identifier and Response Authenticator (RFC 2865 §3).
/// 2. A Message-Authenticator that does not verify, is not 16 octets long or
///    occurs more than once fails (RFC 3579 §3.2 MUST, RFC 2869 §5.14).
/// 3. An Access-Request is answered by an Access-Accept, Access-Reject or
///    Access-Challenge (RFC 2865 §4.2 to §4.4); any other code is dropped, so
///    it cannot be a way around rule 4.
/// 4. A missing Message-Authenticator fails:
///    - beside EAP-Message (RFC 3579 §3.1);
///    - over UDP, if the *request* had EAP-Message: a man in the middle can
///      replace that request by one without EAP and forge a reply without
///      EAP-Message, so the reply alone does not show an EAP login;
///    - on every reply, if the home server is required to send it
///      ([`HomeServer::requires_message_authenticator`]).
///
///    The Response Authenticator alone is a plain MD5 digest that a man in the
///    middle can make fit a forged reply (Blast-RADIUS, CVE-2024-3596).
///
/// Rules 2 to 4 are for replies to an Access-Request only. RFC 3579 §3.3
/// excludes the attribute from Accounting-Requests, and no RFC asks for it in
/// the Accounting-Response, which has no outcome to forge.
fn authenticate_home_response(
    response: &Packet,
    request: &Packet,
    identifier: u8,
    home_server: &HomeServer,
) -> ProxyResult<()> {
    let secret = home_server.secret();

    if response.identifier != identifier
        || !verify_response_authenticator(response, &request.authenticator, secret)
    {
        return Err(ProxyError::InvalidResponseAuthenticator);
    }

    if request.code != Code::AccessRequest {
        return Ok(());
    }
    let check = check_message_authenticator(response, &request.authenticator, secret)?;
    if matches!(check, MessageAuthenticatorCheck::Invalid) {
        return Err(ProxyError::InvalidMessageAuthenticator);
    }
    if !matches!(
        response.code,
        Code::AccessAccept | Code::AccessReject | Code::AccessChallenge
    ) {
        return Err(ProxyError::UnexpectedResponseCode(response.code.as_u8()));
    }

    match check {
        MessageAuthenticatorCheck::Valid => Ok(()),
        MessageAuthenticatorCheck::Invalid => Err(ProxyError::InvalidMessageAuthenticator),
        MessageAuthenticatorCheck::Absent => {
            let forgeable_eap_login =
                home_server.transport() == HomeServerTransport::Udp && has_eap_message(request);
            if has_eap_message(response)
                || forgeable_eap_login
                || home_server.requires_message_authenticator()
            {
                Err(ProxyError::MissingMessageAuthenticator)
            } else {
                Ok(())
            }
        }
    }
}

/// Re-encrypt the Microsoft key attributes (RFC 2548 §2.4) from the home server
/// pair to the client pair, each one on its own and where it stands: RFC 2865 §5
/// forbids a proxy to change the order of attributes of one type, and all
/// vendors share type 26.
///
/// A key that is recognised as not decryptable is removed. For
/// MS-MPPE-Send-Key and MS-MPPE-Recv-Key the only sign is a Key-Length that does
/// not fit, so a wrong pair can go unnoticed; MS-CHAP-MPPE-Keys has no check
/// octet at all, only its length. The NAS then gets a wrong key.
///
/// A Microsoft attribute that cannot be decoded is removed as a whole, because
/// there may be a key in it. Other sub-attributes are kept, and so are the
/// attributes of other vendors, decodable or not.
fn rekey_mppe_attributes(response: &mut Packet, entry: &ProxyCacheEntry) {
    let salted_keys = [MS_MPPE_SEND_KEY, MS_MPPE_RECV_KEY]
        .map(|key| response.find_vendor_attributes(MICROSOFT_VENDOR_ID, key))
        .map(|found| found.len());
    let mut salts = fresh_salts(salted_keys.iter().sum(), &[]).into_iter();

    let identifier = response.identifier;
    response
        .attributes
        .retain_mut(|attr| rekey_microsoft_attribute(attr, entry, identifier, &mut salts));
}

/// Re-encrypt the keys in `attr`, if it is a Microsoft Vendor-Specific attribute
/// with keys. Returns whether anything is left of the attribute. `salts` has one
/// salt for each MS-MPPE-Send-Key and MS-MPPE-Recv-Key of the packet.
fn rekey_microsoft_attribute(
    attr: &mut Attribute,
    entry: &ProxyCacheEntry,
    identifier: u8,
    salts: &mut impl Iterator<Item = [u8; 2]>,
) -> bool {
    let is_key = |v: &VendorSpecific| {
        v.vendor_id == MICROSOFT_VENDOR_ID
            && matches!(
                v.vendor_type,
                MS_CHAP_MPPE_KEYS | MS_MPPE_SEND_KEY | MS_MPPE_RECV_KEY
            )
    };
    // An error: another type, or a Vendor-Specific attribute we cannot decode.
    let Ok(mut subs) = VendorSpecific::from_attribute(attr) else {
        return !is_undecodable_microsoft_attribute(attr, entry, identifier);
    };
    if !subs.iter().any(is_key) {
        return true;
    }

    subs.retain_mut(|sub| {
        if !is_key(sub) {
            return true;
        }
        match rekey_microsoft_key(sub, entry, salts) {
            Ok(value) => {
                sub.value = value;
                true
            }
            Err(e) => {
                warn!(
                    home_server = %entry.home_server.name,
                    identifier,
                    vendor_type = sub.vendor_type,
                    error = %e,
                    "Failed to re-encrypt MPPE key from home server; dropping it"
                );
                false
            }
        }
    });

    // An error: no sub-attribute is left. The size cannot be the reason, because
    // no key gets longer. Either way nothing under the home server's secret
    // goes to the NAS.
    match VendorSpecific::to_attribute_combined(&subs) {
        Ok(rekeyed) => {
            *attr = rekeyed;
            true
        }
        Err(_) => false,
    }
}

/// Whether `attr`, which did not decode, is a Microsoft attribute, with a
/// warning if it is. It must not reach the NAS: a key in it would still be under
/// the home server's secret, which for RadSec is the public "radsec" (RFC 6614
/// §2.3). Nothing is lost, as RFC 2548 §2 gives every Microsoft attribute the
/// format that this one does not have.
fn is_undecodable_microsoft_attribute(
    attr: &Attribute,
    entry: &ProxyCacheEntry,
    identifier: u8,
) -> bool {
    let is_microsoft = attr.attr_type == AttributeType::VendorSpecific as u8
        && attr.value.starts_with(&MICROSOFT_VENDOR_ID.to_be_bytes());
    if is_microsoft {
        warn!(
            home_server = %entry.home_server.name,
            identifier,
            "Malformed Microsoft attribute from home server; dropping it"
        );
    }
    is_microsoft
}

/// Why a Microsoft key attribute is not relayed.
#[derive(Debug, thiserror::Error)]
enum RekeyError {
    #[error(transparent)]
    Mppe(#[from] MppeError),
    #[error("MS-CHAP-MPPE-Keys in the reply to a request with User-Password")]
    SharedKeystream,
}

/// The value of the Microsoft key attribute `sub` for the NAS. The Request
/// Authenticator is the same on both hops; only the secret changes.
fn rekey_microsoft_key(
    sub: &VendorSpecific,
    entry: &ProxyCacheEntry,
    salts: &mut impl Iterator<Item = [u8; 2]>,
) -> Result<Vec<u8>, RekeyError> {
    let request_authenticator = &entry.original_request.authenticator;
    let home_secret = entry.home_server.secret();

    // RFC 2548 §2.4.1: hidden like a User-Password, without a salt. Beside a
    // User-Password in the request the first 16 octets of both would have the
    // same keystream, MD5(secret || Request Authenticator), on the hop to the
    // NAS, and their XOR would give password XOR key to an eavesdropper. The
    // attribute belongs to MS-CHAP requests only (§2.4.1), which have none.
    if sub.vendor_type == MS_CHAP_MPPE_KEYS {
        let has_password = entry
            .original_request
            .find_attribute(AttributeType::UserPassword as u8)
            .is_some();
        if has_password {
            return Err(RekeyError::SharedKeystream);
        }
        return Ok(rekey_ms_chap_mppe_keys(
            &sub.value,
            home_secret,
            &entry.client_secret,
            request_authenticator,
        )?);
    }

    // RFC 2548 §2.4.2, §2.4.3. There is a salt for each key; without one, the
    // zero salt is refused by `encrypt_key` and the key is dropped.
    let salt = salts.next().unwrap_or_default();
    let key = decrypt_key(&sub.value, home_secret, request_authenticator)?;
    Ok(encrypt_key(
        &key,
        &entry.client_secret,
        request_authenticator,
        salt,
    )?)
}

/// Re-encrypt every RFC 2868 Tunnel-Password from the home server pair to the
/// client pair with a fresh salt, in place and with its Tag as received. A
/// password that is recognised as not decryptable (bad framing, invalid Salt, a
/// Data-Length that does not fit) is removed and logged. A wrong secret can go
/// unnoticed, as Data-Length is the only check. Every other attribute is left
/// untouched.
fn rekey_tunnel_passwords(response: &mut Packet, entry: &ProxyCacheEntry) {
    let request_authenticator = &entry.original_request.authenticator;
    let is_tunnel_password = |a: &Attribute| a.attr_type == AttributeType::TunnelPassword as u8;

    let count = response
        .attributes
        .iter()
        .filter(|a| is_tunnel_password(a))
        .count();
    if count == 0 {
        return;
    }

    // RFC 2868 §3.5: every Salt in the packet must be unique, including those
    // the MS-MPPE keys (re-keyed just before us) already carry.
    let in_use: Vec<[u8; 2]> = response
        .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_SEND_KEY)
        .into_iter()
        .chain(response.find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_RECV_KEY))
        .filter_map(|v| v.value.get(..2).map(|s| [s[0], s[1]]))
        .collect();
    let mut salts = fresh_salts(count, &in_use).into_iter();

    let identifier = response.identifier;
    response.attributes.retain_mut(|attr| {
        if !is_tunnel_password(attr) {
            return true;
        }
        // There is a salt for each password; the zero salt would be refused.
        let salt = salts.next().unwrap_or_default();
        match tunnel_password::rekey(
            &attr.value,
            entry.home_server.secret(),
            &entry.client_secret,
            request_authenticator,
            salt,
        ) {
            Ok(value) => {
                attr.value = value;
                true
            }
            Err(e) => {
                warn!(
                    home_server = %entry.home_server.name,
                    identifier,
                    error = %e,
                    "Failed to re-encrypt Tunnel-Password from home server; dropping it"
                );
                false
            }
        }
    });
}

/// `count` distinct salts (MSB set) none of which appears in `in_use`.
/// [`generate_salts`] yields distinct values, so asking for `count + in_use.len()`
/// and discarding the ones already taken always leaves at least `count`.
fn fresh_salts(count: usize, in_use: &[[u8; 2]]) -> Vec<[u8; 2]> {
    let mut salts = generate_salts(count + in_use.len());
    salts.retain(|s| !in_use.contains(s));
    salts.truncate(count);
    salts
}

/// Recompute Message-Authenticator (RFC 3579 §3.2) over the rewritten packet
/// with the secret of the hop it is going to and the NAS's Request
/// Authenticator. An Access-* packet without one gets one, in front of the
/// other attributes. Other codes are left without (RFC 3579 §3.3 excludes it
/// from Accounting-Requests).
fn recompute_message_authenticator(
    packet: &mut Packet,
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> ProxyResult<()> {
    let is_access = matches!(
        packet.code,
        Code::AccessRequest | Code::AccessAccept | Code::AccessReject | Code::AccessChallenge
    );
    let has_ma = packet
        .find_attribute(AttributeType::MessageAuthenticator as u8)
        .is_some();
    if is_access || has_ma {
        add_message_authenticator(packet, request_authenticator, secret)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_escape::test_support::{capture_logs, lines_with};
    use crate::proxy::home_server::HomeServerConfig;
    use crate::proxy::identifiers::test_lease;
    use radius_proto::auth::{decrypt_user_password, encrypt_user_password};
    use radius_proto::calculate_message_authenticator;
    use radius_proto::{MppeKeys, TunnelPassword};
    use std::time::Duration;

    const HOME_SECRET: &[u8] = b"home_secret";
    const CLIENT_SECRET: &[u8] = b"test_secret";
    const REQUEST_AUTH: [u8; 16] = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae,
        0xaf,
    ];
    const PROXY_STATE: [u8; 16] = [0x50; 16];
    /// The Identifier the NAS chose and the one the proxy forwards under.
    const NAS_IDENTIFIER: u8 = 0x2a;
    const UPSTREAM_IDENTIFIER: u8 = 7;

    fn test_keys() -> MppeKeys {
        MppeKeys {
            send_key: Zeroizing::new((0x01..=0x20).collect()),
            recv_key: Zeroizing::new((0x21..=0x40).collect()),
        }
    }

    /// Cache entry for a request the proxy forwarded: the NAS's request plus our
    /// Proxy-State, authenticated by `REQUEST_AUTH`.
    fn create_test_entry(source: SocketAddr) -> ProxyCacheEntry {
        let mut request = Packet::new(Code::AccessRequest, UPSTREAM_IDENTIFIER, REQUEST_AUTH);
        request
            .add_attribute(Attribute::string(AttributeType::UserName as u8, "testuser").unwrap());
        request.add_attribute(
            Attribute::new(AttributeType::ProxyState as u8, PROXY_STATE.to_vec()).unwrap(),
        );
        ProxyCacheEntry {
            original_request: request,
            nas_identifier: NAS_IDENTIFIER,
            identifier: test_lease(UPSTREAM_IDENTIFIER),
            original_source: source,
            home_server: create_test_home_server(),
            sent_at: Instant::now(),
            retry_count: 0,
            moved_from: None,
            nas_user_name: None,
            reject_failures: 0,
            proxy_state: PROXY_STATE,
            client_secret: CLIENT_SECRET.to_vec().into(),
            sent_on_connection: None,
            reply_slot: ReplySlot::default(),
        }
    }

    /// Finalize a home server reply: echo our Proxy-State, then compute both
    /// authenticators under the home server secret.
    fn finalize_home_response(mut response: Packet) -> Packet {
        response.add_attribute(
            Attribute::new(AttributeType::ProxyState as u8, PROXY_STATE.to_vec()).unwrap(),
        );
        recompute_message_authenticator(&mut response, &REQUEST_AUTH, HOME_SECRET).unwrap();
        sign_as_is(response, HOME_SECRET)
    }

    /// Only the Response Authenticator, over whatever `response` holds. With a
    /// bad or missing Message-Authenticator this is what a Blast-RADIUS
    /// forgery looks like to the proxy: the MD5 digest verifies.
    fn sign_as_is(mut response: Packet, secret: &[u8]) -> Packet {
        response.authenticator = calculate_response_authenticator(&response, &REQUEST_AUTH, secret);
        response
    }

    /// Access-Accept as a home server would send it after EAP-TLS: EAP-Success,
    /// Message-Authenticator and the MPPE keys encrypted under the home pair.
    fn home_access_accept_with_keys() -> Packet {
        let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
        response.add_attribute(
            Attribute::new(
                AttributeType::EapMessage as u8,
                vec![0x03, 0x01, 0x00, 0x04],
            )
            .unwrap(),
        );
        response.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        for attr in test_keys()
            .to_attributes_with_salts(HOME_SECRET, &REQUEST_AUTH, [0x80, 0x01], [0x80, 0x02])
            .unwrap()
        {
            response.add_attribute(attr);
        }
        finalize_home_response(response)
    }

    fn mppe_ciphertexts(packet: &Packet) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let send = packet
            .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_SEND_KEY)
            .into_iter()
            .map(|v| v.value)
            .collect();
        let recv = packet
            .find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_MPPE_RECV_KEY)
            .into_iter()
            .map(|v| v.value)
            .collect();
        (send, recv)
    }

    /// Message-Authenticator check mirroring what a NAS does (RFC 3579 §3.2).
    fn message_authenticator_valid(
        packet: &Packet,
        request_auth: &[u8; 16],
        secret: &[u8],
    ) -> bool {
        let received = packet
            .find_attribute(AttributeType::MessageAuthenticator as u8)
            .map(|a| a.value.clone())
            .expect("Message-Authenticator present");
        let mut zeroed = packet.clone();
        zeroed.authenticator = *request_auth;
        for ma in zeroed
            .attributes
            .iter_mut()
            .filter(|a| a.attr_type == AttributeType::MessageAuthenticator as u8)
        {
            ma.value = vec![0u8; 16];
        }
        calculate_message_authenticator(&zeroed.encode().unwrap(), secret).to_vec() == received
    }

    #[test]
    fn rewrite_rekeys_mppe_from_home_secret_to_client_secret() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let home_response = home_access_accept_with_keys();
        let (home_send, home_recv) = mppe_ciphertexts(&home_response);

        let relayed = rewrite_response_for_nas(home_response, &entry).unwrap();

        // The NAS accepts the packet under its own secret ...
        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        assert!(message_authenticator_valid(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        // ... our Proxy-State is gone, everything else survived ...
        assert!(
            relayed
                .find_attribute(AttributeType::ProxyState as u8)
                .is_none()
        );
        assert!(
            relayed
                .find_attribute(AttributeType::EapMessage as u8)
                .is_some()
        );
        // ... and the keys decrypt under the client pair to the home server's keys.
        let decrypted = MppeKeys::from_packet(&relayed, CLIENT_SECRET, &REQUEST_AUTH)
            .unwrap()
            .expect("MPPE keys present");
        assert_eq!(decrypted, test_keys());

        // Exactly one of each, with ciphertext that differs from the home server's
        // (different secret and fresh salts), and no longer decryptable as-is
        // under the home pair.
        let (send, recv) = mppe_ciphertexts(&relayed);
        assert_eq!(send.len(), 1);
        assert_eq!(recv.len(), 1);
        assert_ne!(send, home_send);
        assert_ne!(recv, home_recv);
        assert!(
            MppeKeys::from_packet(&relayed, HOME_SECRET, &REQUEST_AUTH)
                .map(|k| k != Some(test_keys()))
                .unwrap_or(true)
        );
    }

    /// With a stripped realm the NAS gets its own User-Name back, but only for
    /// the one that was sent, only in an Access-Accept, and only if it fits.
    #[test]
    fn rewrite_restores_the_user_name_that_was_stripped() {
        let name = |value: &str| attribute(AttributeType::UserName, value.as_bytes());
        let relay = |entry: &ProxyCacheEntry, code, attributes: Vec<Attribute>| {
            let mut reply = Packet::new(code, UPSTREAM_IDENTIFIER, [0u8; 16]);
            reply.attributes = attributes;
            let relayed = rewrite_response_for_nas(finalize_home_response(reply), entry).unwrap();
            assert!(verify_response_authenticator(
                &relayed,
                &REQUEST_AUTH,
                CLIENT_SECRET
            ));
            assert!(message_authenticator_valid(
                &relayed,
                &REQUEST_AUTH,
                CLIENT_SECRET
            ));
            relayed
        };
        let names = |packet: &Packet| -> Vec<String> {
            packet
                .find_all_attributes(AttributeType::UserName as u8)
                .iter()
                .map(|a| a.as_string().unwrap())
                .collect()
        };
        const ACCEPT: Code = Code::AccessAccept;
        let not_stripped = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let mut entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        entry.nas_user_name = Some(name("testuser@a.example"));

        for (case, entry, code, got, expected) in [
            ("sent", &entry, ACCEPT, "testuser", "testuser@a.example"),
            ("another", &entry, ACCEPT, "Testuser", "Testuser"),
            ("longer", &entry, ACCEPT, "testuser2", "testuser2"),
            (
                "not stripped",
                &not_stripped,
                ACCEPT,
                "testuser",
                "testuser",
            ),
            ("reject", &entry, Code::AccessReject, "testuser", "testuser"),
        ] {
            assert_eq!(
                names(&relay(entry, code, vec![name(got)])),
                [expected],
                "{case}"
            );
        }
        assert!(names(&relay(&entry, ACCEPT, vec![])).is_empty());

        // 4096 octets with the long name, then one more: header 20,
        // Message-Authenticator 18, User-Name. The home server's reply has our
        // Proxy-State too, so only a name that grows by more than 18 can matter.
        let long = format!("testuser@{}.example", "a".repeat(100));
        entry.nas_user_name = Some(name(&long));
        for (room, expected) in [(0, long.as_str()), (1, "testuser")] {
            let mut attributes = vec![name("testuser")];
            attributes.extend((0..15).map(|_| attribute(AttributeType::Class, &[1; 253])));
            let rest = 4096 - 20 - 18 - (2 + long.len()) - 15 * 255 - 2 + room;
            attributes.push(attribute(AttributeType::Class, &vec![1; rest]));
            let relayed = relay(&entry, ACCEPT, attributes);
            assert_eq!(names(&relayed), [expected]);
            let length = relayed.encode().unwrap().len();
            assert_eq!(
                length,
                if room == 0 {
                    4096
                } else {
                    4097 + 8 - long.len()
                }
            );
        }
    }

    /// RFC 3579 §2.6.5: Reply-Message is not relayed beside EAP-Message, and
    /// the NAS can verify what is left. Other replies are relayed as they are.
    #[test]
    fn rewrite_removes_reply_message_only_beside_eap_message() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        for code in [
            Code::AccessAccept,
            Code::AccessReject,
            Code::AccessChallenge,
        ] {
            for eap in [true, false] {
                let mut response = Packet::new(code, UPSTREAM_IDENTIFIER, [0u8; 16]);
                let mut add = |ty: AttributeType, value: &[u8]| {
                    response.add_attribute(Attribute::new(ty as u8, value.to_vec()).unwrap());
                };
                add(AttributeType::ReplyMessage, b"one");
                if eap {
                    add(AttributeType::EapMessage, &[4, 1, 0, 4]);
                }
                add(AttributeType::MessageAuthenticator, &[0; 16]);
                add(AttributeType::Class, b"class");
                add(AttributeType::ReplyMessage, b"two");
                let mac = {
                    let mut signed = response.clone();
                    signed.add_attribute(
                        Attribute::new(AttributeType::ProxyState as u8, PROXY_STATE.to_vec())
                            .unwrap(),
                    );
                    signed.authenticator = REQUEST_AUTH;
                    calculate_message_authenticator(&signed.encode().unwrap(), HOME_SECRET)
                };
                for a in &mut response.attributes {
                    if a.attr_type == AttributeType::MessageAuthenticator as u8 {
                        a.value = mac.to_vec();
                    }
                }

                let relayed =
                    rewrite_response_for_nas(finalize_home_response(response), &entry).unwrap();

                let types: Vec<_> = relayed.attributes.iter().map(|a| a.attr_type).collect();
                let expected: &[u8] = if eap {
                    &[80, 79, 25]
                } else {
                    &[80, 18, 25, 18]
                };
                assert_eq!(types, expected, "{code:?}, EAP: {eap}");
                assert!(verify_response_authenticator(
                    &relayed,
                    &REQUEST_AUTH,
                    CLIENT_SECRET
                ));
                assert!(message_authenticator_valid(
                    &relayed,
                    &REQUEST_AUTH,
                    CLIENT_SECRET
                ));
            }
        }
    }

    #[test]
    fn rewrite_without_mppe_keys_leaves_attributes_alone() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
        response
            .add_attribute(Attribute::integer(AttributeType::SessionTimeout as u8, 3600).unwrap());
        let home_response = finalize_home_response(response);

        let relayed = rewrite_response_for_nas(home_response, &entry).unwrap();

        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        assert_eq!(
            attribute_types(&relayed),
            [
                AttributeType::MessageAuthenticator as u8,
                AttributeType::SessionTimeout as u8
            ]
        );
    }

    #[test]
    fn rewrite_drops_undecryptable_mppe_keys_but_keeps_other_vsas() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
        // A Send-Key encrypted under the wrong Request Authenticator (as a buggy
        // or misconfigured home server might emit) and no Recv-Key at all.
        let bad = encrypt_key(
            &test_keys().send_key,
            HOME_SECRET,
            &[0x11; 16],
            [0x80, 0x09],
        )
        .unwrap();
        // Share the VSA with MS-MPPE-Encryption-Policy (7), which must survive.
        let policy = VendorSpecific::new(MICROSOFT_VENDOR_ID, 7, vec![0, 0, 0, 1]).unwrap();
        let send = VendorSpecific::new(MICROSOFT_VENDOR_ID, MS_MPPE_SEND_KEY, bad).unwrap();
        response
            .add_attribute(VendorSpecific::to_attribute_combined(&[policy.clone(), send]).unwrap());
        let home_response = finalize_home_response(response);

        let relayed = rewrite_response_for_nas(home_response, &entry).unwrap();

        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        let (send, recv) = mppe_ciphertexts(&relayed);
        assert!(
            send.is_empty(),
            "undecryptable Send-Key must not be forwarded"
        );
        assert!(recv.is_empty());
        assert_eq!(
            relayed.find_vendor_attributes(MICROSOFT_VENDOR_ID, 7),
            vec![policy]
        );
        assert_eq!(
            MppeKeys::from_packet(&relayed, CLIENT_SECRET, &REQUEST_AUTH).unwrap(),
            None
        );
    }

    fn microsoft(vendor_type: u8, value: Vec<u8>) -> VendorSpecific {
        VendorSpecific::new(MICROSOFT_VENDOR_ID, vendor_type, value).unwrap()
    }

    /// An Access-Accept of the home server with these attributes, rewritten.
    fn relay(entry: &ProxyCacheEntry, attributes: Vec<Attribute>) -> Packet {
        let mut response = Packet::new(Code::AccessAccept, UPSTREAM_IDENTIFIER, [0u8; 16]);
        for attribute in attributes {
            response.add_attribute(attribute);
        }
        rewrite_response_for_nas(finalize_home_response(response), entry).unwrap()
    }

    /// (vendor, vendor type) of the sub-attributes, one list per attribute 26.
    fn vendor_layout(packet: &Packet) -> Vec<Vec<(u32, u8)>> {
        packet
            .attributes
            .iter()
            .filter_map(|a| VendorSpecific::from_attribute(a).ok())
            .map(|subs| subs.iter().map(|s| (s.vendor_id, s.vendor_type)).collect())
            .collect()
    }

    /// RFC 2865 §5: a proxy keeps the order of attributes of the same type.
    #[test]
    fn rewrite_keeps_the_order_of_vendor_attributes() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let mut attributes = test_keys()
            .to_attributes(HOME_SECRET, &REQUEST_AUTH)
            .unwrap();
        let ms_chap = microsoft(MS_CHAP_MPPE_KEYS, vec![0x77; 32]);
        attributes.push(ms_chap.to_attribute().unwrap());
        let other_vendor = VendorSpecific::new(9, 1, b"shell:priv-lvl=1".to_vec()).unwrap();
        attributes.push(other_vendor.to_attribute().unwrap());
        // The keys between other sub-attributes of one attribute.
        let salts = [[0x80, 0x71], [0x80, 0x72]];
        let key = |salt| encrypt_key(&test_keys().send_key, HOME_SECRET, &REQUEST_AUTH, salt);
        let shared = [
            microsoft(7, vec![0, 0, 0, 1]),
            microsoft(MS_MPPE_SEND_KEY, key(salts[0]).unwrap()),
            microsoft(8, vec![0, 0, 0, 6]),
            microsoft(MS_MPPE_RECV_KEY, key(salts[1]).unwrap()),
        ];
        attributes.push(VendorSpecific::to_attribute_combined(&shared).unwrap());

        let relayed = relay(&entry, attributes);

        assert_eq!(
            vendor_layout(&relayed),
            [
                vec![(311, 16)],
                vec![(311, 17)],
                vec![(311, 12)],
                vec![(9, 1)],
                vec![(311, 7), (311, 16), (311, 8), (311, 17)],
            ]
        );
        // Every key is for the NAS, and every salt is used once.
        let (send, recv) = mppe_ciphertexts(&relayed);
        let mut seen = std::collections::HashSet::new();
        for (value, plain) in [
            (&send[0], test_keys().send_key),
            (&recv[0], test_keys().recv_key),
            (&send[1], test_keys().send_key),
            (&recv[1], test_keys().send_key),
        ] {
            assert!(decrypt_key(value, CLIENT_SECRET, &REQUEST_AUTH).unwrap() == plain);
            assert!(seen.insert([value[0], value[1]]), "salt used twice");
        }
    }

    /// RFC 2548 §2.4.2 and §2.4.3 define the two keys separately, so one alone
    /// is relayed. The home server's value was computed from §2.4.2 outside this
    /// codebase (tests/vectors/proxy_rekey_vectors.py), with
    /// test_keys().recv_key as the key.
    #[test]
    fn rewrite_rekeys_a_lone_mppe_key() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let from_home = "81230aa93a4ec75713c21decebe6b1f2d3e59737dea28448033082f4cd81ff81\
                         f8dfe716ad1afa675cf27a45ae2b67c36e56";
        let key = microsoft(MS_MPPE_RECV_KEY, hex::decode(from_home).unwrap());

        let relayed = relay(&entry, vec![key.to_attribute().unwrap()]);

        let (send, recv) = mppe_ciphertexts(&relayed);
        assert_eq!((send.len(), recv.len()), (0, 1));
        assert_ne!(recv[0], key.value);
        assert!(
            decrypt_key(&recv[0], CLIENT_SECRET, &REQUEST_AUTH).unwrap() == test_keys().recv_key,
            "Recv-Key under the client pair"
        );
    }

    /// One bad key costs only itself: not the other keys, nor what shares its
    /// attribute.
    #[test]
    fn rewrite_drops_only_the_key_it_cannot_rekey() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        for bad in [
            microsoft(MS_CHAP_MPPE_KEYS, vec![0x77; 24]),
            microsoft(MS_CHAP_MPPE_KEYS, vec![0x77; 48]),
            microsoft(MS_CHAP_MPPE_KEYS, Vec::new()),
            microsoft(MS_MPPE_SEND_KEY, vec![0x80; 19]),
            microsoft(MS_MPPE_SEND_KEY, vec![0x00; 18]),
        ] {
            let case = (bad.vendor_type, bad.value.len());
            let shared = [microsoft(7, vec![0, 0, 0, 1]), bad.clone()];
            let mut attributes = vec![
                bad.to_attribute().unwrap(),
                VendorSpecific::to_attribute_combined(&shared).unwrap(),
            ];
            attributes.extend(
                test_keys()
                    .to_attributes(HOME_SECRET, &REQUEST_AUTH)
                    .unwrap(),
            );

            let relayed = relay(&entry, attributes);

            assert_eq!(
                vendor_layout(&relayed),
                [[(311, 7)], [(311, 16)], [(311, 17)]],
                "{case:?}"
            );
            let keys = MppeKeys::from_packet(&relayed, CLIENT_SECRET, &REQUEST_AUTH).unwrap();
            assert!(keys == Some(test_keys()), "{case:?}");
        }
    }

    /// A Microsoft attribute that does not decode may have a key in it, under a
    /// secret that is public with RadSec, so the NAS does not get it. Nothing
    /// else is removed.
    #[test]
    fn rewrite_drops_a_malformed_microsoft_attribute() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let vsa = |value: Vec<u8>| Attribute::new(26, value).unwrap();
        let salted = |plain| encrypt_key(plain, HOME_SECRET, &REQUEST_AUTH, [0x80, 0x71]).unwrap();
        let key = microsoft(MS_MPPE_RECV_KEY, salted(&test_keys().recv_key)).encode_value();
        let ms_chap = microsoft(MS_CHAP_MPPE_KEYS, vec![0x77; 32]).encode_value();
        let policy = microsoft(7, vec![0, 0, 0, 1]).to_attribute().unwrap();

        let stray_octet = |value: &[u8]| [value, &[0]].concat();
        // Octet 5 is the Vendor-Length of the first sub-attribute.
        let vendor_length = |length: u8| {
            let mut value = key.clone();
            value[5] = length;
            value
        };
        for (case, malformed) in [
            ("Recv-Key, stray octet", stray_octet(&key)),
            ("MS-CHAP keys, stray octet", stray_octet(&ms_chap)),
            ("Vendor-Length too long", vendor_length(key[5] + 1)),
            ("Vendor-Length too short", vendor_length(key[5] - 1)),
            ("Vendor-Length 0", vendor_length(0)),
            ("Vendor-Id alone", key[..4].to_vec()),
        ] {
            let attribute = vsa(malformed.clone());
            assert!(
                VendorSpecific::from_attribute(&attribute).is_err(),
                "{case}"
            );
            // The same octets of another vendor (Cisco, 9), and no Vendor-Id.
            let mut other = malformed;
            other[..4].copy_from_slice(&[0, 0, 0, 9]);
            let kept = [policy.clone(), vsa(other), vsa(vec![0, 0, 1])];
            let [first, second, third] = kept.clone();

            let relayed = relay(&entry, vec![first, attribute, second, third]);

            let vendor: Vec<_> = relayed
                .attributes
                .into_iter()
                .filter(|a| a.attr_type == 26)
                .collect();
            assert_eq!(vendor, kept, "{case}");
        }
    }

    /// RFC 2548 §2.4.1: MS-CHAP-MPPE-Keys has the keystream of the
    /// User-Password in the request, so it does not answer a PAP login. The
    /// other keys have a salt and stay.
    #[test]
    fn rewrite_drops_ms_chap_mppe_keys_in_the_reply_to_a_pap_login() {
        let ms_chap = microsoft(MS_CHAP_MPPE_KEYS, vec![0x77; 32]);
        for pap in [true, false] {
            let mut entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
            if pap {
                let password = Attribute::new(AttributeType::UserPassword as u8, vec![0x55; 16]);
                entry.original_request.add_attribute(password.unwrap());
            }
            let shared = [microsoft(7, vec![0, 0, 0, 1]), ms_chap.clone()];
            let mut attributes = vec![
                ms_chap.to_attribute().unwrap(),
                VendorSpecific::to_attribute_combined(&shared).unwrap(),
            ];
            attributes.extend(
                test_keys()
                    .to_attributes(HOME_SECRET, &REQUEST_AUTH)
                    .unwrap(),
            );

            let relayed = relay(&entry, attributes);

            let expected = if pap {
                vec![vec![(311, 7)], vec![(311, 16)], vec![(311, 17)]]
            } else {
                vec![
                    vec![(311, 12)],
                    vec![(311, 7), (311, 12)],
                    vec![(311, 16)],
                    vec![(311, 17)],
                ]
            };
            assert_eq!(vendor_layout(&relayed), expected, "PAP: {pap}");
        }
    }

    /// A Microsoft attribute or key that is not relayed leaves one warning that
    /// names the home server, and nothing that is relayed leaves one. The value,
    /// hidden only by a secret that is public with RadSec, is not in the log.
    #[test]
    fn rewrite_warns_about_dropped_microsoft_keys_without_their_value() {
        let mut entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let password = Attribute::new(AttributeType::UserPassword as u8, vec![0x55; 16]).unwrap();
        entry.original_request.add_attribute(password);
        let ms_chap = microsoft(MS_CHAP_MPPE_KEYS, vec![0x77; 32]);
        let malformed = [&ms_chap.encode_value()[..], &[0]].concat();
        let mut other_vendor = malformed.clone();
        other_vendor[..4].copy_from_slice(&[0, 0, 0, 9]);
        let vsa = |value: Vec<u8>| Attribute::new(26, value).unwrap();

        for (case, attribute, warning) in [
            (
                "malformed",
                vsa(malformed),
                Some("Malformed Microsoft attribute from home server"),
            ),
            (
                "MS-CHAP keys for a PAP login",
                ms_chap.to_attribute().unwrap(),
                Some("Failed to re-encrypt MPPE key from home server"),
            ),
            ("malformed, another vendor", vsa(other_vendor), None),
        ] {
            let (_, log) = capture_logs(|| relay(&entry, vec![attribute]));
            let warnings = lines_with(&log, "WARN");
            assert_eq!(warnings.len(), usize::from(warning.is_some()), "{case}");
            if let Some(warning) = warning {
                assert!(warnings[0].contains(warning), "{case}: {}", warnings[0]);
                assert!(warnings[0].contains("home_server=Test Server"), "{case}");
            }
            // 0x77 as hex, as `Debug` of a byte slice, and as text.
            for value in ["7777", "119, 119", "wwww"] {
                assert!(!log.contains(value), "{case}: the value is in the log");
            }
        }
    }

    fn test_tunnel_passwords() -> Vec<TunnelPassword> {
        vec![
            TunnelPassword {
                tag: 0x01,
                password: b"l2tp-primary-secret".to_vec().into(),
            },
            TunnelPassword {
                tag: 0x02,
                password: Zeroizing::new((0x30..=0x6f).collect()),
            },
        ]
    }

    fn tunnel_password_values(packet: &Packet) -> Vec<Vec<u8>> {
        packet
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::TunnelPassword as u8)
            .map(|a| a.value.clone())
            .collect()
    }

    /// Access-Accept from a home server provisioning two tunnels: tagged
    /// Tunnel-Type / Tunnel-Medium-Type around each Tunnel-Password (so order
    /// matters), plus MPPE keys to share the salt space with.
    fn home_access_accept_with_tunnel_passwords() -> Packet {
        let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
        for (i, tp) in test_tunnel_passwords().iter().enumerate() {
            // Tunnel-Type (64), tagged, L2TP (3).
            response.add_attribute(Attribute::new(64, vec![tp.tag, 0, 0, 3]).unwrap());
            response.add_attribute(
                tp.to_attribute_with_salt(HOME_SECRET, &REQUEST_AUTH, [0x80, 0x10 + i as u8])
                    .unwrap(),
            );
            // Tunnel-Medium-Type (65), tagged, IPv4 (1).
            response.add_attribute(Attribute::new(65, vec![tp.tag, 0, 0, 1]).unwrap());
        }
        for attr in test_keys()
            .to_attributes_with_salts(HOME_SECRET, &REQUEST_AUTH, [0x80, 0x01], [0x80, 0x02])
            .unwrap()
        {
            response.add_attribute(attr);
        }
        finalize_home_response(response)
    }

    #[test]
    fn rewrite_reencrypts_tunnel_password_from_home_secret_to_client_secret() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let home_response = home_access_accept_with_tunnel_passwords();
        let home_values = tunnel_password_values(&home_response);
        let home_types: Vec<u8> = home_response
            .attributes
            .iter()
            .map(|a| a.attr_type)
            .filter(|t| *t != AttributeType::ProxyState as u8)
            .collect();

        let relayed = rewrite_response_for_nas(home_response, &entry).unwrap();

        // The NAS accepts the packet under its own secret ...
        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        // ... attribute order is intact, so the tagged tunnel groups still line
        // up ...
        let relayed_types: Vec<u8> = relayed.attributes.iter().map(|a| a.attr_type).collect();
        assert_eq!(relayed_types, home_types);

        // ... each Tunnel-Password decrypts under the client pair to the home
        // server's password with its Tag preserved ...
        let decrypted: Vec<TunnelPassword> = relayed
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::TunnelPassword as u8)
            .map(|a| TunnelPassword::from_attribute(a, CLIENT_SECRET, &REQUEST_AUTH).unwrap())
            .collect();
        assert_eq!(decrypted, test_tunnel_passwords());

        // ... with ciphertext that differs from the home server's (different
        // secret and fresh salts), tags in the clear and no longer decryptable
        // as-is under the home pair.
        let values = tunnel_password_values(&relayed);
        assert_eq!(values.len(), 2);
        assert_ne!(values, home_values);
        assert_eq!(values[0][0], 0x01);
        assert_eq!(values[1][0], 0x02);
        for (a, h) in relayed
            .attributes
            .iter()
            .filter(|a| a.attr_type == AttributeType::TunnelPassword as u8)
            .zip(test_tunnel_passwords())
        {
            if let Ok(p) = TunnelPassword::from_attribute(a, HOME_SECRET, &REQUEST_AUTH) {
                assert_ne!(p, h);
            }
        }

        // Every salt in the packet is distinct: both Tunnel-Passwords and the
        // two MPPE keys.
        let (send, recv) = mppe_ciphertexts(&relayed);
        let mut salts: Vec<[u8; 2]> = values
            .iter()
            .map(|v| [v[1], v[2]])
            .chain(send.iter().chain(recv.iter()).map(|v| [v[0], v[1]]))
            .collect();
        assert!(salts.iter().all(|s| s[0] & 0x80 != 0));
        salts.sort_unstable();
        salts.dedup();
        assert_eq!(salts.len(), 4, "salts must be unique within the packet");

        // MPPE keys are still re-keyed alongside.
        assert_eq!(
            MppeKeys::from_packet(&relayed, CLIENT_SECRET, &REQUEST_AUTH).unwrap(),
            Some(test_keys())
        );
    }

    #[test]
    fn rewrite_drops_undecryptable_tunnel_password_but_keeps_the_rest() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let good = test_tunnel_passwords().remove(0);
        let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
        response.add_attribute(Attribute::new(64, vec![good.tag, 0, 0, 3]).unwrap());
        response.add_attribute(
            good.to_attribute_with_salt(HOME_SECRET, &REQUEST_AUTH, [0x80, 0x10])
                .unwrap(),
        );
        // A Tunnel-Password encrypted under the wrong Request Authenticator (as a
        // buggy or misconfigured home server might emit). With this salt the
        // keystream mismatch deterministically yields a Data-Length octet larger
        // than the single plaintext block, so decryption fails ...
        response.add_attribute(
            TunnelPassword {
                tag: 0x02,
                password: b"never-forwarded".to_vec().into(),
            }
            .to_attribute_with_salt(HOME_SECRET, &[0x11; 16], [0x80, 0x15])
            .unwrap(),
        );
        // ... and one whose Tag means nothing, which is no reason to drop it
        // (RFC 2868 §3.5).
        let mut other_tag = good
            .to_attribute_with_salt(HOME_SECRET, &REQUEST_AUTH, [0x80, 0x12])
            .unwrap();
        other_tag.value[0] = 0x20;
        response.add_attribute(other_tag);
        response
            .add_attribute(Attribute::integer(AttributeType::SessionTimeout as u8, 3600).unwrap());
        let home_response = finalize_home_response(response);

        let relayed = rewrite_response_for_nas(home_response, &entry).unwrap();

        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        let relayed_types: Vec<u8> = relayed.attributes.iter().map(|a| a.attr_type).collect();
        assert_eq!(
            relayed_types,
            vec![
                AttributeType::MessageAuthenticator as u8,
                64,
                AttributeType::TunnelPassword as u8,
                AttributeType::TunnelPassword as u8,
                AttributeType::SessionTimeout as u8
            ]
        );
        let values = tunnel_password_values(&relayed);
        for (value, tag) in values.iter().zip([good.tag, 0x20]) {
            let (got, password) =
                tunnel_password::decrypt(value, CLIENT_SECRET, &REQUEST_AUTH).unwrap();
            assert_eq!(got, tag);
            assert!(password == good.password, "password with Tag {tag:#04x}");
        }
    }

    #[test]
    fn rewrite_rejects_response_with_bad_home_authenticator() {
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let mut home_response = home_access_accept_with_keys();
        home_response.authenticator[0] ^= 0xff;

        match rewrite_response_for_nas(home_response, &entry) {
            Err(ProxyError::InvalidResponseAuthenticator) => {}
            other => panic!(
                "expected InvalidResponseAuthenticator, got {:?}",
                other.map(|_| ())
            ),
        }
    }

    #[tokio::test]
    async fn handle_response_relays_rekeyed_accept_to_nas() {
        // A loopback socket stands in for the NAS.
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nas_addr = nas.local_addr().unwrap();

        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let entry = create_test_entry(nas_addr);
        let home_addr = entry.home_server.address;
        cache.insert(entry).unwrap();

        handler
            .handle_response(home_access_accept_with_keys(), home_addr)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
            .await
            .expect("relayed response within 5s")
            .unwrap();
        assert_eq!(from, handler.socket().local_addr().unwrap());
        let relayed = Packet::decode(&buf[..len]).unwrap();

        assert_eq!(relayed.code, Code::AccessAccept);
        assert_eq!(relayed.identifier, NAS_IDENTIFIER);
        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        assert!(message_authenticator_valid(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        assert_eq!(
            MppeKeys::from_packet(&relayed, CLIENT_SECRET, &REQUEST_AUTH).unwrap(),
            Some(test_keys())
        );
        assert!(cache.get(&PROXY_STATE).is_none(), "entry consumed");
    }

    // ---- Request leg -----------------------------------------------------

    /// PAP plaintext the NAS sends. Built at runtime (not a literal) so the
    /// value is not mistaken for a hard-coded credential by static analysis.
    fn pap_password() -> String {
        ('a'..='p').collect()
    }

    /// Sign an Access-Request the way a NAS does: Message-Authenticator under
    /// `secret` with the Request Authenticator as the Authenticator field.
    fn sign_request(mut request: Packet, secret: &[u8]) -> Packet {
        recompute_message_authenticator(&mut request, &REQUEST_AUTH, secret).unwrap();
        request
    }

    /// PAP Access-Request from the NAS: User-Password under the client pair and
    /// Message-Authenticator under the client secret (RFC 5080 §2.2.2 BlastRADIUS
    /// mitigation makes NASes send one on every Access-Request).
    fn nas_pap_request() -> Packet {
        let mut request = Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH);
        request.add_attribute(Attribute::string(AttributeType::UserName as u8, "alice").unwrap());
        request.add_attribute(
            Attribute::new(
                AttributeType::UserPassword as u8,
                encrypt_user_password(pap_password(), CLIENT_SECRET, &REQUEST_AUTH).unwrap(),
            )
            .unwrap(),
        );
        request.add_attribute(Attribute::integer(AttributeType::NasPort as u8, 3).unwrap());
        request.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        sign_request(request, CLIENT_SECRET)
    }

    /// EAP Access-Request from the NAS (an EAP-Response/Identity) with the
    /// Message-Authenticator RFC 3579 §3.2 mandates.
    fn nas_eap_request() -> Packet {
        let mut request = Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH);
        request.add_attribute(Attribute::string(AttributeType::UserName as u8, "alice").unwrap());
        request.add_attribute(
            Attribute::new(
                AttributeType::EapMessage as u8,
                vec![0x02, 0x01, 0x00, 0x0a, 0x01, b'a', b'l', b'i', b'c', b'e'],
            )
            .unwrap(),
        );
        request.add_attribute(Attribute::new(AttributeType::State as u8, vec![0x55; 8]).unwrap());
        request.add_attribute(
            Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
        );
        sign_request(request, CLIENT_SECRET)
    }

    fn attribute_types(packet: &Packet) -> Vec<u8> {
        packet.attributes.iter().map(|a| a.attr_type).collect()
    }

    #[test]
    fn rewrite_request_rekeys_user_password_and_message_authenticator() {
        let nas_request = nas_pap_request();
        assert!(message_authenticator_valid(
            &nas_request,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        let nas_password = nas_request
            .find_attribute(AttributeType::UserPassword as u8)
            .unwrap()
            .value
            .clone();

        let forwarded = rewrite_request_for_home_server(
            nas_request.clone(),
            PROXY_STATE,
            UPSTREAM_IDENTIFIER,
            CLIENT_SECRET,
            HOME_SECRET,
        )
        .unwrap();

        // Request Authenticator and attribute order are intact, the Identifier
        // is ours and our Proxy-State is appended last.
        assert_eq!(forwarded.authenticator, REQUEST_AUTH);
        assert_eq!(forwarded.identifier, UPSTREAM_IDENTIFIER);
        assert_ne!(forwarded.identifier, nas_request.identifier);
        let mut expected_types = attribute_types(&nas_request);
        expected_types.push(AttributeType::ProxyState as u8);
        assert_eq!(attribute_types(&forwarded), expected_types);
        assert_eq!(
            forwarded.attributes.last().unwrap().value,
            PROXY_STATE.to_vec()
        );

        // The home server accepts the Message-Authenticator under its secret,
        // and the NAS's HMAC no longer verifies.
        assert!(message_authenticator_valid(
            &forwarded,
            &REQUEST_AUTH,
            HOME_SECRET
        ));
        assert!(!message_authenticator_valid(
            &forwarded,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));

        // User-Password decrypts under the home server pair to the NAS's
        // password, with ciphertext that differs from what the NAS sent.
        let home_password = &forwarded
            .find_attribute(AttributeType::UserPassword as u8)
            .unwrap()
            .value;
        assert_ne!(*home_password, nas_password);
        assert!(
            *decrypt_user_password(home_password, HOME_SECRET, &REQUEST_AUTH).unwrap()
                == pap_password(),
            "User-Password under the home server pair"
        );
        assert!(
            !decrypt_user_password(home_password, CLIENT_SECRET, &REQUEST_AUTH)
                .is_ok_and(|p| *p == pap_password()),
            "User-Password still under the client pair"
        );

        // Everything else is byte-for-byte what the NAS sent.
        assert_eq!(
            forwarded.find_attribute(AttributeType::UserName as u8),
            nas_request.find_attribute(AttributeType::UserName as u8)
        );
        assert_eq!(
            forwarded.find_attribute(AttributeType::NasPort as u8),
            nas_request.find_attribute(AttributeType::NasPort as u8)
        );
    }

    #[test]
    fn rewrite_request_resigns_eap_request_for_home_server() {
        let nas_request = nas_eap_request();

        let forwarded = rewrite_request_for_home_server(
            nas_request.clone(),
            PROXY_STATE,
            UPSTREAM_IDENTIFIER,
            CLIENT_SECRET,
            HOME_SECRET,
        )
        .unwrap();

        assert_eq!(forwarded.authenticator, REQUEST_AUTH);
        assert!(message_authenticator_valid(
            &forwarded,
            &REQUEST_AUTH,
            HOME_SECRET
        ));
        assert!(!message_authenticator_valid(
            &forwarded,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        // Exactly one Message-Authenticator; EAP-Message and State untouched;
        // no User-Password invented.
        assert_eq!(
            forwarded
                .attributes
                .iter()
                .filter(|a| a.attr_type == AttributeType::MessageAuthenticator as u8)
                .count(),
            1
        );
        assert_eq!(
            forwarded.find_attribute(AttributeType::EapMessage as u8),
            nas_request.find_attribute(AttributeType::EapMessage as u8)
        );
        assert_eq!(
            forwarded.find_attribute(AttributeType::State as u8),
            nas_request.find_attribute(AttributeType::State as u8)
        );
        assert!(
            forwarded
                .find_attribute(AttributeType::UserPassword as u8)
                .is_none()
        );
        let mut expected_types = attribute_types(&nas_request);
        expected_types.push(AttributeType::ProxyState as u8);
        assert_eq!(attribute_types(&forwarded), expected_types);
    }

    #[test]
    fn rewrite_request_adds_a_message_authenticator_in_front_when_the_nas_sent_none() {
        // CHAP: CHAP-Password is MD5(ident || password || challenge) and involves
        // no shared secret, so the proxy must forward it (and the challenge it is
        // bound to) untouched.
        let mut nas_request = Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH);
        nas_request.add_attribute(Attribute::string(AttributeType::UserName as u8, "bob").unwrap());
        let mut chap = vec![0x01];
        chap.extend_from_slice(&[0xc4; 16]);
        nas_request.add_attribute(Attribute::new(AttributeType::ChapPassword as u8, chap).unwrap());
        nas_request.add_attribute(
            Attribute::new(AttributeType::ChapChallenge as u8, vec![0x7e; 16]).unwrap(),
        );
        // A Proxy-State from an upstream proxy, which must stay in front of ours.
        nas_request
            .add_attribute(Attribute::new(AttributeType::ProxyState as u8, vec![0x11; 4]).unwrap());

        let forwarded = rewrite_request_for_home_server(
            nas_request.clone(),
            PROXY_STATE,
            UPSTREAM_IDENTIFIER,
            CLIENT_SECRET,
            HOME_SECRET,
        )
        .unwrap();

        let mut expected = nas_request.clone();
        expected.identifier = UPSTREAM_IDENTIFIER;
        expected.add_attribute(
            Attribute::new(AttributeType::ProxyState as u8, PROXY_STATE.to_vec()).unwrap(),
        );
        assert_eq!(
            forwarded.attributes[0].attr_type,
            AttributeType::MessageAuthenticator as u8
        );
        assert!(message_authenticator_valid(
            &forwarded,
            &REQUEST_AUTH,
            HOME_SECRET
        ));
        let mut rest = forwarded;
        rest.attributes.remove(0);
        assert_eq!(rest.encode().unwrap(), expected.encode().unwrap());
    }

    #[test]
    fn rewrite_request_rejects_malformed_user_password() {
        let mut nas_request = Packet::new(Code::AccessRequest, NAS_IDENTIFIER, REQUEST_AUTH);
        // RFC 2865 §5.2: the value is a whole number of 16-octet blocks.
        nas_request.add_attribute(
            Attribute::new(AttributeType::UserPassword as u8, vec![0xab; 20]).unwrap(),
        );

        match rewrite_request_for_home_server(
            nas_request,
            PROXY_STATE,
            UPSTREAM_IDENTIFIER,
            CLIENT_SECRET,
            HOME_SECRET,
        ) {
            Err(ProxyError::InvalidUserPassword(_)) => {}
            other => panic!("expected InvalidUserPassword, got {:?}", other.map(|_| ())),
        }
    }

    /// Both legs against packets computed outside this codebase: the forwarded
    /// request and the relayed reply match octet for octet, including a
    /// User-Password that is not UTF-8 and ends in a zero octet.
    #[test]
    fn both_legs_match_the_known_answer_vector() {
        check_known_answer_vector(include_str!("../../testdata/proxy-hop.txt"), true);
    }

    /// The same when neither the NAS nor the home server sends a
    /// Message-Authenticator: the proxy adds one on both legs.
    #[test]
    fn both_legs_match_the_known_answer_vector_without_message_authenticators() {
        check_known_answer_vector(include_str!("../../testdata/proxy-hop-unsigned.txt"), false);
    }

    /// RFC 2548 §2.4.1, §4: an MS-CHAP login whose reply has MS-CHAP-MPPE-Keys,
    /// in the middle of a Microsoft attribute and before another vendor's. The
    /// packets are from tests/vectors/proxy_rekey_vectors.py.
    #[test]
    fn both_legs_match_the_known_answer_vector_with_ms_chap_mppe_keys() {
        check_known_answer_vector(include_str!("../../testdata/proxy-ms-chap-keys.txt"), true);
    }

    fn check_known_answer_vector(vector: &str, require_message_authenticator: bool) {
        let mut lines = vector.lines().filter(|l| !l.starts_with('#'));
        let mut text = || lines.next().expect("vector line").as_bytes().to_vec();
        let (client_secret, home_secret) = (text(), text());
        let mut octets = || hex::decode(text()).unwrap();
        let proxy_state: ProxyStateKey = octets().try_into().unwrap();
        let identifier = octets()[0];
        let (from_nas, to_home, from_home, to_nas) = (octets(), octets(), octets(), octets());

        let nas_request = Packet::decode(&from_nas).unwrap();
        let nas_identifier = nas_request.identifier;
        let forwarded = rewrite_request_for_home_server(
            nas_request,
            proxy_state,
            identifier,
            &client_secret,
            &home_secret,
        )
        .unwrap();
        assert!(forwarded.encode().unwrap() == to_home, "forwarded request");

        let entry = ProxyCacheEntry {
            original_request: forwarded,
            nas_identifier,
            identifier: test_lease(identifier),
            home_server: Arc::new(
                HomeServer::new(HomeServerConfig {
                    require_message_authenticator: Some(require_message_authenticator),
                    ..HomeServerConfig::udp(
                        "127.0.0.1:11812",
                        String::from_utf8(home_secret).unwrap(),
                    )
                })
                .unwrap(),
            ),
            proxy_state,
            client_secret: client_secret.into(),
            ..create_test_entry("192.168.1.100:12345".parse().unwrap())
        };
        let relayed =
            rewrite_response_for_nas(Packet::decode(&from_home).unwrap(), &entry).unwrap();
        assert!(relayed.encode().unwrap() == to_nas, "relayed reply");
    }

    // ---- From one home server to another -----------------------------------

    /// A failover against packets computed outside this codebase, octet for
    /// octet: from one UDP home server to another and to a RadSec one.
    #[test]
    fn a_move_to_another_home_server_matches_the_known_answer_vector() {
        let vector = include_str!("../../testdata/proxy-failover.txt");
        let lines: Vec<&str> = vector.lines().filter(|l| !l.starts_with('#')).collect();
        let [first_secret, at_first, moves @ ..] = &lines[..] else {
            panic!("vector lines");
        };
        assert_eq!(moves.len(), 6);
        for case in moves.chunks(3) {
            let mut request = Packet::decode(&hex::decode(at_first).unwrap()).unwrap();
            let identifier = hex::decode(case[1]).unwrap()[0];
            let secrets = (first_secret.as_bytes(), case[0].as_bytes());
            rekey_request(&mut request, identifier, secrets.0, secrets.1).unwrap();
            assert!(
                request.encode().unwrap() == hex::decode(case[2]).unwrap(),
                "request to the second home server"
            );
        }
    }

    /// Every allowed length of the password, and octets that are not text. All
    /// else but the Identifier and the Message-Authenticator stays.
    #[test]
    fn a_move_changes_only_what_depends_on_the_server() {
        use radius_proto::auth::rekey_user_password;
        let secrets: [[u8; 16]; 2] = [rand::random(), rand::random()];
        for blocks in 1..=8usize {
            let hidden: Vec<u8> = (0..blocks * 16).map(|_| rand::random()).collect();
            let mut request = nas_eap_request();
            for (ty, value) in [
                (AttributeType::UserPassword, hidden.clone()),
                (AttributeType::ChapPassword, vec![0xc4; 17]),
                (AttributeType::ProxyState, PROXY_STATE.to_vec()),
            ] {
                request.add_attribute(Attribute::new(ty as u8, value).unwrap());
            }
            let request = sign_request(request, &secrets[0]);
            let mut moved = request.clone();
            rekey_request(&mut moved, 9, &secrets[0], &secrets[1]).unwrap();

            assert_eq!(moved.identifier, 9);
            assert_eq!(moved.authenticator, request.authenticator);
            assert!(message_authenticator_valid(
                &moved,
                &REQUEST_AUTH,
                &secrets[1]
            ));
            assert_eq!(attribute_types(&moved), attribute_types(&request));
            for (new, old) in moved.attributes.iter().zip(&request.attributes) {
                if new.attr_type == AttributeType::UserPassword as u8 {
                    let back =
                        rekey_user_password(&new.value, &secrets[1], &secrets[0], &REQUEST_AUTH);
                    assert!(back.unwrap() == hidden, "{blocks} blocks");
                    assert!(new.value != hidden, "{blocks} blocks not re-keyed");
                } else if new.attr_type != AttributeType::MessageAuthenticator as u8 {
                    assert!(new.value == old.value, "attribute {}", new.attr_type);
                }
            }
        }
    }

    // ---- The conversation memory -------------------------------------------

    /// A request with `state` from the NAS at `address`.
    fn remembered(handler: &ProxyHandler, address: &str, state: &[u8]) -> Option<Arc<HomeServer>> {
        let mut request = Packet::new(Code::AccessRequest, 1, REQUEST_AUTH);
        request.add_attribute(attribute(AttributeType::State, state));
        handler.conversation_server(&request, address.parse().unwrap())
    }

    /// Only the reply that answers the NAS, and only an Access-Challenge.
    #[tokio::test]
    async fn only_a_relayed_challenge_is_remembered() {
        let handler = test_handler().await;
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let entry = create_test_entry(nas.local_addr().unwrap());
        let address = entry.home_server.address;
        let state: [u8; 16] = rand::random();
        let reply = |code, secret: &[u8]| {
            let mut reply = Packet::new(code, UPSTREAM_IDENTIFIER, [0u8; 16]);
            reply.add_attribute(attribute(AttributeType::State, &state));
            reply.add_attribute(attribute(AttributeType::ProxyState, &PROXY_STATE));
            recompute_message_authenticator(&mut reply, &REQUEST_AUTH, secret).unwrap();
            sign_as_is(reply, secret)
        };
        let known = || remembered(&handler, "127.0.0.1", &state);

        let forged: [u8; 16] = rand::random();
        handler.cache.insert(entry.clone()).unwrap();
        let result = handler
            .handle_response(reply(Code::AccessChallenge, &forged), address)
            .await;
        assert!(result.is_err() && known().is_none(), "not verified");
        let elsewhere = "127.0.0.1:9".parse().unwrap();
        let result = handler
            .handle_response(reply(Code::AccessChallenge, HOME_SECRET), elsewhere)
            .await;
        assert!(result.is_err() && known().is_none(), "another address");
        for code in [Code::AccessAccept, Code::AccessReject] {
            handler
                .handle_response(reply(code, HOME_SECRET), address)
                .await
                .unwrap();
            assert!(known().is_none(), "{code:?}");
            handler.cache.insert(entry.clone()).unwrap();
        }

        let challenge = reply(Code::AccessChallenge, HOME_SECRET);
        handler
            .handle_response(challenge.clone(), address)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&known().unwrap(), &entry.home_server));
        assert!(remembered(&handler, "127.0.0.2", &state).is_none());
        assert!(remembered(&handler, "127.0.0.1", &forged).is_none());
        let stateless = Packet::new(Code::AccessRequest, 1, REQUEST_AUTH);
        let nas = nas.local_addr().unwrap().ip();
        assert!(handler.conversation_server(&stateless, nas).is_none());
    }

    /// The copy of the reply that was too late to answer writes nothing.
    #[tokio::test]
    async fn a_challenge_for_a_request_that_is_gone_is_not_remembered() {
        let handler = test_handler().await;
        let state: [u8; 16] = rand::random();
        let mut reply = Packet::new(Code::AccessChallenge, UPSTREAM_IDENTIFIER, [0u8; 16]);
        reply.add_attribute(attribute(AttributeType::State, &state));
        let address = create_test_home_server().address;
        let result = handler
            .handle_response(finalize_home_response(reply), address)
            .await;
        assert!(matches!(result, Err(ProxyError::CorrelationFailed)));
        assert!(remembered(&handler, "127.0.0.1", &state).is_none());
    }

    // ---- The proxy's own Identifiers ---------------------------------------

    async fn test_handler() -> ProxyHandler {
        let cache = Arc::new(ProxyCache::new(1000));
        ProxyHandler::new(cache, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
    }

    async fn receive(socket: &UdpSocket) -> Packet {
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .expect("packet within 5 s")
            .unwrap();
        Packet::decode(&buf[..len]).unwrap()
    }

    /// A home server's reply to `request`: our Proxy-State echoed, signed.
    fn answer(request: &Packet, code: Code, secret: &[u8]) -> Packet {
        let mut reply = Packet::new(code, request.identifier, [0u8; 16]);
        reply.add_attribute(request.attributes.last().unwrap().clone());
        recompute_message_authenticator(&mut reply, &request.authenticator, secret).unwrap();
        reply.authenticator =
            calculate_response_authenticator(&reply, &request.authenticator, secret);
        reply
    }

    /// RFC 2865 §3: two NASes use the same Identifier at the same time. The
    /// home server sees two, and each NAS gets its own answer under the
    /// Identifier it chose, whichever is answered first.
    #[tokio::test]
    async fn two_nases_with_the_same_identifier_do_not_collide() {
        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let home_server = home_server_at(home.local_addr().unwrap());
        let handler = test_handler().await;
        let nas = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let auths: [[u8; 16]; 2] = [rand::random(), rand::random()];
        let secrets: [[u8; 16]; 2] = [rand::random(), rand::random()];
        let mut forwarded = Vec::new();
        for i in 0..2 {
            handler
                .forward_request(
                    Packet::new(Code::AccessRequest, NAS_IDENTIFIER, auths[i]),
                    nas[i].local_addr().unwrap(),
                    Arc::clone(&home_server),
                    secrets[i].to_vec(),
                    ReplySlot::default(),
                )
                .await
                .unwrap();
            forwarded.push(receive(&home).await);
        }
        assert_ne!(forwarded[0].identifier, forwarded[1].identifier);

        let codes = [Code::AccessReject, Code::AccessAccept];
        for i in [1, 0] {
            handler
                .handle_response(
                    answer(&forwarded[i], codes[i], HOME_SECRET),
                    home_server.address,
                )
                .await
                .unwrap();
        }
        for i in 0..2 {
            let reply = receive(&nas[i]).await;
            assert_eq!(reply.code, codes[i]);
            assert_eq!(reply.identifier, NAS_IDENTIFIER);
            assert!(verify_response_authenticator(
                &reply,
                &auths[i],
                &secrets[i]
            ));
        }
        assert_eq!(home_server.identifiers().available(), 256);
    }

    /// A request that no longer fits in 4096 octets with our Proxy-State is
    /// refused without holding a cache entry or an Identifier.
    #[tokio::test]
    async fn a_request_too_large_to_forward_holds_nothing() {
        let handler = test_handler().await;
        let home_server = create_test_home_server();
        let mut request = create_test_request();
        while request.encode().unwrap().len() + 255 <= 4096 {
            request.add_attribute(
                Attribute::new(AttributeType::ReplyMessage as u8, vec![b'x'; 253]).unwrap(),
            );
        }
        let room = 4096 - request.encode().unwrap().len();
        if room > 2 {
            request.add_attribute(
                Attribute::new(AttributeType::ReplyMessage as u8, vec![b'x'; room - 2]).unwrap(),
            );
        }
        handler
            .forward_request(
                request,
                "192.168.1.100:12345".parse().unwrap(),
                Arc::clone(&home_server),
                CLIENT_SECRET.to_vec(),
                ReplySlot::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(handler.cache().len(), 0);
        assert_eq!(home_server.stats().outstanding(), 0);
        assert_eq!(home_server.identifiers().available(), 256);
    }

    /// With 256 requests waiting there is no Identifier for another: it is
    /// refused with nothing sent, cached or counted, until one is answered.
    #[tokio::test]
    async fn forwarding_fails_closed_when_every_identifier_is_in_use() {
        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let home_server = home_server_at(home.local_addr().unwrap());
        let handler = test_handler().await;
        let source: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let forward = || {
            handler.forward_request(
                create_test_request(),
                source,
                Arc::clone(&home_server),
                CLIENT_SECRET.to_vec(),
                ReplySlot::default(),
            )
        };
        let mut seen = std::collections::HashSet::new();
        let mut last = None;
        for _ in 0..256 {
            forward().await.unwrap();
            let request = receive(&home).await;
            seen.insert(request.identifier);
            last = Some(request);
        }
        assert_eq!(seen.len(), 256);

        let err = forward().await.unwrap_err();
        assert!(matches!(err, ProxyError::IdentifiersExhausted(_)), "{err}");
        assert_eq!(handler.cache().len(), 256);
        assert_eq!(home_server.stats().outstanding(), 256);
        assert!(!home_server.has_capacity());
        assert!(
            home.try_recv(&mut [0u8; 64]).is_err(),
            "nothing was forwarded"
        );

        let last = last.unwrap();
        handler
            .handle_response(
                answer(&last, Code::AccessAccept, HOME_SECRET),
                home_server.address,
            )
            .await
            .unwrap();
        forward().await.unwrap();
        assert_eq!(receive(&home).await.identifier, last.identifier);
    }

    /// A reply with a valid Response Authenticator under another Identifier,
    /// the NAS's included, matches no request of ours.
    #[tokio::test]
    async fn a_reply_under_another_identifier_is_dropped_and_the_entry_kept() {
        let handler = test_handler().await;
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let home_addr = entry.home_server.address;
        handler.cache().insert(entry).unwrap();
        for identifier in [NAS_IDENTIFIER, UPSTREAM_IDENTIFIER + 1] {
            let reply =
                finalize_home_response(Packet::new(Code::AccessAccept, identifier, [0u8; 16]));
            let err = handler.handle_response(reply, home_addr).await.unwrap_err();
            assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");
            assert!(handler.cache().get(&PROXY_STATE).is_some());
        }
    }

    #[tokio::test]
    async fn forward_request_sends_rekeyed_request_and_caches_it() {
        // A loopback socket stands in for the home server.
        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let home_server = home_server_at(home.local_addr().unwrap());

        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let source: SocketAddr = "192.168.1.100:12345".parse().unwrap();

        let proxy_state = handler
            .forward_request(
                nas_pap_request(),
                source,
                home_server,
                CLIENT_SECRET.to_vec(),
                ReplySlot::default(),
            )
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), home.recv_from(&mut buf))
            .await
            .expect("forwarded request within 5s")
            .unwrap();
        assert_eq!(from, handler.socket().local_addr().unwrap());
        let upstream = Packet::decode(&buf[..len]).unwrap();

        // What the home server receives is valid under its own secret ...
        assert_eq!(upstream.code, Code::AccessRequest);
        assert_eq!(upstream.authenticator, REQUEST_AUTH);
        assert!(message_authenticator_valid(
            &upstream,
            &REQUEST_AUTH,
            HOME_SECRET
        ));
        assert!(
            *decrypt_user_password(
                &upstream
                    .find_attribute(AttributeType::UserPassword as u8)
                    .unwrap()
                    .value,
                HOME_SECRET,
                &REQUEST_AUTH
            )
            .unwrap()
                == pap_password(),
            "User-Password re-keyed for the home server"
        );
        assert_eq!(
            upstream.attributes.last().unwrap().value,
            proxy_state.to_vec()
        );

        // ... and the cache holds that same packet, so retries resend it and the
        // response leg keys off the NAS's Request Authenticator.
        let entry = cache.get(&proxy_state).expect("entry cached");
        assert_eq!(
            entry.original_request.encode().unwrap(),
            upstream.encode().unwrap()
        );
        assert!(
            entry.client_secret.as_slice() == CLIENT_SECRET,
            "cached client secret"
        );
        assert_eq!(entry.original_source, source);
    }

    fn home_server_at(address: SocketAddr) -> Arc<HomeServer> {
        let config = HomeServerConfig {
            name: Some("Test Server".to_string()),
            ..HomeServerConfig::udp(
                address.to_string(),
                String::from_utf8(HOME_SECRET.to_vec()).unwrap(),
            )
        };
        Arc::new(HomeServer::new(config).unwrap())
    }

    #[tokio::test]
    async fn handle_response_replies_from_the_nas_socket() {
        let cache = Arc::new(ProxyCache::new(1000));
        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
            .with_nas_socket(Arc::clone(&listener));
        let upstream_port = handler.socket().local_addr().unwrap().port();
        assert_ne!(upstream_port, listener.local_addr().unwrap().port());

        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut entry = create_test_entry(nas.local_addr().unwrap());
        let home_server = create_test_home_server();
        let home_addr = home_server.address;
        entry.home_server = home_server;
        cache.insert(entry).unwrap();

        handler
            .handle_response(home_access_accept_with_keys(), home_addr)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, from) = tokio::time::timeout(Duration::from_secs(2), nas.recv_from(&mut buf))
            .await
            .expect("NAS must receive the relayed Accept")
            .unwrap();
        assert_eq!(
            from,
            listener.local_addr().unwrap(),
            "relayed response must come from the socket the NAS sent to"
        );
        let relayed = Packet::decode(&buf[..len]).unwrap();
        assert_eq!(relayed.code, Code::AccessAccept);
        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
    }

    fn create_test_home_server() -> Arc<HomeServer> {
        let config = HomeServerConfig {
            name: Some("Test Server".to_string()),
            ..HomeServerConfig::udp("127.0.0.1:11812", "home_secret")
        };
        Arc::new(HomeServer::new(config).unwrap())
    }

    fn create_test_request() -> Packet {
        let mut packet = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        packet.add_attribute(Attribute::string(AttributeType::UserName as u8, "testuser").unwrap());
        packet
    }

    #[tokio::test]
    async fn test_proxy_handler_creation() {
        let cache = Arc::new(ProxyCache::new(1000));
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap(); // OS-assigned port

        let handler = ProxyHandler::new(cache, bind_addr).await;
        assert!(handler.is_ok());
    }

    #[tokio::test]
    async fn test_forward_request_adds_proxy_state() {
        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let request = create_test_request();
        let home_server = create_test_home_server();
        let source: SocketAddr = "192.168.1.100:12345".parse().unwrap();

        // Forward request
        let proxy_state = handler
            .forward_request(
                request.clone(),
                source,
                home_server,
                b"test_secret".to_vec(),
                ReplySlot::default(),
            )
            .await
            .unwrap();

        // Verify entry is in cache
        let entry = cache.get(&proxy_state);
        assert!(entry.is_some());

        let entry = entry.unwrap();
        assert_eq!(entry.original_source, source);
        assert_eq!(entry.retry_count, 0);
    }

    #[tokio::test]
    async fn test_proxy_loop_detection() {
        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        // Create request with many Proxy-State attributes (simulating loop)
        let mut request = create_test_request();
        for _ in 0..MAX_PROXY_STATE_ATTRIBUTES {
            request.add_attribute(
                Attribute::new(AttributeType::ProxyState as u8, vec![0u8; 16]).unwrap(),
            );
        }

        let home_server = create_test_home_server();
        let source: SocketAddr = "192.168.1.100:12345".parse().unwrap();

        // Should detect loop
        let result = handler
            .forward_request(
                request,
                source,
                home_server,
                b"test_secret".to_vec(),
                ReplySlot::default(),
            )
            .await;
        assert!(result.is_err());
        match result {
            Err(ProxyError::ProxyLoop(count, limit)) => {
                assert_eq!(count, MAX_PROXY_STATE_ATTRIBUTES);
                assert_eq!(limit, MAX_PROXY_STATE_ATTRIBUTES);
            }
            _ => panic!("Expected ProxyLoop error"),
        }
    }

    #[tokio::test]
    async fn test_cache_full_error() {
        let cache = Arc::new(ProxyCache::new(1)); // Max 1 entry
        let handler = ProxyHandler::new(cache, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let home_server = create_test_home_server();
        let source: SocketAddr = "192.168.1.100:12345".parse().unwrap();

        // First request should succeed
        let result = handler
            .forward_request(
                create_test_request(),
                source,
                home_server.clone(),
                b"test_secret".to_vec(),
                ReplySlot::default(),
            )
            .await;
        assert!(result.is_ok());

        // Second request should fail (cache full)
        let result = handler
            .forward_request(
                create_test_request(),
                source,
                home_server,
                b"test_secret".to_vec(),
                ReplySlot::default(),
            )
            .await;
        assert!(result.is_err());
        match result {
            Err(ProxyError::CacheFull(_)) => {}
            _ => panic!("Expected CacheFull error"),
        }
    }

    // ---- Response origin: UDP address vs. RadSec link identity -------------

    #[tokio::test]
    async fn response_with_a_bad_response_authenticator_leaves_the_entry_in_the_cache() {
        // RFC 2865 §3 / RFC 5080 §2.2.2: a datagram from the home server's
        // address with the right Proxy-State but a Response Authenticator that
        // does not verify is dropped *without* consuming the entry, so the
        // genuine reply (or the retry manager) can still answer the NAS.
        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        // A loopback socket stands in for the NAS.
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let entry = create_test_entry(nas.local_addr().unwrap());
        let home_addr = entry.home_server.address;
        let home_server = Arc::clone(&entry.home_server);
        cache.insert(entry).unwrap();

        let mut forged = Packet::new(Code::AccessReject, 7, [0u8; 16]);
        forged.add_attribute(
            Attribute::new(AttributeType::ProxyState as u8, PROXY_STATE.to_vec()).unwrap(),
        );
        forged.authenticator = [0xee; 16];
        let err = handler
            .handle_response(forged, home_addr)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProxyError::InvalidResponseAuthenticator),
            "{err}"
        );
        assert!(
            cache.get(&PROXY_STATE).is_some(),
            "a response that fails verification must not evict the entry"
        );
        assert_eq!(home_server.stats().responses_received(), 0);

        // The genuine reply still goes through.
        let genuine = finalize_home_response(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
        handler.handle_response(genuine, home_addr).await.unwrap();
        assert!(cache.get(&PROXY_STATE).is_none(), "entry consumed");
        assert_eq!(home_server.stats().responses_received(), 1);
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
            .await
            .expect("relayed reply within 5 s")
            .unwrap();
        assert_eq!(
            Packet::decode(&buf[..len]).unwrap().code,
            Code::AccessAccept
        );
    }

    // ---- Message-Authenticator of the home server's reply (RFC 3579 §3.2) ---

    fn attribute(attr_type: AttributeType, value: &[u8]) -> Attribute {
        Attribute::new(attr_type as u8, value.to_vec()).unwrap()
    }

    /// A reply with a valid Response Authenticator and no Message-Authenticator.
    fn unsigned_reply(code: Code, eap: bool) -> Packet {
        let mut reply = Packet::new(code, UPSTREAM_IDENTIFIER, [0u8; 16]);
        if eap {
            reply.add_attribute(attribute(AttributeType::EapMessage, &[3, 1, 0, 4]));
        }
        reply.add_attribute(attribute(AttributeType::ProxyState, &PROXY_STATE));
        sign_as_is(reply, HOME_SECRET)
    }

    /// `unsigned_reply` with these Message-Authenticator values in front.
    fn reply_with(code: Code, eap: bool, values: &[&[u8]]) -> Packet {
        let mut reply = unsigned_reply(code, eap);
        for value in values {
            reply
                .attributes
                .insert(0, attribute(AttributeType::MessageAuthenticator, value));
        }
        sign_as_is(reply, HOME_SECRET)
    }

    /// The Message-Authenticator the reply above should have under `secret`.
    fn reply_mac(code: Code, eap: bool, secret: &[u8]) -> Vec<u8> {
        let mut reply = unsigned_reply(code, eap);
        recompute_message_authenticator(&mut reply, &REQUEST_AUTH, secret).unwrap();
        reply.attributes[0].value.clone()
    }

    fn home_server_requiring(require: Option<bool>) -> Arc<HomeServer> {
        Arc::new(
            HomeServer::new(HomeServerConfig {
                require_message_authenticator: require,
                ..HomeServerConfig::udp(
                    "127.0.0.1:11812",
                    String::from_utf8(HOME_SECRET.to_vec()).unwrap(),
                )
            })
            .unwrap(),
        )
    }

    async fn assert_nothing_received(socket: &UdpSocket, case: &str) {
        let mut buf = [0u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(20), socket.recv_from(&mut buf))
                .await
                .is_err(),
            "{case}: the NAS got a packet"
        );
    }

    /// Every refused reply has a valid Response Authenticator, so only the
    /// Message-Authenticator rules can stop it. The request stays pending,
    /// nothing reaches the NAS, and the genuine reply is still relayed.
    #[tokio::test]
    async fn a_reply_failing_message_authenticator_is_dropped_and_the_genuine_one_accepted() {
        let codes = [
            Code::AccessAccept,
            Code::AccessReject,
            Code::AccessChallenge,
        ];
        for code in codes {
            for eap in [true, false] {
                let good = reply_mac(code, eap, HOME_SECRET);
                let other_key = reply_mac(code, eap, CLIENT_SECRET);
                let mut flipped = good.clone();
                flipped[15] ^= 1;
                let long = [good.as_slice(), &[0]].concat();
                let bad: [(&str, Vec<&[u8]>); 9] = [
                    ("wrong", vec![&flipped]),
                    ("zero", vec![&[0; 16]]),
                    ("under the NAS's secret", vec![&other_key]),
                    ("15 octets", vec![&good[..15]]),
                    ("17 octets", vec![&long]),
                    ("empty", vec![&[]]),
                    ("valid twice", vec![&good, &good]),
                    ("valid, then wrong", vec![&flipped, &good]),
                    ("missing", vec![]),
                ];

                let handler = test_handler().await;
                let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let entry = create_test_entry(nas.local_addr().unwrap());
                let home_server = Arc::clone(&entry.home_server);
                handler.cache().insert(entry).unwrap();

                for (name, values) in bad {
                    let case = format!("{code:?}, eap {eap}, {name}");
                    let reply = reply_with(code, eap, &values);
                    assert!(
                        verify_response_authenticator(&reply, &REQUEST_AUTH, HOME_SECRET),
                        "{case}"
                    );
                    let err = handler
                        .handle_response(reply, home_server.address)
                        .await
                        .expect_err(&case);
                    let expected = if values.is_empty() {
                        matches!(err, ProxyError::MissingMessageAuthenticator)
                    } else {
                        matches!(err, ProxyError::InvalidMessageAuthenticator)
                    };
                    assert!(expected, "{case}: {err}");
                    assert!(handler.cache().get(&PROXY_STATE).is_some(), "{case}");
                    assert_eq!(home_server.stats().responses_received(), 0, "{case}");
                }
                let case = format!("{code:?}, eap {eap}");
                assert_nothing_received(&nas, &case).await;

                handler
                    .handle_response(reply_with(code, eap, &[&good]), home_server.address)
                    .await
                    .expect(&case);
                assert!(handler.cache().get(&PROXY_STATE).is_none(), "{case}");
                assert_eq!(home_server.stats().responses_received(), 1, "{case}");
                let relayed = receive(&nas).await;
                assert_eq!(relayed.code, code);
                assert!(
                    message_authenticator_valid(&relayed, &REQUEST_AUTH, CLIENT_SECRET)
                        && verify_response_authenticator(&relayed, &REQUEST_AUTH, CLIENT_SECRET),
                    "{case}: relayed reply"
                );
            }
        }
    }

    /// `require_message_authenticator = false` lets a reply without the
    /// attribute through, except beside EAP-Message, and never a wrong one.
    /// The NAS still gets one, as the first attribute.
    #[tokio::test]
    async fn the_opt_out_accepts_only_a_non_eap_reply_without_message_authenticator() {
        let handler = test_handler().await;
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut entry = create_test_entry(nas.local_addr().unwrap());
        entry.home_server = home_server_requiring(Some(false));
        let home_addr = entry.home_server.address;
        handler.cache().insert(entry).unwrap();

        let err = handler
            .handle_response(unsigned_reply(Code::AccessAccept, true), home_addr)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProxyError::MissingMessageAuthenticator),
            "{err}"
        );
        let err = handler
            .handle_response(
                reply_with(Code::AccessAccept, false, &[&[0; 16]]),
                home_addr,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProxyError::InvalidMessageAuthenticator),
            "{err}"
        );
        assert!(handler.cache().get(&PROXY_STATE).is_some());

        handler
            .handle_response(unsigned_reply(Code::AccessAccept, false), home_addr)
            .await
            .unwrap();
        let relayed = receive(&nas).await;
        assert_eq!(relayed.code, Code::AccessAccept);
        assert_eq!(
            relayed.attributes[0].attr_type,
            AttributeType::MessageAuthenticator as u8
        );
        assert!(message_authenticator_valid(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
    }

    /// The opt-out does not reach EAP logins: a man in the middle can strip
    /// EAP from the request to an opted-out home server and forge an
    /// Access-Accept without EAP-Message, which must not answer the NAS.
    #[tokio::test]
    async fn the_opt_out_does_not_let_an_eap_login_be_answered_without_message_authenticator() {
        let handler = test_handler().await;
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut entry = create_test_entry(nas.local_addr().unwrap());
        entry.home_server = home_server_requiring(Some(false));
        entry
            .original_request
            .add_attribute(attribute(AttributeType::EapMessage, &[2, 1, 0, 6, 1, b'a']));
        let home_addr = entry.home_server.address;
        handler.cache().insert(entry).unwrap();

        let err = handler
            .handle_response(unsigned_reply(Code::AccessAccept, false), home_addr)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProxyError::MissingMessageAuthenticator),
            "{err}"
        );
        assert!(handler.cache().get(&PROXY_STATE).is_some());
        assert_nothing_received(&nas, "stripped EAP").await;

        // The genuine reply, with its Message-Authenticator last, as
        // usg-radius 0.13.0 sends it. The NAS gets it first.
        let mut genuine = Packet::new(Code::AccessAccept, UPSTREAM_IDENTIFIER, [0u8; 16]);
        genuine.add_attribute(attribute(AttributeType::EapMessage, &[3, 1, 0, 4]));
        genuine.add_attribute(attribute(AttributeType::ProxyState, &PROXY_STATE));
        genuine.add_attribute(attribute(AttributeType::MessageAuthenticator, &[0; 16]));
        recompute_message_authenticator(&mut genuine, &REQUEST_AUTH, HOME_SECRET).unwrap();
        handler
            .handle_response(sign_as_is(genuine, HOME_SECRET), home_addr)
            .await
            .unwrap();
        let relayed = receive(&nas).await;
        assert_eq!(
            attribute_types(&relayed),
            [
                AttributeType::MessageAuthenticator as u8,
                AttributeType::EapMessage as u8
            ]
        );
        assert!(message_authenticator_valid(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
    }

    /// A code that cannot answer an Access-Request is no way around the
    /// Message-Authenticator rules, with or without the attribute.
    #[tokio::test]
    async fn a_reply_with_another_code_does_not_answer_an_access_request() {
        let handler = test_handler().await;
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let home_addr = entry.home_server.address;
        handler.cache().insert(entry).unwrap();
        for code in [
            Code::AccountingResponse,
            Code::AccessRequest,
            Code::CoaAck,
            Code::DisconnectAck,
        ] {
            let mac = reply_mac(Code::AccessAccept, false, CLIENT_SECRET);
            for (reply, wrong_mac) in [
                (unsigned_reply(code, false), false),
                (reply_with(code, false, &[&mac]), true),
            ] {
                let err = handler.handle_response(reply, home_addr).await.unwrap_err();
                // A wrong Message-Authenticator comes first: it must close a
                // RadSec connection whatever the code (RFC 6613 §2.6.4).
                let expected = if wrong_mac {
                    matches!(err, ProxyError::InvalidMessageAuthenticator)
                } else {
                    matches!(err, ProxyError::UnexpectedResponseCode(c) if c == code.as_u8())
                };
                assert!(expected, "{code:?}: {err}");
                assert!(handler.cache().get(&PROXY_STATE).is_some());
            }
        }
    }

    /// The rules are for Access-Requests: an Accounting-Response needs no
    /// Message-Authenticator and gets none. (The server forwards no
    /// accounting; `forward_request` is library API.)
    #[test]
    fn an_accounting_response_needs_and_gets_no_message_authenticator() {
        let mut entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        entry.original_request.code = Code::AccountingRequest;
        let relayed =
            rewrite_response_for_nas(unsigned_reply(Code::AccountingResponse, false), &entry)
                .unwrap();
        assert!(relayed.attributes.is_empty(), "only Proxy-State, removed");

        let request = Packet::new(Code::AccountingRequest, NAS_IDENTIFIER, REQUEST_AUTH);
        let forwarded = rewrite_request_for_home_server(
            request,
            PROXY_STATE,
            UPSTREAM_IDENTIFIER,
            CLIENT_SECRET,
            HOME_SECRET,
        )
        .unwrap();
        assert_eq!(
            attribute_types(&forwarded),
            [AttributeType::ProxyState as u8]
        );
    }

    /// RFC 5080 §2.2.2: the relayed reply is kept for a retransmission even if
    /// it could not be sent. A forged one is not.
    #[tokio::test]
    async fn only_the_genuine_reply_is_kept_also_when_its_send_fails() {
        let handler = test_handler().await;
        // An IPv6 address behind an IPv4 socket: `send_to` fails at once.
        let entry = create_test_entry("[::1]:50000".parse().unwrap());
        let (slot, home) = (entry.reply_slot.clone(), entry.home_server.address);
        handler.cache().insert(entry).unwrap();

        let reply = Packet::new(Code::AccessAccept, UPSTREAM_IDENTIFIER, [0u8; 16]);
        let mut forged = finalize_home_response(reply.clone());
        forged.authenticator[0] ^= 1;
        assert!(handler.handle_response(forged, home).await.is_err());
        assert!(slot.reply().is_none(), "forged");

        let sent = handler
            .handle_response(finalize_home_response(reply), home)
            .await;
        assert!(matches!(sent, Err(ProxyError::Io(_))));
        let kept = Packet::decode(slot.reply().expect("kept")).unwrap();
        assert_eq!(
            (kept.code, kept.identifier),
            (Code::AccessAccept, NAS_IDENTIFIER)
        );
        assert!(verify_response_authenticator(
            &kept,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
    }

    /// The slot is deferred only once the request is in the proxy cache: a
    /// refused request is not remembered beyond the normal rule.
    #[tokio::test]
    async fn a_refused_request_is_not_pending_in_the_request_cache() {
        let cache = Arc::new(ProxyCache::new(1));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let home_server = create_test_home_server();
        for pending in [true, false] {
            let slot = ReplySlot::default();
            let forwarded = handler
                .forward_request(
                    create_test_request(),
                    "192.0.2.1:40000".parse().unwrap(),
                    home_server.clone(),
                    CLIENT_SECRET.to_vec(),
                    slot.clone(),
                )
                .await;
            assert_eq!(forwarded.is_ok(), pending);
            assert_eq!(slot.is_deferred(), pending);
        }
    }

    /// Two copies of the genuine reply: one is relayed, the other finds no
    /// pending request.
    #[tokio::test]
    async fn a_repeated_genuine_reply_is_relayed_once() {
        let handler = test_handler().await;
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let entry = create_test_entry(nas.local_addr().unwrap());
        let home_server = Arc::clone(&entry.home_server);
        handler.cache().insert(entry).unwrap();
        let reply = || finalize_home_response(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
        let (a, b) = tokio::join!(
            handler.handle_response(reply(), home_server.address),
            handler.handle_response(reply(), home_server.address),
        );
        assert!(a.is_ok() != b.is_ok());
        assert_eq!(home_server.stats().responses_received(), 1);
        receive(&nas).await;
        assert_nothing_received(&nas, "second copy").await;
    }

    /// Only a reply that passes every check resets the failed probes of the
    /// home server. A forged one could otherwise keep a dead server Up.
    #[tokio::test]
    async fn only_a_verified_reply_is_a_sign_of_life() {
        const CODE: Code = Code::AccessAccept;
        let handler = test_handler().await;
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let entry = create_test_entry(nas.local_addr().unwrap());
        let home_server = Arc::clone(&entry.home_server);
        handler.cache().insert(entry).unwrap();
        home_server.health_stats().record_failure();
        let failures = || home_server.health_stats().consecutive_failures();
        assert_eq!(failures(), 1);

        let good = reply_mac(CODE, false, HOME_SECRET);
        let mut flipped = good.clone();
        flipped[0] ^= 1;
        let genuine = reply_with(CODE, false, &[&good]);
        let mut other_identifier = genuine.clone();
        other_identifier.identifier ^= 1;
        let other_code = sign_as_is(
            Packet {
                code: Code::AccountingResponse,
                ..genuine.clone()
            },
            HOME_SECRET,
        );
        let elsewhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
        for (case, reply, from) in [
            (
                "Response Authenticator",
                sign_as_is(genuine.clone(), CLIENT_SECRET),
                home_server.address,
            ),
            (
                "Message-Authenticator",
                reply_with(CODE, false, &[&flipped]),
                home_server.address,
            ),
            (
                "no Message-Authenticator",
                unsigned_reply(CODE, false),
                home_server.address,
            ),
            ("Identifier", other_identifier, home_server.address),
            ("code", other_code, home_server.address),
            ("address", genuine.clone(), elsewhere),
        ] {
            assert!(
                handler.handle_response(reply, from).await.is_err(),
                "{case}"
            );
            assert_eq!(failures(), 1, "{case}");
        }

        handler
            .handle_response(genuine, home_server.address)
            .await
            .unwrap();
        assert_eq!(failures(), 0);
    }

    #[tokio::test]
    async fn udp_response_for_another_server_at_a_different_address_is_rejected() {
        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        cache.insert(entry).unwrap();

        let other: SocketAddr = "127.0.0.1:11813".parse().unwrap();
        let err = handler
            .handle_response(home_access_accept_with_keys(), other)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");
        assert!(
            cache.get(&PROXY_STATE).is_some(),
            "a response from the wrong peer must not consume the entry"
        );
    }

    /// RFC 4291 §2.5.5.2: the IPv4-mapped form is the same address, whichever
    /// side has it. Another host, port or transport is another server.
    #[test]
    fn a_udp_reply_is_matched_by_its_canonical_address() {
        let address = |a: &str| a.parse::<SocketAddr>().unwrap();
        let (plain, mapped) = ("10.0.1.10:1812", "[::ffff:10.0.1.10]:1812");
        for configured in [plain, mapped] {
            let server = home_server_at(address(configured));
            for from in [plain, mapped] {
                let origin = ResponseOrigin::Udp(address(from));
                assert!(origin.is_from(&server), "{from} for {configured}");
            }
            for from in [
                "10.0.1.11:1812",
                "[::ffff:10.0.1.11]:1812",
                "10.0.1.10:1813",
                "[::ffff:10.0.1.10]:1813",
                "[::10.0.1.10]:1812",
            ] {
                let origin = ResponseOrigin::Udp(address(from));
                assert!(!origin.is_from(&server), "{from} for {configured}");
            }
        }
    }

    /// With `listen_address` "::" the home-server socket is `[::]`, and the
    /// reply of an IPv4 home server comes from an IPv4-mapped address.
    #[tokio::test]
    async fn an_ipv4_home_server_answers_a_dual_stack_proxy() {
        let cache = Arc::new(ProxyCache::new(1000));
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handler = ProxyHandler::new(cache.clone(), "[::]:0".parse().unwrap())
            .await
            .unwrap()
            .with_nas_socket(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        let home = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut entry = create_test_entry(nas.local_addr().unwrap());
        entry.home_server = home_server_at(home.local_addr().unwrap());
        cache.insert(entry).unwrap();

        let upstream = handler.socket();
        let port = upstream.local_addr().unwrap().port();
        let reply = home_access_accept_with_keys().encode().unwrap();
        home.send_to(&reply, ("127.0.0.1", port)).await.unwrap();
        let mut buf = [0u8; 4096];
        let received = upstream.recv_from(&mut buf);
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), received)
            .await
            .expect("the reply within 5 s")
            .unwrap();
        assert!(from.is_ipv6(), "a dual-stack socket: {from}");

        let reply = Packet::decode(&buf[..len]).unwrap();
        handler.handle_response(reply, from).await.unwrap();
        assert_eq!(receive(&nas).await.code, Code::AccessAccept);
    }

    #[tokio::test]
    async fn link_response_for_a_udp_entry_is_rejected() {
        // A RadSec link cannot answer for a UDP home server, even one at the
        // same address: identity is the Arc, not the socket address.
        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let entry = create_test_entry("192.168.1.100:12345".parse().unwrap());
        let same_address_other_server = create_test_home_server();
        assert_eq!(same_address_other_server.address, entry.home_server.address);
        assert!(!Arc::ptr_eq(&same_address_other_server, &entry.home_server));
        cache.insert(entry).unwrap();

        let err = handler
            .handle_link_response(home_access_accept_with_keys(), same_address_other_server, 1)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");
        assert!(cache.get(&PROXY_STATE).is_some());
    }

    #[tokio::test]
    async fn link_response_from_the_entry_home_server_is_relayed() {
        // The same `Arc<HomeServer>` the entry was forwarded to: accepted,
        // re-keyed and relayed to the NAS.
        let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cache = Arc::new(ProxyCache::new(1000));
        let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let entry = create_test_entry(nas.local_addr().unwrap());
        let home_server = Arc::clone(&entry.home_server);
        cache.insert(entry).unwrap();

        handler
            .handle_link_response(home_access_accept_with_keys(), home_server, 1)
            .await
            .unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
            .await
            .expect("relayed response within 5s")
            .unwrap();
        let relayed = Packet::decode(&buf[..len]).unwrap();
        assert_eq!(relayed.code, Code::AccessAccept);
        assert!(verify_response_authenticator(
            &relayed,
            &REQUEST_AUTH,
            CLIENT_SECRET
        ));
        assert_eq!(
            MppeKeys::from_packet(&relayed, CLIENT_SECRET, &REQUEST_AUTH).unwrap(),
            Some(test_keys())
        );
        assert!(cache.get(&PROXY_STATE).is_none(), "entry consumed");
    }

    // ---- RadSec home servers (fixed "radsec" hop secret) --------------------

    #[cfg(feature = "tls")]
    mod radsec {
        use super::*;
        use crate::proxy::home_server::HomeServerTlsConfig;
        use crate::proxy::radsec_client::{LinkResponse, RadsecLinkHandle};
        use crate::radsec_frame::RADSEC_SECRET;

        /// A RadSec home server with no link attached (the link is down).
        fn radsec_home_server(address: &str) -> Arc<HomeServer> {
            let tls = HomeServerTlsConfig {
                ca_path: "/nonexistent/ca.pem".to_string(),
                cert_path: "/nonexistent/proxy.pem".to_string(),
                key_path: "/nonexistent/proxy.key".to_string(),
                server_name: "home.test".to_string(),
                revocation: None,
            };
            Arc::new(
                HomeServer::new(HomeServerConfig {
                    name: Some("home-radsec".to_string()),
                    ..HomeServerConfig::radsec(address, tls)
                })
                .unwrap(),
            )
        }

        /// `create_test_entry` re-pointed at a RadSec home server, whose
        /// response is signed with the fixed "radsec" secret.
        fn radsec_entry(source: SocketAddr) -> ProxyCacheEntry {
            let mut entry = create_test_entry(source);
            entry.home_server = radsec_home_server("127.0.0.1:12083");
            entry
        }

        fn home_response_under_radsec(mut response: Packet) -> Packet {
            response.add_attribute(
                Attribute::new(AttributeType::ProxyState as u8, PROXY_STATE.to_vec()).unwrap(),
            );
            recompute_message_authenticator(&mut response, &REQUEST_AUTH, RADSEC_SECRET).unwrap();
            sign_as_is(response, RADSEC_SECRET)
        }

        #[test]
        fn request_leg_is_rekeyed_to_the_radsec_secret() {
            let hs = radsec_home_server("127.0.0.1:12083");
            assert_eq!(hs.secret(), RADSEC_SECRET);
            let forwarded = rewrite_request_for_home_server(
                nas_pap_request(),
                PROXY_STATE,
                UPSTREAM_IDENTIFIER,
                CLIENT_SECRET,
                hs.secret(),
            )
            .unwrap();
            assert!(message_authenticator_valid(
                &forwarded,
                &REQUEST_AUTH,
                RADSEC_SECRET
            ));
            let pw = &forwarded
                .find_attribute(AttributeType::UserPassword as u8)
                .unwrap()
                .value;
            assert!(
                *decrypt_user_password(pw, RADSEC_SECRET, &REQUEST_AUTH).unwrap() == pap_password(),
                "User-Password under the RadSec pair"
            );
        }

        #[test]
        fn response_leg_rekeys_keys_and_tunnel_password_from_radsec_to_client_secret() {
            let entry = radsec_entry("192.168.1.100:12345".parse().unwrap());
            let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
            response.add_attribute(
                Attribute::new(
                    AttributeType::EapMessage as u8,
                    vec![0x03, 0x01, 0x00, 0x04],
                )
                .unwrap(),
            );
            response.add_attribute(
                Attribute::new(AttributeType::MessageAuthenticator as u8, vec![0u8; 16]).unwrap(),
            );
            // Salts and the tunnel password are generated at runtime: the
            // values do not matter here, only that they survive the re-key.
            let salts = generate_salts(3);
            for attr in test_keys()
                .to_attributes_with_salts(RADSEC_SECRET, &REQUEST_AUTH, salts[0], salts[1])
                .unwrap()
            {
                response.add_attribute(attr);
            }
            let tp = TunnelPassword {
                tag: 0x01,
                password: rand::random::<[u8; 19]>().to_vec().into(),
            };
            response.add_attribute(
                tp.to_attribute_with_salt(RADSEC_SECRET, &REQUEST_AUTH, salts[2])
                    .unwrap(),
            );
            let ms_chap_keys: [u8; 32] = rand::random();
            let hide = |secret| encrypt_user_password(ms_chap_keys, secret, &REQUEST_AUTH).unwrap();
            let ms_chap = microsoft(MS_CHAP_MPPE_KEYS, hide(RADSEC_SECRET));
            response.add_attribute(ms_chap.to_attribute().unwrap());
            let home_response = home_response_under_radsec(response);

            let relayed = rewrite_response_for_nas(home_response, &entry).unwrap();

            let forwarded = relayed.find_vendor_attributes(MICROSOFT_VENDOR_ID, MS_CHAP_MPPE_KEYS);
            assert!(
                forwarded == [microsoft(MS_CHAP_MPPE_KEYS, hide(CLIENT_SECRET))],
                "MS-CHAP-MPPE-Keys must not cross under the public RadSec secret"
            );
            assert!(verify_response_authenticator(
                &relayed,
                &REQUEST_AUTH,
                CLIENT_SECRET
            ));
            assert!(message_authenticator_valid(
                &relayed,
                &REQUEST_AUTH,
                CLIENT_SECRET
            ));
            assert_eq!(
                MppeKeys::from_packet(&relayed, CLIENT_SECRET, &REQUEST_AUTH).unwrap(),
                Some(test_keys())
            );
            let forwarded_tp = relayed
                .find_attribute(AttributeType::TunnelPassword as u8)
                .unwrap();
            let decrypted =
                TunnelPassword::from_attribute(forwarded_tp, CLIENT_SECRET, &REQUEST_AUTH).unwrap();
            assert!(
                decrypted == tp,
                "Tunnel-Password must decrypt under the client pair to the home server's value"
            );
            assert!(
                relayed
                    .find_attribute(AttributeType::ProxyState as u8)
                    .is_none()
            );
        }

        #[test]
        fn response_leg_rejects_a_reply_not_signed_under_radsec() {
            // Signed with some other secret: the TLS peer is authenticated,
            // but the RADIUS layer still has to agree on "radsec".
            let entry = radsec_entry("192.168.1.100:12345".parse().unwrap());
            let home_response =
                finalize_home_response(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
            assert!(matches!(
                rewrite_response_for_nas(home_response, &entry),
                Err(ProxyError::InvalidResponseAuthenticator)
            ));
        }

        #[tokio::test]
        async fn udp_datagram_cannot_answer_a_radsec_entry() {
            let cache = Arc::new(ProxyCache::new(1000));
            let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let entry = radsec_entry("192.168.1.100:12345".parse().unwrap());
            let home_addr = entry.home_server.address;
            cache.insert(entry).unwrap();

            // Even from the RadSec server's own address.
            let response =
                home_response_under_radsec(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
            let err = handler
                .handle_response(response, home_addr)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");
            assert!(cache.get(&PROXY_STATE).is_some(), "entry kept for the link");
        }

        #[tokio::test]
        async fn link_response_for_a_radsec_entry_from_another_server_is_rejected() {
            let cache = Arc::new(ProxyCache::new(1000));
            let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let entry = radsec_entry("192.168.1.100:12345".parse().unwrap());
            cache.insert(entry).unwrap();

            let impostor = radsec_home_server("127.0.0.1:12083");
            let response =
                home_response_under_radsec(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
            let err = handler
                .handle_link_response(response, impostor, 1)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");
            assert!(cache.get(&PROXY_STATE).is_some());
        }

        #[tokio::test]
        async fn forward_request_to_a_down_link_keeps_the_entry_and_counts_it() {
            let cache = Arc::new(ProxyCache::new(1000));
            let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let hs = radsec_home_server("127.0.0.1:12083");
            let source: SocketAddr = "192.168.1.100:12345".parse().unwrap();

            let err = handler
                .forward_request(
                    nas_pap_request(),
                    source,
                    Arc::clone(&hs),
                    CLIENT_SECRET.to_vec(),
                    ReplySlot::default(),
                )
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::LinkDown(_)), "{err}");

            // The request waits in the cache for the retry manager, already
            // re-keyed for "radsec", and counts as outstanding.
            assert_eq!(cache.len(), 1);
            assert_eq!(hs.stats().outstanding(), 1);
            assert_eq!(hs.stats().requests_sent(), 1);
            let entry = cache.get_timed_out(Duration::ZERO).remove(0);
            assert!(Arc::ptr_eq(&entry.home_server, &hs));
            assert!(message_authenticator_valid(
                &entry.original_request,
                &REQUEST_AUTH,
                RADSEC_SECRET
            ));
        }

        /// RFC 6613 §2.6.5: 255 requests at most, Identifier 0 kept for
        /// Status-Server, and no request beyond that is accepted.
        #[tokio::test]
        async fn a_radsec_link_takes_255_requests_and_never_identifier_0() {
            let handler = test_handler().await;
            let hs = radsec_home_server("127.0.0.1:12083");
            let forward = || {
                handler.forward_request(
                    create_test_request(),
                    "192.168.1.100:12345".parse().unwrap(),
                    Arc::clone(&hs),
                    CLIENT_SECRET.to_vec(),
                    ReplySlot::default(),
                )
            };
            for _ in 0..255 {
                let err = forward().await.unwrap_err();
                assert!(matches!(err, ProxyError::LinkDown(_)), "{err}");
            }
            let err = forward().await.unwrap_err();
            assert!(matches!(err, ProxyError::IdentifiersExhausted(_)), "{err}");
            let cached: std::collections::HashSet<u8> = handler
                .cache()
                .get_timed_out(Duration::ZERO)
                .iter()
                .map(|e| e.original_request.identifier)
                .collect();
            assert_eq!(cached.len(), 255);
            assert!(!cached.contains(&0));
        }

        #[tokio::test]
        async fn link_response_with_a_malformed_missing_or_unknown_proxy_state_is_rejected() {
            // The link delivers any frame carrying a Proxy-State; the handler
            // owns the length check (16 octets, RFC 2865 §5.33 as we encode it)
            // and the cache lookup. None of these may touch the live entry.
            let cache = Arc::new(ProxyCache::new(1000));
            let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let entry = radsec_entry("192.168.1.100:12345".parse().unwrap());
            let hs = Arc::clone(&entry.home_server);
            cache.insert(entry).unwrap();

            // 4-octet Proxy-State.
            let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
            response.add_attribute(
                Attribute::new(AttributeType::ProxyState as u8, vec![0x50; 4]).unwrap(),
            );
            response.authenticator =
                calculate_response_authenticator(&response, &REQUEST_AUTH, RADSEC_SECRET);
            let err = handler
                .handle_link_response(response, Arc::clone(&hs), 1)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");

            // No Proxy-State at all (a Status-Server reply that reached the
            // wrong path, say).
            let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
            response.authenticator =
                calculate_response_authenticator(&response, &REQUEST_AUTH, RADSEC_SECRET);
            let err = handler
                .handle_link_response(response, Arc::clone(&hs), 1)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");

            // Well-formed but unknown Proxy-State.
            let mut response = Packet::new(Code::AccessAccept, 7, [0u8; 16]);
            response.add_attribute(
                Attribute::new(AttributeType::ProxyState as u8, vec![0x51; 16]).unwrap(),
            );
            response.authenticator =
                calculate_response_authenticator(&response, &REQUEST_AUTH, RADSEC_SECRET);
            let err = handler
                .handle_link_response(response, Arc::clone(&hs), 1)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");

            assert!(
                cache.get(&PROXY_STATE).is_some(),
                "none of these may consume the live entry"
            );
            assert_eq!(cache.len(), 1);
        }

        /// RFC 3539 §3.4.1 [2]: a verified reply restarts the watchdog of the
        /// connection it was read on, and only that one. A reply that fails a
        /// check does not.
        #[tokio::test(start_paused = true)]
        async fn a_verified_reply_restarts_the_watchdog_of_its_connection() {
            use crate::proxy::health::{HealthCheckConfig, HealthChecker};
            use crate::proxy::radsec_client::ManualLink;

            /// How long after the first probe the watchdog resets connection 1,
            /// when `reply` was read on connection `generation` 40 s after it.
            async fn closed_after(reply: Packet, generation: u64) -> u64 {
                let hs = radsec_home_server("127.0.0.1:12083");
                let (link, mut peer) = ManualLink::connected();
                hs.attach_link(link);
                let handler = test_handler().await;
                let mut entry = create_test_entry("127.0.0.1:9".parse().unwrap());
                entry.home_server = Arc::clone(&hs);
                handler.cache().insert(entry).unwrap();

                let checker = HealthChecker::new(
                    HealthCheckConfig::default(),
                    "127.0.0.1:0".parse().unwrap(),
                );
                let started = tokio::time::Instant::now();
                let task = checker.start(vec![Arc::clone(&hs)]);
                tokio::time::sleep(Duration::from_secs(40)).await;
                let _ = handler.handle_link_response(reply, hs, generation).await;
                // The failed check resets the link too, but at once.
                let (_, reason) = loop {
                    let reset = peer.reset.recv().await.unwrap();
                    if reset.1.contains("watchdog") {
                        break reset;
                    }
                };
                assert!(reason.contains("RFC 3539"), "{reason}");
                task.abort();
                started.elapsed().as_secs()
            }

            let good = sign_as_is(unsigned_reply(Code::AccessAccept, false), RADSEC_SECRET);
            let forged = sign_as_is(good.clone(), CLIENT_SECRET);
            // Two intervals from the third probe, instead of from the first.
            assert!(closed_after(good.clone(), 1).await >= 112);
            assert!(closed_after(good, 2).await <= 64, "another connection");
            assert!(closed_after(forged, 1).await <= 64, "not verified");
        }

        /// A RadSec home server at a fake TLS peer that never answers by
        /// itself, with its link up on connection 1.
        async fn connected_home_server() -> (
            Arc<HomeServer>,
            RadsecLinkHandle,
            tokio::sync::mpsc::Receiver<LinkResponse>,
        ) {
            use crate::proxy::radsec_client::{LinkParams, spawn_link};
            use crate::test_pki::{FakeAction, gen_chain, spawn_fake_tls_home};

            let chain = gen_chain();
            let paths = chain.write_to_tempdir();
            let addr = spawn_fake_tls_home(&chain, |_, _| FakeAction::Reply(vec![])).await;
            let hs = Arc::new(
                HomeServer::new(HomeServerConfig {
                    name: Some("home-radsec".to_string()),
                    timeout: 2,
                    ..HomeServerConfig::radsec(
                        addr.to_string(),
                        HomeServerTlsConfig {
                            ca_path: paths.ca.clone(),
                            cert_path: paths.client_cert.clone(),
                            key_path: paths.client_key.clone(),
                            server_name: "localhost".to_string(),
                            revocation: None,
                        },
                    )
                })
                .unwrap(),
            );
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            let params = LinkParams {
                connect_timeout: Duration::from_secs(2),
                initial_backoff: Duration::from_millis(40),
                max_backoff: Duration::from_millis(160),
                ..LinkParams::default()
            };
            let link = spawn_link(Arc::clone(&hs), tx, params).unwrap();
            hs.attach_link(link.clone());
            wait_for(|| link.is_connected()).await;
            assert_eq!(link.connections(), 1);
            (hs, link, rx)
        }

        async fn wait_for(mut cond: impl FnMut() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !cond() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        /// RFC 3579 §3.2 with RFC 6613 §2.6.4: over the link a wrong
        /// Message-Authenticator, or none beside EAP-Message, drops the reply
        /// and closes the connection; an unexpected code only drops it. TLS
        /// protects the hop, so a non-EAP reply needs none.
        #[tokio::test]
        async fn message_authenticator_rules_over_the_link() {
            let (hs, link, _rx) = connected_home_server().await;
            let handler = test_handler().await;
            let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut entry = create_test_entry(nas.local_addr().unwrap());
            entry.home_server = Arc::clone(&hs);
            handler.cache().insert(entry).unwrap();

            let odd = sign_as_is(
                unsigned_reply(Code::AccountingResponse, false),
                RADSEC_SECRET,
            );
            let err = handler
                .handle_link_response(odd, Arc::clone(&hs), 1)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProxyError::UnexpectedResponseCode(_)),
                "{err}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(link.connections(), 1, "an unexpected code must not reset");

            let bad = [
                reply_with(Code::AccessAccept, false, &[&[0; 16]]),
                unsigned_reply(Code::AccessAccept, true),
            ];
            for (generation, reply) in (1u64..).zip(bad) {
                let err = handler
                    .handle_link_response(
                        sign_as_is(reply, RADSEC_SECRET),
                        Arc::clone(&hs),
                        generation,
                    )
                    .await
                    .unwrap_err();
                assert!(
                    matches!(
                        (generation, &err),
                        (1, ProxyError::InvalidMessageAuthenticator)
                            | (2, ProxyError::MissingMessageAuthenticator)
                    ),
                    "{err}"
                );
                assert!(handler.cache().get(&PROXY_STATE).is_some());
                wait_for(|| link.connections() == generation + 1 && link.is_connected()).await;
                assert_eq!(link.connections(), generation + 1, "{err}: not closed");
            }

            handler
                .handle_link_response(
                    sign_as_is(unsigned_reply(Code::AccessAccept, false), RADSEC_SECRET),
                    Arc::clone(&hs),
                    3,
                )
                .await
                .unwrap();
            let relayed = receive(&nas).await;
            assert!(message_authenticator_valid(
                &relayed,
                &REQUEST_AUTH,
                CLIENT_SECRET
            ));
        }

        #[tokio::test]
        async fn bad_response_authenticator_over_the_link_resets_the_connection() {
            // RFC 6613 §2.6.4: a response on the TCP connection whose Response
            // Authenticator fails validation MUST close the connection. The
            // entry stays cached (the retry manager resends it on the new
            // connection) and the link reconnects.
            let (hs, link, _rx) = connected_home_server().await;

            let cache = Arc::new(ProxyCache::new(1000));
            let handler = ProxyHandler::new(cache.clone(), "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            // A loopback socket stands in for the NAS.
            let nas = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut entry = create_test_entry(nas.local_addr().unwrap());
            entry.home_server = Arc::clone(&hs);
            entry.sent_on_connection = Some(1);
            cache.insert(entry).unwrap();

            // A reply that matches no outstanding request leaves the
            // connection open (RFC 6613 §2.6.4).
            let stray = home_response_under_radsec(Packet::new(
                Code::AccessAccept,
                UPSTREAM_IDENTIFIER + 1,
                [0u8; 16],
            ));
            let err = handler
                .handle_link_response(stray, Arc::clone(&hs), 1)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::CorrelationFailed), "{err}");
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(link.connections(), 1, "a stray reply must not reset");

            // Signed under some other secret, delivered as if read off the link
            // on connection 1.
            let bad = finalize_home_response(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
            let err = handler
                .handle_link_response(bad, Arc::clone(&hs), 1)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProxyError::InvalidResponseAuthenticator),
                "{err}"
            );
            assert!(
                cache.get(&PROXY_STATE).is_some(),
                "entry kept for the retry"
            );

            wait_for(|| link.connections() == 2 && link.is_connected()).await;
            assert_eq!(
                link.connections(),
                2,
                "a failed Response Authenticator must close the connection"
            );
            assert!(hs.is_connected());

            // A second bad reply that was read on connection 1 and reaches the
            // handler only now must not close connection 2 (SEC-008: a fault
            // on N never closes N+1).
            let late = finalize_home_response(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
            let err = handler
                .handle_link_response(late, Arc::clone(&hs), 1)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProxyError::InvalidResponseAuthenticator),
                "{err}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                link.connections(),
                2,
                "a fault on the previous connection must not close the current one"
            );
            assert!(link.is_connected());

            // The same reply signed under "radsec" is relayed to the NAS
            // without touching the new connection.
            let good = home_response_under_radsec(Packet::new(Code::AccessAccept, 7, [0u8; 16]));
            handler
                .handle_link_response(good, Arc::clone(&hs), link.connections())
                .await
                .unwrap();
            assert!(
                cache.get(&PROXY_STATE).is_none(),
                "the genuine reply consumes the entry"
            );
            let mut buf = [0u8; 4096];
            let (len, _) = tokio::time::timeout(Duration::from_secs(5), nas.recv_from(&mut buf))
                .await
                .expect("relayed reply within 5 s")
                .unwrap();
            assert_eq!(
                Packet::decode(&buf[..len]).unwrap().code,
                Code::AccessAccept
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(link.connections(), 2);
        }

        #[tokio::test]
        async fn send_to_home_server_without_a_link_is_link_down() {
            let cache = Arc::new(ProxyCache::new(1000));
            let handler = ProxyHandler::new(cache, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let hs = radsec_home_server("127.0.0.1:12083");
            let err = handler
                .send_to_home_server(&[0u8; 20], &hs)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProxyError::LinkDown(ref n) if n == "home-radsec"),
                "{err}"
            );
        }
    }
}
