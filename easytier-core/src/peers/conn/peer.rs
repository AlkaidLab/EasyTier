use std::sync::Arc;

use crossbeam::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::RwLock;

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::peer_conn::{PeerConn, PeerConnId};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    packet::ZCPacket,
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn_id: Arc<AtomicCell<PeerConnId>>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    peer_public_key: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    default_conn_id_clear_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::new());
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let peer_public_key = Arc::new(RwLock::new(None));
        let peer_public_key_copy = peer_public_key.clone();

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            if let Some((_, conn)) = conns_copy.remove(&ret) {
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *peer_public_key_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let default_conn_id = Arc::new(AtomicCell::new(PeerConnId::default()));

        let conns_copy = conns.clone();
        let default_conn_id_copy = default_conn_id.clone();
        let default_conn_id_clear_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(std::time::Duration::from_secs(5)).await;
                if conns_copy.len() > 1 {
                    default_conn_id_copy.store(PeerConnId::default());
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn_id,
            peer_identity_type,
            peer_public_key,
            default_conn_id_clear_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let peer_identity_type = self.peer_identity_type.load();
        if let Some(peer_identity_type) = peer_identity_type {
            if peer_identity_type != conn_identity_type {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
        } else {
            self.peer_identity_type.store(Some(conn_identity_type));
        }

        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut peer_pubkey = self.peer_public_key.write();
            if let Some(existing_pubkey) = peer_pubkey.as_ref() {
                if existing_pubkey != &conn_pubkey {
                    return Err(Error::SecretKeyError(format!(
                        "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                        self.peer_node_id,
                        existing_pubkey.len(),
                        conn_pubkey.len()
                    )));
                }
            } else {
                *peer_pubkey = Some(conn_pubkey);
            }
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        conn.start_pingpong();
        self.conns.insert(conn.get_conn_id(), Arc::new(conn));

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    async fn select_conn(&self) -> Option<ArcPeerConn> {
        let default_conn_id = self.default_conn_id.load();
        if let Some(conn) = self.conns.get(&default_conn_id) {
            return Some(conn.clone());
        }

        // find a conn with the smallest latency
        let mut min_latency = u64::MAX;
        for conn in self.conns.iter() {
            let latency = conn.value().get_stats().latency_us;
            if latency < min_latency {
                min_latency = latency;
                self.default_conn_id.store(conn.get_conn_id());
            }
        }

        self.conns
            .get(&self.default_conn_id.load())
            .map(|conn| conn.clone())
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        let Some(conn) = self.select_conn().await else {
            return Err(Error::PeerNoConnectionError(self.peer_node_id));
        };
        conn.send_msg(msg).await?;

        Ok(())
    }

    pub(crate) async fn send_msg_strict_direct(&self, msg: ZCPacket) -> Result<(), Error> {
        let Some(conn) = self.select_conn().await else {
            return Err(Error::PeerNoConnectionError(self.peer_node_id));
        };
        if !conn.permits_direct_send(self.peer_node_id) {
            return Err(Error::SecretKeyError(
                "selected direct connection is not authorized".to_owned(),
            ));
        }
        conn.send_msg(msg).await?;
        Ok(())
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        self.close_event_sender.send(*conn_id).await.unwrap();
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub fn has_live_conns(&self) -> bool {
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn_id.load()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.peer_public_key.read().clone()
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod strict_selected_connection_tests {
    use super::*;
    use crate::{
        foundation::time::{Duration, timeout},
        packet::{PacketType, ZCPacket},
        peers::{
            conn::{peer_conn::PeerConn, peer_session::PeerSessionStore},
            context::{NetworkIdentity, PeerContext, secret_proof_from_secret},
            create_packet_recv_chan,
        },
        proto::common::SecureModeConfig,
        tunnel::ring::create_ring_tunnel_pair,
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hmac::Hmac;
    use sha2::Sha256;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[derive(Clone)]
    struct SecureTestContext {
        network: NetworkIdentity,
        secure: SecureModeConfig,
        flags: crate::proto::common::FlagsInConfig,
        expected: Arc<RwLock<std::collections::HashMap<PeerId, [u8; 32]>>>,
    }

    impl PeerContext for SecureTestContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.network.clone()
        }
        fn secure_mode(&self) -> Option<SecureModeConfig> {
            Some(self.secure.clone())
        }
        fn flags(&self) -> crate::proto::common::FlagsInConfig {
            self.flags.clone()
        }
        fn strict_direct_key_allowed(&self, peer_id: PeerId, key: &[u8; 32]) -> bool {
            let expected = self.expected.read();
            expected.get(&peer_id).or_else(|| expected.get(&0)) == Some(key)
        }
        fn strict_managed_direct(&self) -> bool {
            self.flags.p2p_only
        }
        fn secret_proof(&self, challenge: &[u8]) -> Option<Hmac<Sha256>> {
            secret_proof_from_secret(self.network.network_secret.as_ref()?, challenge)
        }
    }

    fn ctx(seed: u8) -> (Arc<SecureTestContext>, [u8; 32]) {
        let private = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&private);
        let context = SecureTestContext {
            network: NetworkIdentity {
                network_name: "test-noise".to_owned(),
                network_secret: Some("disposable-local-test-secret".to_owned()),
                network_secret_digest: None,
            },
            flags: crate::config::toml::gen_default_flags(),
            expected: Arc::new(RwLock::new(std::collections::HashMap::new())),
            secure: SecureModeConfig {
                enabled: true,
                local_private_key: Some(STANDARD.encode(private.as_bytes())),
                local_public_key: Some(STANDARD.encode(public.as_bytes())),
            },
        };
        (Arc::new(context), *public.as_bytes())
    }

    async fn noise_pair(
        client_ctx: Arc<SecureTestContext>,
        server_ctx: Arc<SecureTestContext>,
        client_sessions: Arc<PeerSessionStore>,
        server_sessions: Arc<PeerSessionStore>,
    ) -> (PeerConn, PeerConn) {
        let (a, b) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx, a, client_sessions);
        let mut server = PeerConn::new(2, server_ctx, b, server_sessions);
        let (a, b) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        a.unwrap();
        b.unwrap();
        (client, server)
    }

    fn packet(kind: PacketType) -> ZCPacket {
        let mut p = ZCPacket::new_with_payload(b"test-payload");
        p.fill_peer_manager_hdr(1, 2, kind as u8);
        p
    }

    #[tokio::test]
    async fn strict_dispatch_uses_explicit_key_and_selected_connection() {
        use crate::peers::{
            conn::peer_map::PeerMap,
            foreign_network::client::ForeignNetworkClient,
            peer_manager::send_msg_internal,
            relay_peer_map::{RelayPeerMap, RelayRouteTransport},
            route::NextHopPolicy,
        };
        use crate::proto::peer_rpc::RoutePeerInfo;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct NeverRelay(AtomicUsize);
        #[async_trait::async_trait]
        impl RelayRouteTransport for NeverRelay {
            async fn get_route_peer_info(&self, _: u32) -> Option<RoutePeerInfo> {
                None
            }
            async fn send_msg_to_next_hop(
                &self,
                _: ZCPacket,
                _: u32,
                _: NextHopPolicy,
            ) -> Result<(), Error> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(Error::RouteError(None))
            }
        }

        async fn connect(
            local: &Arc<PeerMap>,
            remote: &Arc<PeerMap>,
            local_ctx: Arc<SecureTestContext>,
            remote_ctx: Arc<SecureTestContext>,
            remote_id: PeerId,
        ) {
            let (a, b) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, local_ctx, a, Arc::new(PeerSessionStore::new()));
            let mut server =
                PeerConn::new(remote_id, remote_ctx, b, Arc::new(PeerSessionStore::new()));
            let (a, b) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(())),
            );
            a.unwrap();
            b.unwrap();
            local.add_new_peer_conn(client).await.unwrap();
            remote.add_new_peer_conn(server).await.unwrap();
        }

        fn to(target: PeerId, kind: PacketType) -> ZCPacket {
            let mut p = ZCPacket::new_with_payload(b"dispatcher-fixture");
            p.fill_peer_manager_hdr(1, target, kind as u8);
            p
        }

        let (local_ctx, _) = ctx(7);
        let (host_ctx, host_key) = ctx(9);
        let (discovery_ctx, _) = ctx(13);
        let (attacker_ctx, _) = ctx(11);
        let (local_tx, _local_rx) = create_packet_recv_chan();
        let (host_tx, mut host_rx) = create_packet_recv_chan();
        let (discovery_tx, mut discovery_rx) = create_packet_recv_chan();
        let (attacker_tx, mut attacker_rx) = create_packet_recv_chan();
        let local = Arc::new(PeerMap::new(local_tx.clone(), local_ctx.clone(), 1));
        let host = Arc::new(PeerMap::new(host_tx, host_ctx.clone(), 2));
        let discovery = Arc::new(PeerMap::new(discovery_tx, discovery_ctx.clone(), 3));
        let attacker = Arc::new(PeerMap::new(attacker_tx, attacker_ctx.clone(), 2));
        connect(&local, &host, local_ctx.clone(), host_ctx, 2).await;
        connect(&local, &discovery, local_ctx.clone(), discovery_ctx, 3).await;
        let foreign = Arc::new(ForeignNetworkClient::new(local_ctx.clone(), local_tx, 1));
        let transport = Arc::new(NeverRelay(AtomicUsize::new(0)));
        let relay = RelayPeerMap::new(
            transport.clone(),
            local_ctx.clone(),
            1,
            Arc::new(PeerSessionStore::new()),
        );

        // Missing policy fails closed even when a direct connection exists.
        assert!(
            send_msg_internal(
                &local,
                &foreign,
                &relay,
                None,
                true,
                to(2, PacketType::Data),
                2
            )
            .await
            .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );

        local_ctx.expected.write().insert(2, host_key);
        send_msg_internal(
            &local,
            &foreign,
            &relay,
            None,
            true,
            to(2, PacketType::Data),
            2,
        )
        .await
        .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), host_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"dispatcher-fixture"
        );

        // The same live connection must stop delivering as soon as its key is revoked.
        local_ctx.expected.write().remove(&2);
        assert!(
            send_msg_internal(
                &local,
                &foreign,
                &relay,
                None,
                true,
                to(2, PacketType::Data),
                2
            )
            .await
            .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );
        assert!(local.has_peer(2));
        local_ctx.expected.write().insert(2, host_key);

        // Incorrect peer-ID routing selects the discovery connection, whose
        // actual key differs from the policy even if policy is mis-indexed.
        local_ctx.expected.write().insert(3, host_key);
        assert!(
            send_msg_internal(
                &local,
                &foreign,
                &relay,
                None,
                true,
                to(3, PacketType::Data),
                3
            )
            .await
            .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), discovery_rx.recv())
                .await
                .is_err()
        );
        local_ctx.expected.write().remove(&3);

        // Discovery-like control retains its normal route and requires no data key.
        send_msg_internal(
            &local,
            &foreign,
            &relay,
            None,
            true,
            to(3, PacketType::RpcReq),
            3,
        )
        .await
        .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), discovery_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"dispatcher-fixture"
        );

        // Deterministically replace a peer after the existence check. The new
        // connection has the same peer ID but a different Noise static key.
        assert!(local.has_peer(2));
        local.close_peer(2).await.unwrap();
        connect(&local, &attacker, local_ctx.clone(), attacker_ctx, 2).await;
        assert!(
            send_msg_internal(
                &local,
                &foreign,
                &relay,
                None,
                true,
                to(2, PacketType::Data),
                2
            )
            .await
            .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), attacker_rx.recv())
                .await
                .is_err()
        );
        assert_eq!(transport.0.load(Ordering::SeqCst), 0);

        // Legacy non-strict behavior remains a positive control.
        send_msg_internal(
            &local,
            &foreign,
            &relay,
            None,
            false,
            to(2, PacketType::Data),
            2,
        )
        .await
        .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), attacker_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"dispatcher-fixture"
        );
    }

    #[tokio::test]
    async fn strict_ingress_requires_actual_connection_identity_and_policy() {
        let (client_ctx, client_key) = ctx(7);
        let (base_host_ctx, _) = ctx(9);
        let mut strict_host = (*base_host_ctx).clone();
        strict_host.flags.p2p_only = true;
        let host_ctx = Arc::new(strict_host);
        let (client, host) = noise_pair(
            client_ctx.clone(),
            host_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        let (client_tx, _client_rx) = create_packet_recv_chan();
        let (host_tx, mut host_rx) = create_packet_recv_chan();
        let client_peer = Peer::new(2, client_tx, client_ctx.clone());
        let host_peer = Peer::new(1, host_tx.clone(), host_ctx.clone());
        client_peer.add_peer_conn(client).await.unwrap();
        host_peer.add_peer_conn(host).await.unwrap();

        // No policy and a wrong key both fail closed.
        client_peer
            .send_msg(packet(PacketType::Data))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );
        host_ctx.expected.write().insert(1, [0x33; 32]);
        client_peer
            .send_msg(packet(PacketType::Data))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );

        host_ctx.expected.write().insert(1, client_key);
        client_peer
            .send_msg(packet(PacketType::Data))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), host_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"test-payload"
        );

        host_ctx.expected.write().remove(&1);
        client_peer
            .send_msg(packet(PacketType::Data))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );
        host_ctx.expected.write().insert(1, client_key);
        client_peer
            .send_msg(packet(PacketType::Data))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), host_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"test-payload"
        );

        // A sender on this connection cannot claim a different source or ask
        // this strict node to forward business packets to another peer.
        let mut forged = ZCPacket::new_with_payload(b"forged");
        forged.fill_peer_manager_hdr(3, 2, PacketType::Data as u8);
        client_peer.send_msg(forged).await.unwrap();
        let mut transit = ZCPacket::new_with_payload(b"transit");
        transit.fill_peer_manager_hdr(1, 4, PacketType::Data as u8);
        client_peer.send_msg(transit).await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );

        // Reusing the source ID with another actual Noise key is rejected.
        let (attacker_ctx, _) = ctx(11);
        let (attacker, host_for_attacker) = noise_pair(
            attacker_ctx.clone(),
            host_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        let (attacker_tx, _attacker_rx) = create_packet_recv_chan();
        let attacker_peer = Peer::new(2, attacker_tx, attacker_ctx);
        let host_attacker_peer = Peer::new(1, host_tx.clone(), host_ctx.clone());
        attacker_peer.add_peer_conn(attacker).await.unwrap();
        host_attacker_peer
            .add_peer_conn(host_for_attacker)
            .await
            .unwrap();
        attacker_peer
            .send_msg(packet(PacketType::Data))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );

        // A third peer with no data policy keeps the old control path.
        let (discovery_ctx, _) = ctx(13);
        let (a, b) = create_ring_tunnel_pair();
        let mut discovery = PeerConn::new(
            3,
            discovery_ctx.clone(),
            a,
            Arc::new(PeerSessionStore::new()),
        );
        let mut host_for_discovery =
            PeerConn::new(2, host_ctx.clone(), b, Arc::new(PeerSessionStore::new()));
        let (a, b) = tokio::join!(
            discovery.do_handshake_as_client(),
            host_for_discovery.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        a.unwrap();
        b.unwrap();
        let (discovery_tx, _discovery_rx) = create_packet_recv_chan();
        let discovery_peer = Peer::new(2, discovery_tx, discovery_ctx);
        let host_discovery_peer = Peer::new(3, host_tx, host_ctx);
        discovery_peer.add_peer_conn(discovery).await.unwrap();
        host_discovery_peer
            .add_peer_conn(host_for_discovery)
            .await
            .unwrap();
        let discovery_packet = |kind: PacketType| {
            let mut p = ZCPacket::new_with_payload(b"discovery-control");
            p.fill_peer_manager_hdr(3, 2, kind as u8);
            p
        };
        discovery_peer
            .send_msg(discovery_packet(PacketType::Data))
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(150), host_rx.recv())
                .await
                .is_err()
        );
        discovery_peer
            .send_msg(discovery_packet(PacketType::RpcReq))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), host_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"discovery-control"
        );
    }

    #[tokio::test]
    async fn strict_ingress_rejects_nonsecure_data_but_keeps_control() {
        #[derive(Clone)]
        struct PlainContext {
            strict: bool,
        }
        impl PeerContext for PlainContext {
            fn strict_managed_direct(&self) -> bool {
                self.strict
            }
            fn network_identity(&self) -> NetworkIdentity {
                NetworkIdentity::default()
            }
            fn flags(&self) -> crate::proto::common::FlagsInConfig {
                let mut flags = crate::config::toml::gen_default_flags();
                flags.p2p_only = self.strict;
                flags
            }
        }
        let a_ctx = Arc::new(PlainContext { strict: false });
        let b_ctx = Arc::new(PlainContext { strict: true });
        let (a, b) = create_ring_tunnel_pair();
        let mut a_conn = PeerConn::new(1, a_ctx.clone(), a, Arc::new(PeerSessionStore::new()));
        let mut b_conn = PeerConn::new(2, b_ctx.clone(), b, Arc::new(PeerSessionStore::new()));
        let (a, b) = tokio::join!(
            a_conn.do_handshake_as_client(),
            b_conn.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        a.unwrap();
        b.unwrap();
        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, mut b_rx) = create_packet_recv_chan();
        let a_peer = Peer::new(2, a_tx, a_ctx);
        let b_peer = Peer::new(1, b_tx, b_ctx);
        a_peer.add_peer_conn(a_conn).await.unwrap();
        b_peer.add_peer_conn(b_conn).await.unwrap();
        a_peer.send_msg(packet(PacketType::Data)).await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), b_rx.recv())
                .await
                .is_err()
        );
        a_peer.send_msg(packet(PacketType::RpcReq)).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), b_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"test-payload"
        );
    }

    #[tokio::test]
    async fn selected_connection_key_is_checked_before_its_send() {
        let (client_ctx, _) = ctx(7);
        let (server_ctx, expected_key) = ctx(9);
        let (other_ctx, other_key) = ctx(11);
        client_ctx.expected.write().insert(2, expected_key);
        let client_sessions = Arc::new(PeerSessionStore::new());
        let server_sessions = Arc::new(PeerSessionStore::new());
        let (client_tx, _client_rx) = create_packet_recv_chan();
        let (server_tx, mut server_rx) = create_packet_recv_chan();
        let (other_tx, mut other_rx) = create_packet_recv_chan();
        let client_peer = Peer::new(2, client_tx, client_ctx.clone());
        let server_peer = Peer::new(1, server_tx, server_ctx.clone());
        let other_peer = Peer::new(1, other_tx, other_ctx.clone());
        let mut ids = Vec::new();
        for index in 0..2 {
            let (client, server) = noise_pair(
                client_ctx.clone(),
                server_ctx.clone(),
                client_sessions.clone(),
                server_sessions.clone(),
            )
            .await;
            ids.push(client.get_conn_id());
            client_peer.add_peer_conn(client).await.unwrap();
            server_peer.add_peer_conn(server).await.unwrap();
            client_peer.default_conn_id.store(ids[index]);
            let tagged_packet = |payload: &'static [u8]| {
                let mut p = ZCPacket::new_with_payload(payload);
                p.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                p
            };
            client_peer
                .send_msg(tagged_packet(b"legacy-control"))
                .await
                .unwrap();
            let legacy_received = timeout(Duration::from_secs(3), server_rx.recv())
                .await
                .ok()
                .flatten()
                .map(|p| p.payload() == b"legacy-control")
                .unwrap_or(false);
            client_peer
                .send_msg_strict_direct(tagged_packet(b"key-checked"))
                .await
                .unwrap();
            let checked_received = timeout(Duration::from_secs(3), server_rx.recv())
                .await
                .ok()
                .flatten()
                .map(|p| p.payload() == b"key-checked")
                .unwrap_or(false);
            assert!(
                legacy_received && checked_received,
                "new connection {index}: legacy={legacy_received}, checked={checked_received}"
            );
        }
        assert_eq!(client_peer.conns.len(), 2);
        for (index, id) in ids.iter().enumerate() {
            client_peer.default_conn_id.store(*id);
            client_peer
                .send_msg_strict_direct(packet(PacketType::Data))
                .await
                .unwrap();
            let received = timeout(Duration::from_secs(3), server_rx.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!("existing connection {index} did not deliver after second connection")
                })
                .expect("server recv channel closed");
            assert_eq!(received.payload(), b"test-payload");
        }
        client_peer.default_conn_id.store(ids[0]);
        client_ctx.expected.write().remove(&2);
        assert!(
            client_peer
                .send_msg_strict_direct(packet(PacketType::Data))
                .await
                .is_err()
        );
        client_ctx.expected.write().insert(2, other_key);
        assert!(
            client_peer
                .send_msg_strict_direct(packet(PacketType::Data))
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), server_rx.recv())
                .await
                .is_err()
        );

        // Ordinary control send stays on the pre-existing API and is not gated.
        client_peer
            .send_msg(packet(PacketType::RpcReq))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), server_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"test-payload"
        );

        // Same peer ID + different key is rejected by normal connection admission.
        let (different_client, different_server) = noise_pair(
            client_ctx.clone(),
            other_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        assert!(client_peer.add_peer_conn(different_client).await.is_err());
        drop(different_server);

        // Test-only fault injection bypasses admission to exercise the selected
        // Arc itself; this is not an expected reachable state in normal code.
        let (injected_client, injected_server) = noise_pair(
            client_ctx.clone(),
            other_ctx,
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        let injected_id = injected_client.get_conn_id();
        other_peer.add_peer_conn(injected_server).await.unwrap();
        client_peer
            .conns
            .insert(injected_id, Arc::new(injected_client));
        client_peer.default_conn_id.store(injected_id);
        client_ctx.expected.write().insert(2, expected_key);
        assert!(
            client_peer
                .send_msg_strict_direct(packet(PacketType::Data))
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), other_rx.recv())
                .await
                .is_err()
        );
        client_ctx.expected.write().insert(2, other_key);
        client_peer
            .send_msg_strict_direct(packet(PacketType::Data))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), other_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"test-payload"
        );

        // A separate discovery-like peer may still use the legacy control API.
        // The test does not assert the safety of the opaque RPC payload.
        let (discovery_client_ctx, _) = ctx(7);
        discovery_client_ctx
            .expected
            .write()
            .insert(3, expected_key);
        let (discovery_server_ctx, _) = ctx(13);
        let (a, b) = create_ring_tunnel_pair();
        let mut discovery_client = PeerConn::new(
            1,
            discovery_client_ctx.clone(),
            a,
            Arc::new(PeerSessionStore::new()),
        );
        let mut discovery_server = PeerConn::new(
            3,
            discovery_server_ctx.clone(),
            b,
            Arc::new(PeerSessionStore::new()),
        );
        let (a, b) = tokio::join!(
            discovery_client.do_handshake_as_client(),
            discovery_server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        a.unwrap();
        b.unwrap();
        let (discovery_client_tx, _discovery_client_rx) = create_packet_recv_chan();
        let (discovery_server_tx, mut discovery_rx) = create_packet_recv_chan();
        let discovery_peer = Peer::new(3, discovery_client_tx, discovery_client_ctx);
        let discovery_server_peer = Peer::new(1, discovery_server_tx, discovery_server_ctx);
        discovery_peer
            .add_peer_conn(discovery_client)
            .await
            .unwrap();
        discovery_server_peer
            .add_peer_conn(discovery_server)
            .await
            .unwrap();
        let discovery_packet = |kind: PacketType| {
            let mut p = ZCPacket::new_with_payload(b"discovery-control");
            p.fill_peer_manager_hdr(1, 3, kind as u8);
            p
        };
        assert!(
            discovery_peer
                .send_msg_strict_direct(discovery_packet(PacketType::Data))
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), discovery_rx.recv())
                .await
                .is_err()
        );
        discovery_peer
            .send_msg(discovery_packet(PacketType::RpcReq))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), discovery_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"discovery-control"
        );
    }
}
