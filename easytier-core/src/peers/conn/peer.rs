use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::{Mutex, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    peer_conn::{PeerConn, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::{FlowHash, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    let latency = conn.get_stats().latency_us;
    (
        if latency > 0 {
            0
        } else if conn.is_hole_punched() {
            // Prefer regular connections until hole punching has a measured RTT.
            2
        } else {
            1
        },
        latency,
    )
}

pub struct Peer {
    pub peer_node_id: PeerId,
    pub(super) pending_admissions: AtomicUsize,
    pub(super) announced: AtomicBool,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    default_conn_update_lock: Arc<Mutex<()>>,
    flow_bindings: Mutex<FlowBindings>,
    data_active: Arc<AtomicBool>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    connection_binding: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    default_conn_clear_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let connection_binding = Arc::new(RwLock::new(None));
        let connection_binding_copy = connection_binding.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        let default_conn_update_lock = Arc::new(Mutex::new(()));
        let data_active = Arc::new(AtomicBool::new(false));
        let flow_bindings = Mutex::new(FlowBindings::default());

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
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

                            let removed_conn = {
                                let _update_guard = default_conn_update_lock_copy.lock();
                                let removed_conn = conns_copy.remove(&ret);
                                if let Some((_, conn)) = removed_conn.as_ref() {
                                    let cached_conn = default_conn_copy.load();
                                    if cached_conn
                                        .as_ref()
                                        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                                    {
                                        default_conn_copy.store(None);
                                    }
                                }
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *connection_binding_copy.write() = None;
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

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let data_active_copy = data_active.clone();
        let default_conn_clear_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                if conns_copy.len() > 1 {
                    default_conn_copy.store(None);
                }
                let active = data_active_copy.swap(false, Ordering::Relaxed);
                let fast_ping = conns_copy.len() > 1 && active;
                for conn in conns_copy.iter() {
                    conn.fast_ping.store(fast_ping, Ordering::Relaxed);
                }
            }
        }));

        Peer {
            peer_node_id,
            pending_admissions: AtomicUsize::new(0),
            announced: AtomicBool::new(false),
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            default_conn_update_lock,
            flow_bindings,
            data_active,
            peer_identity_type,
            connection_binding,
            default_conn_clear_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut binding = self.connection_binding.write();
            if let Some(peer_identity_type) = self.peer_identity_type.load()
                && peer_identity_type != conn_identity_type
                && !(peer_identity_type == PeerIdentityType::SharedNode
                    && conn_identity_type == PeerIdentityType::Admin
                    && conn_info.network_name == self.context.network_name()
                    && !conn_pubkey.is_empty())
            {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
            if let Some(existing) = binding.as_ref()
                && *existing != conn_pubkey
            {
                return Err(Error::SecretKeyError(format!(
                    "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                    self.peer_node_id,
                    existing.len(),
                    conn_pubkey.len()
                )));
            }
            conn.commit_session(&self.context)?;
            self.peer_identity_type.store(Some(conn_identity_type));
            *binding = Some(conn_pubkey);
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

    fn select_conn(&self) -> Option<ArcPeerConn> {
        let _update_guard = self.default_conn_update_lock.lock();
        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
        {
            return Some(conn);
        }

        // Unmeasured paths are usable for startup/recovery, but cannot outrank a
        // measured path merely because their RTT is still zero.
        let selected = self
            .conns
            .iter()
            .filter(|conn| !conn.is_closed())
            .min_by_key(|conn| conn_selection_key(conn.value()))
            .map(|conn| conn.value().clone());

        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
        }
        selected
    }

    fn select_flow_conn(&self, flow_hash: FlowHash) -> Option<ArcPeerConn> {
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(flow_hash);
        if let Some(binding) = flows.buckets.get_mut(&bucket)
            && binding.last_active.elapsed() < FlowBindings::IDLE_TIMEOUT
        {
            let bound = self
                .conns
                .get(&binding.conn_id)
                .map(|conn| conn.value().clone());
            if let Some(conn) = bound.filter(|conn| !conn.is_closed()) {
                binding.last_active = Instant::now();
                drop(flows);
                tracing::trace!(target: "easytier_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                    bucket, conn_id = ?conn.get_conn_id(), "reused flow binding");
                return Some(conn);
            }
        }
        let Some(conn) = self.select_conn() else {
            drop(flows);
            tracing::trace!(target: "easytier_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                bucket, "no usable flow connection");
            return None;
        };
        // A collision joins the bucket's active binding rather than evicting an
        // existing flow. This bounds memory without migrating flows under load.
        flows.bind(bucket, conn.get_conn_id(), Instant::now());
        drop(flows);
        tracing::trace!(target: "easytier_core::flow", ?flow_hash, peer_id = self.peer_node_id,
            bucket, conn_id = ?conn.get_conn_id(), "created flow binding");
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    /// Returns the unsent packet only when no usable connection can be selected.
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some() {
            self.data_active.store(true, Ordering::Relaxed);
        }
        if let Some(key) = msg.flow_hash {
            let Some(conn) = self.select_flow_conn(key) else {
                return Ok(Some(msg));
            };
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
        {
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Ok(Some(msg));
        };
        conn.send_msg(msg).await?;

        Ok(None)
    }

    // Research-only: the expected key must be authenticated by enrollment.
    // The Arc checked here is the exact Arc used for send; an absent key,
    // missing Noise handshake, mismatch, or disappeared peer fails closed.
    // This is not wired into the normal routing or control-plane path.
    #[allow(dead_code)]
    pub(crate) async fn send_msg_on_expected_noise_conn(
        &self,
        msg: ZCPacket,
        expected_keys: &[[u8; 32]],
    ) -> Result<(), Error> {
        if expected_keys.is_empty() {
            return Err(Error::SecretKeyError(
                "strict data peer key is missing".to_owned(),
            ));
        }
        let Some(conn) = self.select_conn() else {
            return Err(Error::PeerNoConnectionError(self.peer_node_id));
        };
        if self.context.strict_experiment_require_v1() || conn.strict_experiment_v1() {
            if !conn.strict_experiment_v1() {
                return Err(Error::SecretKeyError(
                    "strict data v1 not negotiated".to_owned(),
                ));
            }
            // v1 data additionally requires the completed Ready/Ack exchange
            // on this connection; until then the send fails closed.
            if !conn.strict_data_v1_ready() {
                return Err(Error::SecretKeyError(
                    "strict data v1 connection is not Ready-confirmed".to_owned(),
                ));
            }
        }
        if !conn.matches_expected_peer_keys(expected_keys) {
            return Err(Error::SecretKeyError(
                "selected connection does not match the strict data peer key".to_owned(),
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
        let _ = self.close_event_sender.send(*conn_id).await;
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
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }
    /// Whether any live connection of this peer completed the strict v1
    /// Ready/Ack exchange. Diagnostic and test use; the send and ingress
    /// paths check the phase on the exact connection they use.
    pub fn any_conn_strict_data_v1_ready(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && entry.value().strict_data_v1_ready())
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.connection_binding.read().clone()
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
mod tests {
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{
            PeerConnectionOrigin, conn::peer_session::PeerSessionStore, create_packet_recv_chan,
            recv_packet_envelope_from_chan, test_support::NoopPeerContext,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    fn flow(port: u16) -> FlowHash {
        crate::packet::FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
        .into()
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    #[tokio::test]
    async fn retired_root_cannot_keep_a_cached_or_flow_bound_tunnel_live() {
        use crate::peers::{conn::peer_session::SessionKey, tests::admin_context};
        let peer = new_peer();
        peer.close_event_listener.abort();
        let mut servers = Vec::new();
        let mut ids = Vec::new();
        let sessions = Arc::new(PeerSessionStore::new());
        let key = SessionKey::new("net".into(), 2);
        for _ in 0..2 {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, admin_context(1), left, sessions.clone());
            let mut server = PeerConn::new(
                2,
                admin_context(2),
                right,
                Arc::new(PeerSessionStore::new()),
            );
            let (sent, received) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(()))
            );
            sent.unwrap();
            received.unwrap();
            ids.push(client.get_conn_id());
            peer.add_peer_conn(client).await.unwrap();
            servers.push(server);
            assert_eq!(
                peer.select_flow_conn(flow(101)).unwrap().get_conn_id(),
                *ids.last().unwrap()
            );
            assert!(sessions.get(&key).unwrap().is_valid());
        }
        assert!(peer.conns.get(&ids[0]).unwrap().is_closed());
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), ids[1]);
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // Cached availability must not wait for the connection map's shard lock.
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowHash>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_hash = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowHash) -> FlowHash {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_hash = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.buckets.get_mut(&bucket).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.lock().buckets.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
    }

    #[tokio::test]
    async fn close_peer_conn_after_shutdown_does_not_panic_and_unknown_returns_not_found() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;

        let unknown = PeerConnId::new_v4();
        assert!(matches!(
            peer.close_peer_conn(&unknown).await,
            Err(Error::NotFound)
        ));

        peer.shutdown_notifier.notify_one();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while !peer.close_event_sender.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        peer.close_peer_conn(&conn_id).await.unwrap();
    }
}

// Experimental tests deliberately stay outside production routing.
#[cfg(test)]
mod strict_selected_connection_experiment_tests {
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
        flags: crate::proto::common::Flags,
        expected: Arc<RwLock<std::collections::HashMap<PeerId, [u8; 32]>>>,
        advertise_v1: bool,
        require_v1: bool,
    }

    impl PeerContext for SecureTestContext {
        fn network_identity(&self) -> NetworkIdentity {
            self.network.clone()
        }
        fn secure_mode(&self) -> Option<SecureModeConfig> {
            Some(self.secure.clone())
        }
        fn flags(&self) -> crate::proto::common::Flags {
            self.flags.clone()
        }
        fn strict_experiment_peer_keys(&self, peer_id: PeerId) -> Vec<[u8; 32]> {
            let expected = self.expected.read();
            // A per-peer entry emulates a pinned policy; the wildcard entry
            // under peer id 0 emulates an enrolled client key on a host that
            // does not know peer ids ahead of the connection.
            if let Some(key) = expected.get(&peer_id) {
                return vec![*key];
            }
            expected.get(&0).copied().into_iter().collect()
        }
        fn strict_experiment_advertise_v1(&self) -> bool {
            self.advertise_v1
        }
        fn strict_experiment_require_v1(&self) -> bool {
            self.require_v1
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
            flags: crate::proto::common::Flags {
                encryption_algorithm: "aes-gcm".to_owned(),
                ..Default::default()
            },
            expected: Arc::new(RwLock::new(std::collections::HashMap::new())),
            advertise_v1: false,
            require_v1: false,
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

    // Exercises the candidate's actual final dispatcher, with only an
    // in-memory peer-id -> key policy. This is not trusted enrollment.
    // These tests validate handshake capability negotiation only. They do not
    // enable the experimental AAD packet format or validate a remote-ready ACK.
    #[tokio::test]
    async fn experimental_strict_version_requires_both_offers() {
        for (client_offer, server_offer, expected) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let (c, _) = ctx(7);
            let (s, _) = ctx(9);
            let mut c = (*c).clone();
            let mut s = (*s).clone();
            c.advertise_v1 = client_offer;
            s.advertise_v1 = server_offer;
            let (client, server) = noise_pair(
                Arc::new(c),
                Arc::new(s),
                Arc::new(PeerSessionStore::new()),
                Arc::new(PeerSessionStore::new()),
            )
            .await;
            assert_eq!(client.strict_experiment_v1(), expected);
            assert_eq!(server.strict_experiment_v1(), expected);
        }
    }

    #[tokio::test]
    async fn experimental_strict_version_missing_blocks_data_but_not_control() {
        let (base_client, _) = ctx(7);
        let (base_server, server_key) = ctx(9);
        let mut client_ctx = (*base_client).clone();
        client_ctx.advertise_v1 = true;
        client_ctx.require_v1 = true;
        let client_ctx = Arc::new(client_ctx);
        // Simulates an unupgraded peer. Its control-only connection remains useful.
        let server_ctx = base_server;
        let (client, server) = noise_pair(
            client_ctx.clone(),
            server_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        assert!(!client.strict_experiment_v1());
        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, mut b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, server_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(server).await.unwrap();
        assert!(
            a.send_msg_on_expected_noise_conn(packet(PacketType::Data), &[server_key])
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), b_rx.recv())
                .await
                .is_err()
        );
        a.send_msg(packet(PacketType::RpcReq)).await.unwrap();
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
    async fn experimental_strict_version_missing_blocks_ingress_data() {
        let (client_ctx, client_key) = ctx(7);
        let (base_host, _) = ctx(9);
        let mut host_ctx = (*base_host).clone();
        host_ctx.advertise_v1 = true;
        host_ctx.require_v1 = true;
        host_ctx.flags.p2p_only = true;
        host_ctx.expected.write().insert(1, client_key);
        let host_ctx = Arc::new(host_ctx);
        let (client, host) = noise_pair(
            client_ctx.clone(),
            host_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        assert!(!host.strict_experiment_v1());
        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, mut b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, host_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(host).await.unwrap();
        a.send_msg(packet(PacketType::Data)).await.unwrap();
        assert!(
            timeout(Duration::from_millis(150), b_rx.recv())
                .await
                .is_err()
        );
        a.send_msg(packet(PacketType::RpcReq)).await.unwrap();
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
    async fn negotiated_v1_ready_ack_gates_data_until_confirmed_then_allows_it() {
        let (base_client, client_key) = ctx(7);
        let (base_server, server_key) = ctx(9);
        let mut client_ctx = (*base_client).clone();
        client_ctx.advertise_v1 = true;
        client_ctx.require_v1 = true;
        client_ctx.flags.p2p_only = true;
        client_ctx.expected.write().insert(2, server_key);
        let mut server_ctx = (*base_server).clone();
        server_ctx.advertise_v1 = true;
        server_ctx.require_v1 = true;
        server_ctx.flags.p2p_only = true;
        server_ctx.expected.write().insert(1, client_key);
        let client_ctx = Arc::new(client_ctx);
        let server_ctx = Arc::new(server_ctx);
        let (client, server) = noise_pair(
            client_ctx.clone(),
            server_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        assert!(client.strict_experiment_v1() && server.strict_experiment_v1());

        // Before the recv loops run, neither end has completed the Ready/Ack
        // exchange: business data must be denied deterministically.
        assert!(!client.strict_data_v1_ready());
        assert!(!server.strict_data_v1_ready());

        let (a_tx, mut a_rx) = create_packet_recv_chan();
        let (b_tx, mut b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, server_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(server).await.unwrap();

        // The buffered Ready/Ack is processed by the recv loops; both ends
        // must reach the DataV1Ready phase.
        assert!(
            wait_strict_ready(&a).await,
            "client did not reach DataV1Ready"
        );
        assert!(
            wait_strict_ready(&b).await,
            "server did not reach DataV1Ready"
        );

        // Data is allowed on the checked send path in both directions and
        // arrives authenticated with the v1 AAD.
        a.send_msg_on_expected_noise_conn(packet(PacketType::Data), &[server_key])
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), b_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"test-payload"
        );
        let mut reverse = ZCPacket::new_with_payload(b"test-payload");
        reverse.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
        b.send_msg_on_expected_noise_conn(reverse, &[client_key])
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), a_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .payload(),
            b"test-payload"
        );

        // Control traffic continues to work alongside v1 data.
        a.send_msg(packet(PacketType::RpcReq)).await.unwrap();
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
    async fn negotiated_v1_server_stays_denied_without_processed_ack() {
        let (base_client, client_key) = ctx(7);
        let (base_server, server_key) = ctx(9);
        let mut client_ctx = (*base_client).clone();
        client_ctx.advertise_v1 = true;
        client_ctx.require_v1 = true;
        client_ctx.flags.p2p_only = true;
        client_ctx.expected.write().insert(2, server_key);
        let mut server_ctx = (*base_server).clone();
        server_ctx.advertise_v1 = true;
        server_ctx.require_v1 = true;
        server_ctx.flags.p2p_only = true;
        server_ctx.expected.write().insert(1, client_key);
        let client_ctx = Arc::new(client_ctx);
        let server_ctx = Arc::new(server_ctx);
        let (client, server) = noise_pair(
            client_ctx.clone(),
            server_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;

        let mut server = server;
        let admission: crate::peers::context::ArcPeerContext = server_ctx;
        server.commit_session(&admission).unwrap();
        // Only the client's recv loop runs: it processes the buffered Ready
        // and answers with Ack, but the server never processes that Ack, so
        // the server side must stay in the data-denied phase.
        let (a_tx, _a_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        a.add_peer_conn(client).await.unwrap();
        assert!(
            wait_strict_ready(&a).await,
            "client did not reach DataV1Ready"
        );
        assert!(!server.strict_data_v1_ready());
    }

    async fn wait_strict_ready(peer: &Peer) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if peer.any_conn_strict_data_v1_ready() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        peer.any_conn_strict_data_v1_ready()
    }

    // Drops the strict Ready/Ack wire messages leaving one end, so the
    // exchange stalls exactly as it would if the single Ready or Ack were
    // lost on the wire.
    use crate::tunnel::{SinkItem, filter::TunnelFilter};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct DropStrictWire(Arc<AtomicUsize>);
    impl TunnelFilter for DropStrictWire {
        type FilterOutput = ();
        fn before_send(&self, packet: SinkItem) -> Option<SinkItem> {
            let is_strict_wire = packet.peer_manager_header().is_some_and(|h| {
                h.packet_type == PacketType::StrictReady as u8
                    || h.packet_type == PacketType::StrictReadyAck as u8
            });
            if is_strict_wire {
                self.0.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            Some(packet)
        }
        fn filter_output(&self) {}
    }

    async fn strict_v1_contexts() -> (Arc<SecureTestContext>, Arc<SecureTestContext>) {
        let (base_client, client_key) = ctx(7);
        let (base_server, server_key) = ctx(9);
        let mut client_ctx = (*base_client).clone();
        client_ctx.advertise_v1 = true;
        client_ctx.require_v1 = true;
        client_ctx.flags.p2p_only = true;
        client_ctx.expected.write().insert(2, server_key);
        let mut server_ctx = (*base_server).clone();
        server_ctx.advertise_v1 = true;
        server_ctx.require_v1 = true;
        server_ctx.flags.p2p_only = true;
        server_ctx.expected.write().insert(1, client_key);
        (Arc::new(client_ctx), Arc::new(server_ctx))
    }

    // Exercise the actual handshake callers with a failure isolated to one
    // connection; successful Noise negotiation must not mask Ready init failure.
    #[tokio::test]
    async fn strict_ready_binding_failure_rejects_responder_before_registration() {
        let (client_ctx, server_ctx) = strict_v1_contexts().await;
        let (a, b) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx, a, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(2, server_ctx, b, Arc::new(PeerSessionStore::new()));
        server.fail_strict_ready_binding_for_test();
        let close = server.get_close_notifier();
        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        // Noise's initiator can finish before the responder rejects Msg3.
        assert!(client_result.is_ok());
        assert!(server_result.is_err());
        assert!(!server.strict_data_v1_ready());
        drop(server);
        assert!(close.is_closed());
    }

    #[tokio::test]
    async fn strict_ready_binding_failure_rejects_initiator_before_registration() {
        let (client_ctx, server_ctx) = strict_v1_contexts().await;
        let (a, b) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx, a, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(2, server_ctx, b, Arc::new(PeerSessionStore::new()));
        client.fail_strict_ready_binding_for_test();
        let close = client.get_close_notifier();
        let (client_result, _server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        assert!(client_result.is_err());
        assert!(!client.strict_data_v1_ready());
        drop(client);
        assert!(close.is_closed());
    }

    // Both ends must drop a connection whose Ready/Ack exchange did not
    // complete: the exchange is sent once, and without a deadline a lost
    // packet would leave a connection that answers ping but never carries
    // data, with nothing to trigger a redial.
    #[tokio::test]
    async fn lost_ready_closes_the_connection_on_both_ends() {
        use crate::tunnel::{Tunnel, filter::TunnelWithFilter};
        let (client_ctx, server_ctx) = strict_v1_contexts().await;

        let (a, b) = create_ring_tunnel_pair();
        let dropped = Arc::new(AtomicUsize::new(0));
        let server_tunnel: Box<dyn Tunnel> =
            Box::new(TunnelWithFilter::new(b, DropStrictWire(dropped.clone())));
        let mut client = PeerConn::new(1, client_ctx.clone(), a, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(
            2,
            server_ctx.clone(),
            server_tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        client.set_strict_ready_timeout_for_test(Duration::from_millis(150));
        server.set_strict_ready_timeout_for_test(Duration::from_millis(150));
        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        client_result.unwrap();
        server_result.unwrap();

        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, _b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, server_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(server).await.unwrap();
        assert!(a.has_live_conns() && b.has_live_conns());

        tokio::time::sleep(Duration::from_millis(400)).await;

        // The Ready is sent exactly once and never retried.
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(!a.any_conn_strict_data_v1_ready());
        assert!(!b.any_conn_strict_data_v1_ready());
        assert!(
            !a.has_live_conns(),
            "the client must close a connection whose Ready never arrived"
        );
        assert!(
            !b.has_live_conns(),
            "the server must close a connection whose Ack never arrived"
        );
    }

    #[tokio::test]
    async fn lost_ack_closes_the_unconfirmed_end() {
        use crate::tunnel::{Tunnel, filter::TunnelWithFilter};
        let (client_ctx, server_ctx) = strict_v1_contexts().await;

        let (a, b) = create_ring_tunnel_pair();
        let dropped = Arc::new(AtomicUsize::new(0));
        let client_tunnel: Box<dyn Tunnel> =
            Box::new(TunnelWithFilter::new(a, DropStrictWire(dropped.clone())));
        let mut client = PeerConn::new(
            1,
            client_ctx.clone(),
            client_tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        let mut server = PeerConn::new(2, server_ctx.clone(), b, Arc::new(PeerSessionStore::new()));
        client.set_strict_ready_timeout_for_test(Duration::from_millis(150));
        server.set_strict_ready_timeout_for_test(Duration::from_millis(150));
        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        client_result.unwrap();
        server_result.unwrap();

        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, _b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, server_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(server).await.unwrap();

        tokio::time::sleep(Duration::from_millis(400)).await;

        // The server never saw the Ack, so it is the end that has to drop the
        // connection. The client did verify the Ready and answer; the ring
        // tunnel then takes its own end down with the server's, which is why
        // the client side is not asserted here.
        assert_eq!(dropped.load(Ordering::SeqCst), 1, "the Ack is sent once");
        assert!(!b.any_conn_strict_data_v1_ready());
        assert!(
            !b.has_live_conns(),
            "the server must close a connection it never saw confirmed"
        );
    }

    #[tokio::test]
    async fn completed_ready_ack_keeps_the_connection_past_the_deadline() {
        let (client_ctx, server_ctx) = strict_v1_contexts().await;
        let (a, b) = create_ring_tunnel_pair();
        let mut client = PeerConn::new(1, client_ctx.clone(), a, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(2, server_ctx.clone(), b, Arc::new(PeerSessionStore::new()));
        client.set_strict_ready_timeout_for_test(Duration::from_millis(150));
        server.set_strict_ready_timeout_for_test(Duration::from_millis(150));
        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        client_result.unwrap();
        server_result.unwrap();

        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, _b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, server_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(server).await.unwrap();
        assert!(wait_strict_ready(&a).await);
        assert!(wait_strict_ready(&b).await);

        // Well past the deadline: a confirmed connection must not be touched.
        tokio::time::sleep(Duration::from_millis(400)).await;

        assert!(a.has_live_conns() && b.has_live_conns());
        assert!(a.any_conn_strict_data_v1_ready() && b.any_conn_strict_data_v1_ready());
    }

    #[tokio::test]
    async fn negotiated_v1_tampered_ready_keeps_data_denied() {
        use crate::tunnel::{
            SinkItem,
            filter::{TunnelFilter, TunnelWithFilter},
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        struct TamperReady(Arc<AtomicBool>);
        impl TunnelFilter for TamperReady {
            type FilterOutput = ();
            fn before_send(&self, mut packet: SinkItem) -> Option<SinkItem> {
                if packet
                    .peer_manager_header()
                    .is_some_and(|h| h.packet_type == PacketType::StrictReady as u8)
                {
                    let payload = packet.mut_payload();
                    if let Some(last) = payload.last_mut() {
                        *last ^= 1;
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                Some(packet)
            }
            fn filter_output(&self) {}
        }
        let (base_client, _) = ctx(7);
        let (base_server, server_key) = ctx(9);
        let mut client_ctx = (*base_client).clone();
        client_ctx.advertise_v1 = true;
        client_ctx.require_v1 = true;
        client_ctx.flags.p2p_only = true;
        client_ctx.expected.write().insert(2, server_key);
        let mut server_ctx = (*base_server).clone();
        server_ctx.advertise_v1 = true;
        server_ctx.require_v1 = true;
        let client_ctx = Arc::new(client_ctx);
        let server_ctx = Arc::new(server_ctx);
        let (a, b) = create_ring_tunnel_pair();
        let tampered = Arc::new(AtomicBool::new(false));
        let server_tunnel = Box::new(TunnelWithFilter::new(b, TamperReady(tampered.clone())));
        let mut client = PeerConn::new(1, client_ctx.clone(), a, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(
            2,
            server_ctx.clone(),
            server_tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        let (client_result, server_result) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        client_result.unwrap();
        server_result.unwrap();
        assert!(client.strict_experiment_v1() && server.strict_experiment_v1());

        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, _b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, server_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(server).await.unwrap();
        // Give the loops time to process (and reject) the tampered Ready.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(tampered.load(Ordering::SeqCst), "ready was not tampered");
        assert!(
            !a.any_conn_strict_data_v1_ready(),
            "client must reject the tampered ready"
        );
        assert!(!b.any_conn_strict_data_v1_ready());
    }

    #[tokio::test]
    async fn experimental_strict_version_offer_tamper_breaks_noise_transcript() {
        use crate::tunnel::{
            SinkItem,
            filter::{TunnelFilter, TunnelWithFilter},
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        struct TamperOffer(Arc<AtomicBool>);
        impl TunnelFilter for TamperOffer {
            type FilterOutput = ();
            fn before_send(&self, mut packet: SinkItem) -> Option<SinkItem> {
                if packet
                    .peer_manager_header()
                    .is_some_and(|h| h.packet_type == PacketType::NoiseHandshakeMsg1 as u8)
                {
                    let payload = packet.mut_payload();
                    if payload.ends_with(&[0x80, 0xb8, 0x17, 1]) {
                        let last = payload.len() - 1;
                        payload[last] = 2;
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                Some(packet)
            }
            fn filter_output(&self) {}
        }
        let (c, _) = ctx(7);
        let (s, _) = ctx(9);
        let mut c = (*c).clone();
        let mut s = (*s).clone();
        c.advertise_v1 = true;
        s.advertise_v1 = true;
        let (a, b) = create_ring_tunnel_pair();
        let changed = Arc::new(AtomicBool::new(false));
        let tampered = Box::new(TunnelWithFilter::new(a, TamperOffer(changed.clone())));
        let mut client = PeerConn::new(1, Arc::new(c), tampered, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(2, Arc::new(s), b, Arc::new(PeerSessionStore::new()));
        let (client_result, server_result) = tokio::join!(
            timeout(Duration::from_secs(7), client.do_handshake_as_client()),
            timeout(
                Duration::from_secs(7),
                server.do_handshake_as_server_ext(|_, _| Ok(()))
            ),
        );
        assert!(changed.load(Ordering::SeqCst), "offer was not tampered");
        assert!(
            matches!(client_result, Ok(Err(_))),
            "client must reject tampered transcript"
        );
        assert!(
            !matches!(server_result, Ok(Ok(()))),
            "server must not accept tampered transcript"
        );
    }

    #[tokio::test]
    async fn experimental_strict_version_selection_tamper_breaks_noise_authentication() {
        use crate::tunnel::{
            SinkItem,
            filter::{TunnelFilter, TunnelWithFilter},
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        struct TamperSelection(Arc<AtomicBool>);
        impl TunnelFilter for TamperSelection {
            type FilterOutput = ();
            fn before_send(&self, mut packet: SinkItem) -> Option<SinkItem> {
                if packet
                    .peer_manager_header()
                    .is_some_and(|h| h.packet_type == PacketType::NoiseHandshakeMsg2 as u8)
                {
                    let payload = packet.mut_payload();
                    if let Some(last) = payload.last_mut() {
                        *last ^= 1;
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                Some(packet)
            }
            fn filter_output(&self) {}
        }
        let (c, _) = ctx(7);
        let (s, _) = ctx(9);
        let mut c = (*c).clone();
        let mut s = (*s).clone();
        c.advertise_v1 = true;
        s.advertise_v1 = true;
        let (a, b) = create_ring_tunnel_pair();
        let changed = Arc::new(AtomicBool::new(false));
        let tampered = Box::new(TunnelWithFilter::new(b, TamperSelection(changed.clone())));
        let mut client = PeerConn::new(1, Arc::new(c), a, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(2, Arc::new(s), tampered, Arc::new(PeerSessionStore::new()));
        let (client_result, server_result) = tokio::join!(
            timeout(Duration::from_secs(7), client.do_handshake_as_client()),
            timeout(
                Duration::from_secs(7),
                server.do_handshake_as_server_ext(|_, _| Ok(()))
            ),
        );
        assert!(
            changed.load(Ordering::SeqCst),
            "selection ciphertext was not tampered"
        );
        assert!(
            matches!(client_result, Ok(Err(_))),
            "client must reject tampered response"
        );
        assert!(
            !matches!(server_result, Ok(Ok(()))),
            "server must not complete handshake"
        );
    }

    #[tokio::test]
    async fn experimental_tampered_confirmation_exposes_missing_ready_ack() {
        use crate::tunnel::{
            SinkItem,
            filter::{TunnelFilter, TunnelWithFilter},
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        struct TamperAck(Arc<AtomicBool>);
        impl TunnelFilter for TamperAck {
            type FilterOutput = ();
            fn before_send(&self, mut packet: SinkItem) -> Option<SinkItem> {
                if packet
                    .peer_manager_header()
                    .is_some_and(|h| h.packet_type == PacketType::NoiseHandshakeMsg3 as u8)
                {
                    let payload = packet.mut_payload();
                    if let Some(last) = payload.last_mut() {
                        *last ^= 1;
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                Some(packet)
            }
            fn filter_output(&self) {}
        }
        let (c, _) = ctx(7);
        let (s, _) = ctx(9);
        let mut c = (*c).clone();
        let mut s = (*s).clone();
        c.advertise_v1 = true;
        s.advertise_v1 = true;
        let (a, b) = create_ring_tunnel_pair();
        let changed = Arc::new(AtomicBool::new(false));
        let tampered = Box::new(TunnelWithFilter::new(a, TamperAck(changed.clone())));
        let mut client = PeerConn::new(1, Arc::new(c), tampered, Arc::new(PeerSessionStore::new()));
        let mut server = PeerConn::new(2, Arc::new(s), b, Arc::new(PeerSessionStore::new()));
        let (client_result, server_result) = tokio::join!(
            timeout(Duration::from_secs(7), client.do_handshake_as_client()),
            timeout(
                Duration::from_secs(7),
                server.do_handshake_as_server_ext(|_, _| Ok(()))
            ),
        );
        assert!(
            changed.load(Ordering::SeqCst),
            "confirmation ciphertext was not tampered"
        );
        assert!(
            matches!(client_result, Ok(Ok(()))),
            "the legacy client currently does not await a ready ACK"
        );
        assert!(
            matches!(server_result, Ok(Err(_))),
            "server must reject tampered confirmation"
        );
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
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct NeverRelay(AtomicUsize);
        #[async_trait::async_trait]
        impl RelayRouteTransport for NeverRelay {
            async fn get_route_peer_identity(
                &self,
                _: u32,
            ) -> Option<crate::peers::route::RoutePeerIdentity> {
                None
            }
            async fn send_msg_to_next_hop(
                &self,
                _: ZCPacket,
                _: u32,
                _: NextHopPolicy,
                _: Option<&crate::peers::relay_peer_map::RelayPeerAuthorization<'_>>,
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
                false,
                to(2, PacketType::Data),
                2,
                true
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
            false,
            to(2, PacketType::Data),
            2,
            true,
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
                false,
                to(3, PacketType::Data),
                3,
                true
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
            false,
            to(3, PacketType::RpcReq),
            3,
            true,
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
                false,
                to(2, PacketType::Data),
                2,
                true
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
            false,
            to(2, PacketType::Data),
            2,
            false,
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
            fn network_identity(&self) -> NetworkIdentity {
                NetworkIdentity::default()
            }
            fn flags(&self) -> crate::proto::common::Flags {
                let mut flags = crate::proto::common::Flags::default();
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
    async fn invalid_empty_test_cipher_drops_and_sets_error_category() {
        use super::super::peer_conn::{RESEARCH_ENCRYPT_ERROR_KIND, RESEARCH_ENCRYPT_FAILURES};
        use std::sync::atomic::Ordering;
        let (good_client_ctx, _) = ctx(7);
        let (good_server_ctx, _) = ctx(9);
        let mut bad_client = (*good_client_ctx).clone();
        let mut bad_server = (*good_server_ctx).clone();
        bad_client.flags.encryption_algorithm.clear();
        bad_server.flags.encryption_algorithm.clear();
        let client_ctx = Arc::new(bad_client);
        let server_ctx = Arc::new(bad_server);
        let (client, server) = noise_pair(
            client_ctx.clone(),
            server_ctx.clone(),
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        let (a_tx, _a_rx) = create_packet_recv_chan();
        let (b_tx, mut b_rx) = create_packet_recv_chan();
        let a = Peer::new(2, a_tx, client_ctx);
        let b = Peer::new(1, b_tx, server_ctx);
        a.add_peer_conn(client).await.unwrap();
        b.add_peer_conn(server).await.unwrap();
        RESEARCH_ENCRYPT_ERROR_KIND.store(0, Ordering::Relaxed);
        let before = RESEARCH_ENCRYPT_FAILURES.load(Ordering::Relaxed);
        a.send_msg(packet(PacketType::Data)).await.unwrap();
        assert!(
            timeout(Duration::from_millis(250), b_rx.recv())
                .await
                .is_err()
        );
        assert_eq!(
            RESEARCH_ENCRYPT_FAILURES.load(Ordering::Relaxed),
            before + 1
        );
        assert_eq!(
            RESEARCH_ENCRYPT_ERROR_KIND.load(Ordering::Relaxed),
            1,
            "expected invalid algorithm category, no secret or payload is logged"
        );
    }

    #[tokio::test]
    async fn selected_connection_key_is_checked_before_its_send() {
        let (client_ctx, _) = ctx(7);
        let (server_ctx, expected_key) = ctx(9);
        let (other_ctx, other_key) = ctx(11);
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
            client_peer.default_conn.store(
                client_peer
                    .conns
                    .get(&(ids[index]))
                    .map(|c| c.value().clone()),
            );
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
                .send_msg_on_expected_noise_conn(tagged_packet(b"key-checked"), &[expected_key])
                .await
                .unwrap();
            let checked_received = timeout(Duration::from_secs(3), server_rx.recv())
                .await
                .ok()
                .flatten()
                .map(|p| p.payload() == b"key-checked")
                .unwrap_or(false);
            let enc = super::super::peer_conn::RESEARCH_ENCRYPT_FAILURES
                .load(std::sync::atomic::Ordering::Relaxed);
            let dec = super::super::peer_conn::RESEARCH_DECRYPT_FAILURES
                .load(std::sync::atomic::Ordering::Relaxed);
            let inbound = super::super::peer_conn::RESEARCH_INBOUND_PACKETS
                .load(std::sync::atomic::Ordering::Relaxed);
            assert!(
                legacy_received && checked_received,
                "new connection {index}: legacy={legacy_received}, checked={checked_received}, encrypt failures={enc}, decrypt failures={dec}, inbound packets={inbound}"
            );
        }
        assert_eq!(client_peer.conns.len(), 2);
        for (index, id) in ids.iter().enumerate() {
            client_peer
                .default_conn
                .store(client_peer.conns.get(&(*id)).map(|c| c.value().clone()));
            client_peer
                .send_msg_on_expected_noise_conn(packet(PacketType::Data), &[expected_key])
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
        client_peer
            .default_conn
            .store(client_peer.conns.get(&(ids[0])).map(|c| c.value().clone()));
        assert!(
            client_peer
                .send_msg_on_expected_noise_conn(packet(PacketType::Data), &[])
                .await
                .is_err()
        );
        assert!(
            client_peer
                .send_msg_on_expected_noise_conn(packet(PacketType::Data), &[other_key])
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
            client_ctx,
            other_ctx,
            Arc::new(PeerSessionStore::new()),
            Arc::new(PeerSessionStore::new()),
        )
        .await;
        let mut injected_client = injected_client;
        injected_client
            .commit_session(&client_peer.context)
            .unwrap();
        let injected_id = injected_client.get_conn_id();
        other_peer.add_peer_conn(injected_server).await.unwrap();
        client_peer
            .conns
            .insert(injected_id, Arc::new(injected_client));
        client_peer.default_conn.store(
            client_peer
                .conns
                .get(&(injected_id))
                .map(|c| c.value().clone()),
        );
        assert!(
            client_peer
                .send_msg_on_expected_noise_conn(packet(PacketType::Data), &[expected_key])
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(150), other_rx.recv())
                .await
                .is_err()
        );
        client_peer
            .send_msg_on_expected_noise_conn(packet(PacketType::Data), &[other_key])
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
                .send_msg_on_expected_noise_conn(
                    discovery_packet(PacketType::Data),
                    &[expected_key]
                )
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
