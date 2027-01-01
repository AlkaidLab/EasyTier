use arc_swap::ArcSwapOption;
use crossbeam::atomic::AtomicCell;
use futures::{StreamExt, TryFutureExt};
use std::{
    any::Any,
    fmt::Debug,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

use tokio::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use guarden::guard;
use hmac::Mac;
use prost::Message;

use tokio::{sync::broadcast, task::JoinSet};

use tracing::Instrument;
use zerocopy::AsBytes;

use snow::{HandshakeState, params::NoiseParams};

use crate::foundation::time::{Duration, timeout};

use super::{
    peer_conn_ping::PeerConnPinger,
    peer_session::{PeerSession, PeerSessionAction},
    strict_ready_v1::{self, StrictReadyBinding},
};
use crate::tunnel::secure_datagram::{STRICT_DATA_VERSION_LEGACY, STRICT_DATA_VERSION_V1};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, NetworkIdentity, NetworkSecretDigest},
};
use crate::{
    config::PeerId,
    packet::{PacketType, ZCPacket},
    peers::conn::peer_session::{PeerSessionStore, SessionKey, UpsertResponderSessionReturn},
    peers::error::Error,
    proto::{
        common::{SecureModeConfig, TunnelInfo},
        core_peer::peer::{PeerConnInfo, PeerConnStats},
        peer_rpc::{
            HandshakeRequest, PeerConnNoiseMsg1Pb, PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb,
            PeerConnSessionActionPb, PeerIdentityType, SecureAuthLevel,
        },
    },
    tunnel::{
        Tunnel, TunnelError, ZCPacketStream,
        filter::{StatsRecorderTunnelFilter, TunnelFilter, TunnelFilterChain, TunnelWithFilter},
        mpsc::{MpscTunnel, MpscTunnelSender},
        stats::{Throughput, WindowLatency},
    },
};

pub type PeerConnId = uuid::Uuid;

const MAGIC: u32 = 0xd1e1a5e1;
const VERSION: u32 = 1;

/// The proof of client secret.
#[derive(Debug)]
struct SecretProof {
    challenge: Vec<u8>,
    proof: Vec<u8>,
}

/// The result of noise handshake.
#[derive(Debug)]
#[allow(dead_code)]
struct NoiseHandshakeResult {
    peer_id: PeerId,
    session: Arc<PeerSession>,
    local_static_pubkey: Vec<u8>,
    remote_static_pubkey: Vec<u8>,
    // Research handshake capability: v1 selects the strict data path.
    experimental_strict_v1: bool,
    secure_auth_level: SecureAuthLevel,
    peer_identity_type: PeerIdentityType,
    remote_network_name: String,

    // Final Noise handshake hash after all three messages. Binds the strict
    // v1 Ready/Ack exchange to this exact handshake on both endpoints.
    transcript_hash: [u8; 32],

    secret_digest: Vec<u8>,

    // foreign network manager use this to verify peer.
    // the challenge will be sent to authorized peer and compare the proof against it.
    client_secret_proof: Option<SecretProof>,
}

// Research-only identity comparison. Presence of a remote static key must come
// from this particular connection's completed Noise handshake, not a route
// or a peer-wide cache. The caller must obtain the expected key through an
// authenticated enrollment protocol and must send on this same connection.
#[allow(dead_code)]
fn strict_noise_key_matches(expected: &[u8], remote: Option<&[u8]>) -> bool {
    const KEY_SIZE: usize = 32;
    let Some(remote) = remote else { return false };
    expected.len() == KEY_SIZE
        && remote.len() == KEY_SIZE
        && expected.iter().any(|byte| *byte != 0)
        && expected == remote
}

// Temporary experiment diagnostics. No key material or packet content is recorded.
#[cfg(test)]
pub(crate) static RESEARCH_ENCRYPT_FAILURES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static RESEARCH_DECRYPT_FAILURES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static RESEARCH_INBOUND_PACKETS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static RESEARCH_ENCRYPT_ERROR_KIND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

// Research-only: one immutable identity snapshot per authenticated connection.
struct AuthenticatedNeighbor {
    peer_id: PeerId,
    remote_static_key: [u8; 32],
    experimental_strict_v1: bool,
    session: Arc<PeerSession>,
}

#[derive(Clone)]
struct PeerSessionTunnelFilter {
    enabled: bool,
    strict_ingress: bool,
    strict_context: ArcPeerContext,
    my_peer_id: Arc<AtomicCell<PeerId>>,
    peer_id: Arc<AtomicCell<Option<PeerId>>>,
    session: Arc<ArcSwapOption<PeerSession>>,
    authenticated_neighbor: Arc<ArcSwapOption<AuthenticatedNeighbor>>,
    // Shared with the connection's strict Ready/Ack state machine; business
    // data stays denied until this phase reaches DataV1Ready.
    strict_ready_phase: Arc<ArcSwapOption<AtomicCell<u8>>>,
}

impl PeerSessionTunnelFilter {
    fn new_with_peer(my_peer_id: PeerId, enabled: bool, strict_ingress: bool, strict_context: ArcPeerContext) -> Self {
        Self {
            enabled,
            strict_ingress,
            strict_context,
            my_peer_id: Arc::new(AtomicCell::new(my_peer_id)),
            peer_id: Arc::new(AtomicCell::new(None)),
            session: Arc::new(ArcSwapOption::empty()),
            authenticated_neighbor: Arc::new(ArcSwapOption::empty()),
            strict_ready_phase: Arc::new(ArcSwapOption::empty()),
        }
    }

    // Publish the connection peer, public key and session in a single update.
    // Only the Noise handshake completion calls this in the experiment.
    fn publish_authenticated_neighbor(&self, noise: &NoiseHandshakeResult) {
        let Ok(remote_static_key) = <[u8; 32]>::try_from(noise.remote_static_pubkey.as_slice()) else {
            self.authenticated_neighbor.store(None);
            return;
        };
        if noise.peer_id == 0 || remote_static_key.iter().all(|byte| *byte == 0) {
            self.authenticated_neighbor.store(None);
            return;
        }
        self.authenticated_neighbor.store(Some(Arc::new(AuthenticatedNeighbor {
            peer_id: noise.peer_id,
            remote_static_key,
            experimental_strict_v1: noise.experimental_strict_v1,
            session: noise.session.clone(),
        })));
    }

    fn set_my_peer_id(&self, my_peer_id: PeerId) {
        self.my_peer_id.store(my_peer_id);
    }

    fn set_peer_id(&self, peer_id: PeerId) {
        self.peer_id.store(Some(peer_id));
    }

    fn set_session(&self, session: Arc<PeerSession>) {
        self.session.store(Some(session));
    }

    fn publish_strict_ready_phase(&self, phase: Arc<AtomicCell<u8>>) {
        self.strict_ready_phase.store(Some(phase));
    }

    fn should_skip_encrypt(&self, hdr: &crate::packet::PeerManagerHeader) -> bool {
        if hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg2 as u8
            || hdr.packet_type == PacketType::NoiseHandshakeMsg3 as u8
            || hdr.packet_type == PacketType::RelayHandshake as u8
            || hdr.packet_type == PacketType::RelayHandshakeAck as u8
        {
            return true;
        }
        // On a strict v1 session ping and pong are authenticated data-path
        // packets; only legacy connections keep the plaintext ping behavior.
        let session_is_v1 = self
            .session
            .load()
            .as_deref()
            .is_some_and(|s| s.data_version() == STRICT_DATA_VERSION_V1);
        if session_is_v1 {
            return false;
        }
        hdr.packet_type == PacketType::Ping as u8 || hdr.packet_type == PacketType::Pong as u8
    }
}

impl TunnelFilter for PeerSessionTunnelFilter {
    type FilterOutput = ();

    fn before_send(&self, mut data: crate::tunnel::SinkItem) -> Option<crate::tunnel::SinkItem> {
        if !self.enabled {
            return Some(data);
        }

        let Some(hdr) = data.peer_manager_header() else {
            return Some(data);
        };

        if self.should_skip_encrypt(hdr) {
            return Some(data);
        }

        let Some(peer_id) = self.peer_id.load() else {
            return Some(data);
        };

        let my_peer_id = self.my_peer_id.load();
        if my_peer_id != hdr.from_peer_id.get() || hdr.to_peer_id.get() != peer_id {
            return Some(data);
        }

        let session_guard = self.session.load();
        let Some(session) = session_guard.as_deref() else {
            return Some(data);
        };
        if let Err(e) = session.encrypt_payload(my_peer_id, peer_id, &mut data) {
            #[cfg(test)]
            RESEARCH_ENCRYPT_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            #[cfg(test)]
            RESEARCH_ENCRYPT_ERROR_KIND.store(
                if e.to_string().starts_with("invalid encryption algorithm:") { 1 }
                else if e.to_string().starts_with("encryption algorithm is unavailable") { 2 }
                else if e.to_string() == "session invalidated" { 3 }
                else { 4 },
                std::sync::atomic::Ordering::Relaxed,
            );
            tracing::warn!(
                ?my_peer_id,
                ?peer_id,
                ?e,
                "PeerSessionTunnelFilter: encrypt failed, dropping packet"
            );
            return None;
        }

        Some(data)
    }

    fn after_received(&self, data: crate::tunnel::StreamItem) -> Option<crate::tunnel::StreamItem> {
        // An allowed strict data packet must match one connection snapshot.
        // Control exceptions are unchanged and are NOT a no-relay guarantee.
        let strict_neighbor = if self.strict_ingress {
            if let Ok(packet) = &data {
                let hdr = packet.peer_manager_header()?;
                let strict_v1_endpoint = self.strict_context.strict_experiment_advertise_v1()
                    || self.strict_context.strict_experiment_require_v1();
                if !crate::peers::peer_manager::strict_p2p_control_packet_for_mode(
                    packet,
                    strict_v1_endpoint,
                ) {
                    if !self.enabled || hdr.packet_type == PacketType::ForeignNetworkPacket as u8
                        || hdr.to_peer_id.get() != self.my_peer_id.load()
                        || hdr.from_peer_id.get() == 0 || !hdr.is_encrypted()
                    { return None; }
                    let neighbor = self.authenticated_neighbor.load_full()?;
                    if hdr.from_peer_id.get() != neighbor.peer_id { return None; }
                    // The Ready/Ack wire messages are connection-local control:
                    // they are encrypted, addressed to this peer, and bound to
                    // this connection's Noise handshake; their full
                    // cryptographic verification happens in the recv-loop
                    // state machine, so the expected-key policy (which gates
                    // business data) is not consulted here.
                    let is_ready_wire = hdr.packet_type == PacketType::StrictReady as u8
                        || hdr.packet_type == PacketType::StrictReadyAck as u8;
                    if !is_ready_wire {
                        let authorized = self.strict_context.strict_experiment_peer_keys(neighbor.peer_id);
                        if !authorized.contains(&neighbor.remote_static_key)
                            || (self.strict_context.strict_experiment_require_v1() && !neighbor.experimental_strict_v1)
                            || !neighbor.session.is_valid()
                        { return None; }
                        if neighbor.session.data_version() == STRICT_DATA_VERSION_V1 {
                            // v1 business data additionally requires the
                            // completed Ready/Ack phase on this connection.
                            let ready = self
                                .strict_ready_phase
                                .load()
                                .as_deref()
                                .is_some_and(|phase| phase.load() == strict_ready_v1::STRICT_PHASE_DATA_V1_READY);
                            if !ready { return None; }
                        } else if self.strict_context.strict_experiment_require_v1() {
                            // Legacy-format data on a require-v1 policy stays denied.
                            return None;
                        }
                    }
                    Some(neighbor)
                } else { None }
            } else { None }
        } else { None };
        if !self.enabled {
            return Some(data);
        }

        let mut data = match data {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };

        let Some(hdr) = data.peer_manager_header() else {
            return Some(Ok(data));
        };

        if self.should_skip_encrypt(hdr) {
            return Some(Ok(data));
        }

        let from_peer_id = hdr.from_peer_id.get();
        if from_peer_id == 0 {
            return Some(Ok(data));
        }

        let peer_id = match strict_neighbor.as_ref() {
            Some(neighbor) => neighbor.peer_id,
            None => match self.peer_id.load() {
                Some(peer_id) => peer_id,
                None => return Some(Ok(data)),
            },
        };

        if from_peer_id != peer_id {
            return Some(Ok(data));
        }

        let session_guard = self.session.load();
        let session = match strict_neighbor.as_ref() {
            Some(neighbor) => neighbor.session.as_ref(),
            None => match session_guard.as_deref() {
                Some(session) => session,
                None => return Some(Ok(data)),
            },
        };

        let my_peer_id = self.my_peer_id.load();
        if hdr.to_peer_id.get() != my_peer_id {
            return Some(Ok(data));
        }

        if let Err(e) = session.decrypt_payload(from_peer_id, my_peer_id, &mut data) {
            #[cfg(test)]
            RESEARCH_DECRYPT_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if !session.is_valid() {
                // Session auto-invalidated after too many consecutive failures.
                // Close the connection to trigger reconnection with a fresh handshake.
                tracing::error!(?e, "session invalidated, closing connection");
                return Some(Err(TunnelError::InternalError(
                    "session invalidated due to consecutive decrypt failures".to_string(),
                )));
            }
            // Transient failure, drop this packet but keep the connection alive.
            return None;
        }

        Some(Ok(data))
    }

    fn filter_output(&self) {}
}

pub struct PeerConnCloseNotify {
    conn_id: PeerConnId,
    sender: Arc<std::sync::Mutex<Option<broadcast::Sender<()>>>>,
}

impl PeerConnCloseNotify {
    fn new(conn_id: PeerConnId) -> Self {
        let (sender, _) = broadcast::channel(1);
        Self {
            conn_id,
            sender: Arc::new(std::sync::Mutex::new(Some(sender))),
        }
    }

    fn notify_close(&self) {
        self.sender.lock().unwrap().take();
    }

    pub async fn get_waiter(&self) -> Option<broadcast::Receiver<()>> {
        if let Some(sender) = self.sender.lock().unwrap().as_mut() {
            let receiver = sender.subscribe();
            return Some(receiver);
        }
        None
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub fn is_closed(&self) -> bool {
        self.sender.lock().unwrap().is_none()
    }
}

// A reset or an EOF before the handshake response is the peer closing on us,
// the same condition as a clean close.
fn
handshake_closed(error: &TunnelError) -> bool {
    matches!(error, TunnelError::IOError(io) if matches!(io.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::BrokenPipe))
}

pub struct PeerConn {
    conn_id: PeerConnId,

    my_peer_id: PeerId,
    peer_id_hint: Option<PeerId>,
    context: ArcPeerContext,

    secure_mode_cfg: Option<SecureModeConfig>,
    session_filter: PeerSessionTunnelFilter,
    noise_handshake_result: Option<NoiseHandshakeResult>,
    // Strict-data v1 Ready/Ack state machine, present only on connections
    // that negotiated strict data v1 in their Noise handshake.
    strict_ready_state: Arc<ArcSwapOption<strict_ready_v1::StrictReadyV1State>>,
    strict_ready_timeout: Duration,
    #[cfg(test)]
    fail_ready_binding_for_test: bool,

    #[allow(dead_code)]
    tunnel: Arc<Mutex<Box<dyn Any + Send + 'static>>>,
    sink: MpscTunnelSender,
    recv: Mutex<Option<Pin<Box<dyn ZCPacketStream>>>>,
    tunnel_info: Option<TunnelInfo>,

    tasks: JoinSet<Result<(), TunnelError>>,

    info: Option<HandshakeRequest>,
    is_client: Option<bool>,

    // remote or local
    is_hole_punched: bool,

    close_event_notifier: Arc<PeerConnCloseNotify>,

    ctrl_resp_sender: broadcast::Sender<ZCPacket>,

    latency_stats: Arc<WindowLatency>,
    throughput: Arc<Throughput>,
    loss_rate_stats: Arc<AtomicU32>,
    ping_requested: Arc<AtomicBool>,

    peer_session_store: Arc<PeerSessionStore>,
    my_encrypt_algo: String,
}

impl Debug for PeerConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConn")
            .field("conn_id", &self.conn_id)
            .field("my_peer_id", &self.my_peer_id)
            .field("info", &self.info)
            .finish()
    }
}

impl PeerConn {
    pub(crate) fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Self {
        Self::new_with_peer_id_hint(my_peer_id, context, tunnel, None, peer_session_store)
    }

    pub(crate) fn new_with_peer_id_hint(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        tunnel: Box<dyn Tunnel>,
        peer_id_hint: Option<PeerId>,
        peer_session_store: Arc<PeerSessionStore>,
    ) -> Self {
        let flags = context.flags();
        let tunnel_info = tunnel.info();
        let (ctrl_sender, _ctrl_receiver) = broadcast::channel(8);

        let secure_mode_cfg = context.secure_mode();
        let session_filter = PeerSessionTunnelFilter::new_with_peer(
            my_peer_id,
            secure_mode_cfg
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false),
            context.p2p_only(),
            context.clone(),
        );

        let peer_conn_tunnel_filter = StatsRecorderTunnelFilter::new();
        let throughput = peer_conn_tunnel_filter.filter_output();
        let filter_chain = TunnelFilterChain::new(session_filter.clone(), peer_conn_tunnel_filter);
        let peer_conn_tunnel = TunnelWithFilter::new(tunnel, filter_chain);
        let mut mpsc_tunnel = MpscTunnel::new(peer_conn_tunnel, Some(Duration::from_secs(7)));

        let (recv, sink) = (mpsc_tunnel.get_stream(), mpsc_tunnel.get_sink());

        let conn_id = PeerConnId::new_v4();
        let my_encrypt_algo = flags.encryption_algorithm;

        PeerConn {
            conn_id,

            my_peer_id,
            peer_id_hint,
            context,

            secure_mode_cfg,
            session_filter,
            noise_handshake_result: None,
            strict_ready_state: Arc::new(ArcSwapOption::empty()),
            strict_ready_timeout: Self::STRICT_READY_TIMEOUT,
            #[cfg(test)]
            fail_ready_binding_for_test: false,

            tunnel: Arc::new(Mutex::new(
                Box::new(guard!([mut mpsc_tunnel] mpsc_tunnel.close()))
                    as Box<dyn Any + Send + 'static>,
            )),
            sink,
            recv: Mutex::new(Some(recv)),
            tunnel_info,

            tasks: JoinSet::new(),

            info: None,
            is_client: None,

            is_hole_punched: true,

            close_event_notifier: Arc::new(PeerConnCloseNotify::new(conn_id)),

            ctrl_resp_sender: ctrl_sender,

            latency_stats: Arc::new(WindowLatency::new(15)),
            throughput,
            loss_rate_stats: Arc::new(AtomicU32::new(0)),
            ping_requested: Arc::new(AtomicBool::new(false)),

            peer_session_store,
            my_encrypt_algo,
        }
    }

    fn get_peer_session_store(&self) -> &Arc<PeerSessionStore> {
        &self.peer_session_store
    }

    pub fn is_secure_mode_enabled(&self) -> bool {
        self.secure_mode_cfg
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
    }

    // pri, pub
    fn get_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let cfg = self
            .secure_mode_cfg
            .as_ref()
            .ok_or_else(|| Error::WaitRespError("secure mode config not set".to_owned()))?;
        Ok((
            cfg.private_key()?.as_bytes().to_vec(),
            cfg.public_key()?.as_bytes().to_vec(),
        ))
    }

    pub fn get_conn_id(&self) -> PeerConnId {
        self.conn_id
    }

    pub fn set_is_hole_punched(&mut self, is_hole_punched: bool) {
        self.is_hole_punched = is_hole_punched;
    }

    pub fn is_hole_punched(&self) -> bool {
        self.is_hole_punched
    }

    pub fn is_closed(&self) -> bool {
        self.close_event_notifier.is_closed()
    }

    async fn wait_handshake(&self, need_retry: &mut bool) -> Result<HandshakeRequest, Error> {
        *need_retry = false;

        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();
        let rsp = match recv.next().await {
            Some(Ok(rsp)) => rsp,
            Some(Err(e)) => {
                return Err(if handshake_closed(&e) {
                    Error::HandshakeClosed
                } else {
                    Error::WaitRespError(format!(
                        "conn recv error during wait handshake response, err: {:?}",
                        e
                    ))
                });
            }
            None => {
                return Err(Error::HandshakeClosed);
            }
        };

        *need_retry = true;
        let rsp_len = rsp.buf_len() as u64;

        let Some(peer_mgr_hdr) = rsp.peer_manager_header() else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet: {:?}, cannot decode peer manager hdr",
                rsp
            )));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}, packet: {:?}",
                peer_mgr_hdr.packet_type, rsp
            )));
        }

        let rsp = HandshakeRequest::decode(rsp.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        self.record_control_rx(&rsp.network_name, rsp_len);

        Ok(rsp)
    }

    async fn wait_handshake_loop(&self) -> Result<HandshakeRequest, Error> {
        timeout(Duration::from_secs(5), async move {
            loop {
                let mut need_retry = true;
                match self.wait_handshake(&mut need_retry).await {
                    Ok(rsp) => return Ok(rsp),
                    Err(e) => {
                        tracing::warn!("wait handshake error: {:?}", e);
                        if !need_retry {
                            return Err(e);
                        }
                    }
                }
            }
        })
        .map_err(|error| {
            tracing::debug!(?error, "handshake wait timed out");
            Error::HandshakeTimeout
        })
        .await?
    }

    async fn send_handshake(
        &self,
        send_secret_digest: bool,
        metric_network_name: &str,
    ) -> Result<(), Error> {
        let network = self.context.network_identity();
        let mut req = HandshakeRequest {
            magic: MAGIC,
            my_peer_id: self.my_peer_id,
            version: VERSION,
            features: Vec::new(),
            network_name: network.network_name.clone(),
            ..Default::default()
        };

        // only send network secret digest if the network is the same
        if send_secret_digest {
            req.network_secret_digest
                .extend_from_slice(&network.secret_digest().unwrap_or_default());
        } else {
            // fill zero
            req.network_secret_digest
                .extend_from_slice(&[0u8; std::mem::size_of::<NetworkSecretDigest>()]);
        }

        let hs_req = req.encode_to_vec();
        let mut zc_packet = ZCPacket::new_with_payload(hs_req.as_bytes());
        zc_packet.fill_peer_manager_hdr(
            self.my_peer_id,
            PeerId::default(),
            PacketType::HandShake as u8,
        );
        let pkt_len = zc_packet.buf_len() as u64;

        self.sink.send(zc_packet).await.map_err(|e| {
            tracing::warn!("send handshake request error: {:?}", e);
            Error::WaitRespError("send handshake request error".to_owned())
        })?;
        self.record_control_tx(metric_network_name, pkt_len);

        // yield to send the response packet
        tokio::task::yield_now().await;

        Ok(())
    }

    fn decode_handshake_packet(pkt: &ZCPacket) -> Result<HandshakeRequest, Error> {
        let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "unexpected packet: cannot decode peer manager hdr".to_owned(),
            ));
        };

        if peer_mgr_hdr.packet_type != PacketType::HandShake as u8 {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type: {:?}",
                peer_mgr_hdr.packet_type
            )));
        }

        let rsp = HandshakeRequest::decode(pkt.payload()).map_err(|e| {
            Error::WaitRespError(format!("decode handshake response error: {:?}", e))
        })?;

        if rsp.network_secret_digest.len() != std::mem::size_of::<NetworkSecretDigest>() {
            return Err(Error::WaitRespError(
                "invalid network secret digest".to_owned(),
            ));
        }

        Ok(rsp)
    }

    async fn recv_next_peer_manager_packet(
        &self,
        expected_pkt_type: Option<PacketType>,
    ) -> Result<ZCPacket, Error> {
        let mut locked = self.recv.lock().await;
        let recv = locked.as_mut().unwrap();

        loop {
            let Some(ret) = recv.next().await else {
                return Err(Error::HandshakeClosed);
            };
            let pkt = match ret {
                Ok(v) => v,
                Err(e) => {
                    return Err(if handshake_closed(&e) {
                        Error::HandshakeClosed
                    } else {
                        Error::WaitRespError(format!(
                            "conn recv error during wait handshake response, err: {:?}",
                            e
                        ))
                    });
                }
            };

            let Some(peer_mgr_hdr) = pkt.peer_manager_header() else {
                continue;
            };

            if expected_pkt_type.is_none()
                || peer_mgr_hdr.packet_type == *expected_pkt_type.as_ref().unwrap() as u8
            {
                return Ok(pkt);
            }
        }
    }

    fn decode_b64_32(input: &str) -> Result<Vec<u8>, Error> {
        let decoded = BASE64_STANDARD
            .decode(input)
            .map_err(|e| Error::WaitRespError(format!("base64 decode failed: {e:?}")))?;
        if decoded.len() != 32 {
            return Err(Error::WaitRespError(format!(
                "invalid key length: {}",
                decoded.len()
            )));
        }
        Ok(decoded)
    }

    fn get_pinned_remote_static_pubkey_b64(&self) -> Option<String> {
        self.context
            .pinned_remote_static_pubkey(self.tunnel_info.as_ref())
    }

    async fn send_noise_msg<Msg: prost::Message + Debug>(
        &self,
        pb: Msg,
        packet_type: PacketType,
        remote_peer_id: PeerId,
        metric_network_name: &str,
        hs: &mut snow::HandshakeState,
    ) -> Result<(), Error> {
        tracing::info!(
            "send noise msg: {:?}, packet_type: {:?}, from: {:?}, to: {:?}",
            pb,
            packet_type,
            self.my_peer_id,
            remote_peer_id
        );
        let payload = pb.encode_to_vec();
        let mut msg = vec![0u8; 4096];
        let msg_len = hs
            .write_message(&payload, &mut msg)
            .map_err(|e| Error::WaitRespError(format!("noise write msg1 failed: {e:?}")))?;
        let mut pkt = ZCPacket::new_with_payload(&msg[..msg_len]);
        pkt.fill_peer_manager_hdr(self.my_peer_id, remote_peer_id, packet_type as u8);
        let pkt_len = pkt.buf_len() as u64;
        self.sink.send(pkt).await?;
        self.record_control_tx(metric_network_name, pkt_len);
        Ok(())
    }

    /// Unified remote peer authentication verification.
    ///
    /// Auth outcome matrix (current behavior):
    ///
    /// | Client role | Server role | Typical credential condition | Client auth level | Server auth level | Client sees server type | Server sees client type |
    /// | --- | --- | --- | --- | --- | --- | --- |
    /// | Admin | Admin | same network_secret, proof verified | NetworkSecretConfirmed | NetworkSecretConfirmed | Admin | Admin |
    /// | Credential | Admin | client pubkey is trusted by admin | EncryptedUnauthenticated | PeerVerified | Admin | Credential |
    /// | Credential | Admin | client pubkey is unknown | handshake may fail | handshake reject | unknown | unknown |
    /// | Admin | SharedNode | pinned key match | PeerVerified | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Admin | SharedNode | local has no pinned key requirement | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Admin |
    /// | Credential | SharedNode | no pin and not trusted | EncryptedUnauthenticated | EncryptedUnauthenticated | SharedNode | Credential |
    /// | Credential | Credential | should reject | handshake reject | handshake reject | unknown | unknown |
    ///
    /// Logic (in priority order):
    /// 1. **NetworkSecretConfirmed**: proof verification succeeds
    /// 2. **PeerVerified**: pinned_pubkey matches and is in trusted list
    ///    (if no network_secret, pinned_pubkey must be in trusted list)
    /// 3. **PeerVerified**: pubkey is in trusted list
    /// 4. **EncryptedUnauthenticated**: initiator without network_secret
    /// 5. **Reject**: none of the above
    #[allow(clippy::too_many_arguments)]
    fn verify_remote_auth(
        &self,
        proof: Option<&[u8]>,
        handshake_hash: &[u8],
        remote_pubkey: &[u8],
        pinned_pubkey: Option<&[u8]>,
        has_network_secret: bool,
        is_initiator: bool,
        remote_network_name: &str,
    ) -> Result<SecureAuthLevel, Error> {
        // 1. Verify proof
        if let Some(proof) = proof
            && let Some(mac) = self.context.secret_proof(handshake_hash)
            && mac.verify_slice(proof).is_ok()
        {
            return Ok(SecureAuthLevel::NetworkSecretConfirmed);
        }

        // 2. Check pinned pubkey
        if let Some(pinned) = pinned_pubkey {
            if pinned != remote_pubkey {
                return Err(Error::WaitRespError(
                    "pinned remote static pubkey mismatch".to_owned(),
                ));
            }
            // If no network_secret, pinned key must be in trusted list
            if !has_network_secret
                && !self
                    .context
                    .is_pubkey_trusted(remote_pubkey, remote_network_name)
            {
                return Err(Error::WaitRespError(
                    "pinned pubkey not in trusted list".to_owned(),
                ));
            }
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 3. Check if pubkey is in trusted list
        if self
            .context
            .is_pubkey_trusted(remote_pubkey, remote_network_name)
        {
            return Ok(SecureAuthLevel::PeerVerified);
        }

        // 4. If we are the initiator without network_secret, keep encrypted channel only.
        if is_initiator && !has_network_secret {
            return Ok(SecureAuthLevel::EncryptedUnauthenticated);
        }

        // 5. Reject
        Err(Error::WaitRespError(
            "authentication failed: invalid proof and unknown credential".to_owned(),
        ))
    }

    fn classify_remote_identity(
        &self,
        remote_network_name: &str,
        secure_auth_level: SecureAuthLevel,
        remote_role_hint_is_same_network: bool,
        remote_sent_secret_proof: bool,
        is_client: bool,
    ) -> PeerIdentityType {
        if !remote_role_hint_is_same_network || remote_network_name != self.context.network_name() {
            if is_client {
                PeerIdentityType::SharedNode
            } else if remote_sent_secret_proof {
                PeerIdentityType::Admin
            } else {
                PeerIdentityType::Credential
            }
        } else {
            if matches!(secure_auth_level, SecureAuthLevel::NetworkSecretConfirmed)
                || remote_sent_secret_proof
            {
                return PeerIdentityType::Admin;
            }

            PeerIdentityType::Credential
        }
    }

    async fn do_noise_handshake_as_client(&self) -> Result<NoiseHandshakeResult, Error> {
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;

        let pinned_remote_pubkey = self
            .get_pinned_remote_static_pubkey_b64()
            .map(|v| Self::decode_b64_32(&v))
            .transpose()?;

        let builder = snow::Builder::new(params);
        let (local_private_key, local_static_pubkey) = self.get_keypair()?;

        let network = self.context.network_identity();
        // Session scoping follows the data version this side will offer, so a
        // v1 connection never joins or reuses a legacy peer session.
        let client_session_data_version = if self.context.strict_experiment_advertise_v1() {
            STRICT_DATA_VERSION_V1
        } else {
            STRICT_DATA_VERSION_LEGACY
        };
        let a_session_generation = self
            .peer_id_hint
            .and_then(|peer_id| {
                self.get_peer_session_store().get(&SessionKey::new_with_version(
                    network.network_name.clone(),
                    peer_id,
                    client_session_data_version,
                ))
            })
            .map(|s| s.session_generation());

        let a_conn_id = uuid::Uuid::new_v4();
        let offered_strict_version = self.context.strict_experiment_advertise_v1().then_some(1);
        let msg1_pb = PeerConnNoiseMsg1Pb {
            version: VERSION,
            a_network_name: network.network_name.clone(),
            a_session_generation,
            a_conn_id: Some(a_conn_id.into()),
            client_encryption_algorithm: self.my_encrypt_algo.clone(),
            experimental_strict_data_offer: offered_strict_version,
        };

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_private_key)?
            .build_initiator()?;

        self.send_noise_msg(
            msg1_pb,
            PacketType::NoiseHandshakeMsg1,
            PeerId::default(),
            &network.network_name,
            &mut hs,
        )
        .await?;

        let server_handshake_hash = hs.get_handshake_hash().to_vec();

        let msg2 = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg2)),
        )
        .await??;
        self.record_control_rx(&network.network_name, msg2.buf_len() as u64);
        let remote_peer_id = msg2.get_src_peer_id().expect("missing src peer id");
        if let Some(hint) = self.peer_id_hint
            && hint != remote_peer_id
        {
            return Err(Error::WaitRespError("peer_id mismatch".to_owned()));
        }
        let msg2_pb = Self::decode_handshake_message::<PeerConnNoiseMsg2Pb>(
            PacketType::NoiseHandshakeMsg2,
            Some(&mut hs),
            msg2,
        )?;
        let selected_strict_version = msg2_pb.experimental_strict_data_selection;
        if selected_strict_version.is_some()
            && (selected_strict_version != Some(1) || selected_strict_version != offered_strict_version)
        {
            return Err(Error::WaitRespError("unoffered strict data version".to_owned()));
        }
        if msg2_pb.a_conn_id_echo != Some(a_conn_id.into()) {
            return Err(Error::WaitRespError(
                "noise msg2 conn_id_echo mismatch".to_owned(),
            ));
        }
        let action = PeerConnSessionActionPb::try_from(msg2_pb.action)
            .map_err(|_| Error::WaitRespError("invalid session action".to_owned()))?;
        let remote_network_name = msg2_pb.b_network_name.clone();
        let remote_sent_secret_proof = msg2_pb.secret_proof_32.is_some();

        if remote_network_name == network.network_name && msg2_pb.role_hint != 1 {
            return Err(Error::WaitRespError(
                "role_hint must be 1 when network_name is same".to_owned(),
            ));
        }

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();
        let secret_proof_32 = self
            .context
            .secret_proof(&handshake_hash_for_proof)
            .map(|mac| mac.finalize().into_bytes().to_vec());

        let secret_digest = self.context.secret_digest(&network);

        let msg3_pb = PeerConnNoiseMsg3Pb {
            a_conn_id_echo: Some(a_conn_id.into()),
            b_conn_id_echo: msg2_pb.b_conn_id,
            secret_proof_32,
            secret_digest: secret_digest.clone(),
            experimental_strict_data_ack: selected_strict_version,
        };
        self.send_noise_msg(
            msg3_pb,
            PacketType::NoiseHandshakeMsg3,
            remote_peer_id,
            &network.network_name,
            &mut hs,
        )
        .await?;

        // Both endpoints capture the identical final Noise transcript hash
        // after all three messages; it binds the strict v1 Ready/Ack exchange.
        let transcript_hash: [u8; 32] = <[u8; 32]>::try_from(hs.get_handshake_hash())
            .map_err(|_| Error::WaitRespError("noise transcript hash size".to_owned()))?;

        let remote_static = hs
            .get_remote_static()
            .map(|x: &[u8]| x.to_vec())
            .unwrap_or_default();
        let remote_static_key = if remote_static.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&remote_static);
            Some(key)
        } else {
            None
        };

        // Verify server authentication using unified logic
        let secure_auth_level = if msg2_pb.role_hint != 1 && pinned_remote_pubkey.is_none() {
            SecureAuthLevel::EncryptedUnauthenticated
        } else {
            self.verify_remote_auth(
                msg2_pb.secret_proof_32.as_deref(),
                &server_handshake_hash,
                &remote_static,
                pinned_remote_pubkey.as_deref(),
                network.network_secret.is_some(),
                true, // is_initiator
                &remote_network_name,
            )?
        };
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            secure_auth_level,
            msg2_pb.role_hint == 1,
            remote_sent_secret_proof,
            true,
        );

        let algo = self.context.flags().encryption_algorithm.clone();
        let root_key = msg2_pb
            .root_key_32
            .as_deref()
            .filter(|v| v.len() == 32)
            .map(|v| {
                let mut key = [0u8; 32];
                key.copy_from_slice(v);
                key
            });
        let session_action = match action {
            PeerConnSessionActionPb::Join => PeerSessionAction::Join,
            PeerConnSessionActionPb::Sync => PeerSessionAction::Sync,
            PeerConnSessionActionPb::Create => PeerSessionAction::Create,
        };
        let session = self.get_peer_session_store().apply_initiator_action(
            &SessionKey::new_with_version(
                network.network_name.clone(),
                remote_peer_id,
                // The data version is whatever the responder actually selected
                // in msg2. A v1 offer that was not selected must fall back to
                // a legacy session or the two ends derive different keys.
                if selected_strict_version == Some(1) {
                    STRICT_DATA_VERSION_V1
                } else {
                    STRICT_DATA_VERSION_LEGACY
                },
            ),
            session_action,
            msg2_pb.b_session_generation,
            root_key,
            msg2_pb.initial_epoch,
            algo,
            msg2_pb.server_encryption_algorithm.clone(),
            remote_static_key,
        )?;

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            experimental_strict_v1: selected_strict_version == Some(1),
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            transcript_hash,
            // we have authorized the peer with noise handshake, so just set secret digest same as us even remote is a shared node.
            secret_digest,
            client_secret_proof: None,
        })
    }

    fn decode_handshake_message<MsgT>(
        expected_pkt_type: PacketType,
        hs: Option<&mut HandshakeState>,
        pkt: ZCPacket,
    ) -> Result<MsgT, Error>
    where
        MsgT: prost::Message + Default,
    {
        tracing::info!(
            "decode_handshake_message: {:?}, expected_pkt_type: {:?}",
            pkt,
            expected_pkt_type
        );
        let Some(hdr) = pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "packet without peer manager header".to_owned(),
            ));
        };

        if hdr.packet_type != expected_pkt_type as u8 {
            return Err(Error::WaitRespError(format!(
                "packet type not {:?}",
                expected_pkt_type
            )));
        }

        let msg = match hs {
            Some(hs) => {
                let mut out = vec![0u8; 4096];
                let out_len = hs
                    .read_message(pkt.payload(), &mut out)
                    .map_err(|e| Error::WaitRespError(format!("noise read msg failed: {e:?}")))?;
                MsgT::decode(&out[..out_len])
                    .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?
            }
            None => MsgT::decode(pkt.payload())
                .map_err(|e| Error::WaitRespError(format!("decode message failed: {e:?}")))?,
        };

        Ok(msg)
    }

    async fn do_noise_handshake_as_server<Fn>(
        &mut self,
        first_msg1: ZCPacket,
        mut handshake_recved: Fn,
    ) -> Result<NoiseHandshakeResult, Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let prologue = b"easytier-peerconn-noise".to_vec();

        let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256"
            .parse()
            .map_err(|e| Error::WaitRespError(format!("parse noise params failed: {e:?}")))?;
        let builder = snow::Builder::new(params);

        let (local_static_private_key, local_static_pubkey) = self.get_keypair()?;

        let mut hs = builder
            .prologue(&prologue)?
            .local_private_key(&local_static_private_key)?
            .build_responder()?;

        let remote_peer_id = first_msg1
            .get_src_peer_id()
            .expect("msg1 must have src peer id");
        let first_msg1_len = first_msg1.buf_len() as u64;

        let msg1_pb = Self::decode_handshake_message::<PeerConnNoiseMsg1Pb>(
            PacketType::NoiseHandshakeMsg1,
            Some(&mut hs),
            first_msg1,
        )?;
        let remote_network_name = msg1_pb.a_network_name.clone();
        self.record_control_rx(&remote_network_name, first_msg1_len);

        // this may update my peer id
        handshake_recved(self, &remote_network_name)?;

        let server_network_name = self.context.network_name();
        let (role_hint, secret_proof_32) = if msg1_pb.a_network_name == server_network_name {
            (
                1,
                self.context
                    .secret_proof(hs.get_handshake_hash())
                    .map(|m| m.finalize().into_bytes().to_vec()),
            )
        } else {
            (2, None)
        };

        let algo = self.context.flags().encryption_algorithm.clone();
        // Computed before the session upsert so session scoping matches the
        // data version this responder actually selects for the connection.
        let selected_strict_version = if self.context.strict_experiment_advertise_v1()
            && msg1_pb.experimental_strict_data_offer == Some(1)
        { Some(1) } else { None };
        let UpsertResponderSessionReturn {
            session,
            action,
            session_generation: b_session_generation,
            root_key: root_key_32,
            initial_epoch,
        } = self.get_peer_session_store().upsert_responder_session(
            &SessionKey::new_with_version(
                remote_network_name.clone(),
                remote_peer_id,
                if selected_strict_version == Some(1) {
                    STRICT_DATA_VERSION_V1
                } else {
                    STRICT_DATA_VERSION_LEGACY
                },
            ),
            msg1_pb.a_session_generation,
            algo.clone(),
            msg1_pb.client_encryption_algorithm.clone(),
            None,
        )?;

        let b_conn_id = uuid::Uuid::new_v4();
        let msg2_pb = PeerConnNoiseMsg2Pb {
            b_network_name: server_network_name,
            role_hint,
            action: match action {
                PeerSessionAction::Join => PeerConnSessionActionPb::Join as i32,
                PeerSessionAction::Sync => PeerConnSessionActionPb::Sync as i32,
                PeerSessionAction::Create => PeerConnSessionActionPb::Create as i32,
            },
            b_session_generation,
            root_key_32: root_key_32.map(|k| k.to_vec()),
            initial_epoch,
            b_conn_id: Some(b_conn_id.into()),
            a_conn_id_echo: msg1_pb.a_conn_id,
            secret_proof_32,
            server_encryption_algorithm: algo,
            experimental_strict_data_selection: selected_strict_version,
        };
        self.send_noise_msg(
            msg2_pb,
            PacketType::NoiseHandshakeMsg2,
            remote_peer_id,
            &remote_network_name,
            &mut hs,
        )
        .await?;

        let handshake_hash_for_proof = hs.get_handshake_hash().to_vec();

        let msg3_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(Some(PacketType::NoiseHandshakeMsg3)),
        )
        .await??;
        self.record_control_rx(&remote_network_name, msg3_pkt.buf_len() as u64);
        let msg3_pb = Self::decode_handshake_message::<PeerConnNoiseMsg3Pb>(
            PacketType::NoiseHandshakeMsg3,
            Some(&mut hs),
            msg3_pkt,
        )?;

        // Same final transcript hash the client captured after sending msg3.
        let transcript_hash: [u8; 32] = <[u8; 32]>::try_from(hs.get_handshake_hash())
            .map_err(|_| Error::WaitRespError("noise transcript hash size".to_owned()))?;

        if msg3_pb.experimental_strict_data_ack != selected_strict_version {
            return Err(Error::WaitRespError("strict data version confirmation mismatch".to_owned()));
        }
        if msg3_pb.a_conn_id_echo != msg1_pb.a_conn_id {
            return Err(Error::WaitRespError(
                "noise msg3 a_conn_id mismatch".to_owned(),
            ));
        }
        if msg3_pb.b_conn_id_echo != Some(b_conn_id.into()) {
            return Err(Error::WaitRespError(
                "noise msg3 b_conn_id mismatch".to_owned(),
            ));
        }

        let remote_static = hs
            .get_remote_static()
            .map(|x: &[u8]| x.to_vec())
            .unwrap_or_default();
        let remote_static_key = if remote_static.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&remote_static);
            Some(key)
        } else {
            None
        };
        session.check_or_set_peer_static_pubkey(remote_static_key)?;

        // Verify client authentication using unified logic
        // Note: Server doesn't use pinned_pubkey since it's the responder
        let secure_auth_level = if role_hint == 1 {
            self.verify_remote_auth(
                msg3_pb.secret_proof_32.as_deref(),
                &handshake_hash_for_proof,
                &remote_static,
                None, // Server doesn't have pinned_remote_pubkey
                self.context.network_identity().network_secret.is_some(),
                false, // is_initiator
                &remote_network_name,
            )?
        } else {
            SecureAuthLevel::EncryptedUnauthenticated
        };
        let peer_identity_type = self.classify_remote_identity(
            &remote_network_name,
            secure_auth_level,
            role_hint == 1,
            msg3_pb.secret_proof_32.is_some(),
            false,
        );

        Ok(NoiseHandshakeResult {
            peer_id: remote_peer_id,
            session,
            local_static_pubkey: local_static_pubkey.to_vec(),
            remote_static_pubkey: remote_static,
            experimental_strict_v1: selected_strict_version == Some(1),
            secure_auth_level,
            peer_identity_type,
            remote_network_name,
            transcript_hash,
            secret_digest: msg3_pb.secret_digest,
            client_secret_proof: msg3_pb.secret_proof_32.as_ref().map(|p| SecretProof {
                challenge: handshake_hash_for_proof,
                proof: p.clone(),
            }),
        })
    }

    fn build_handshake_rsp(&self, noise: &NoiseHandshakeResult) -> HandshakeRequest {
        HandshakeRequest {
            magic: MAGIC,
            my_peer_id: noise.peer_id,
            version: VERSION,
            network_name: noise.remote_network_name.clone(),

            features: Vec::new(),
            network_secret_digest: noise.secret_digest.clone(),
        }
    }

    #[tracing::instrument(skip(handshake_recved))]
    pub async fn do_handshake_as_server_ext<Fn>(
        &mut self,
        mut handshake_recved: Fn,
    ) -> Result<(), Error>
    where
        Fn: FnMut(&mut PeerConn, &str) -> Result<(), Error> + Send,
    {
        let first_pkt = timeout(
            Duration::from_secs(5),
            self.recv_next_peer_manager_packet(None),
        )
        .await??;
        let Some(hdr) = first_pkt.peer_manager_header() else {
            return Err(Error::WaitRespError(
                "first packet must have peer manager header".to_owned(),
            ));
        };

        if self.is_secure_mode_enabled() && hdr.packet_type == PacketType::NoiseHandshakeMsg1 as u8
        {
            let noise = self
                .do_noise_handshake_as_server(first_pkt, handshake_recved)
                .await?;
            // construct handshake rsp from noise result for compat.
            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);
            self.session_filter.publish_authenticated_neighbor(&noise);
            if noise.experimental_strict_v1 {
                // A connection without Ready state cannot ever carry v1 data.
                // Reject it before registration so the caller drops the tunnel.
                self.start_strict_ready_as_server(&noise).await?;
            }
            self.noise_handshake_result = Some(noise);

            self.info = Some(handshake_rsp);
            self.is_client = Some(false);
        } else if hdr.packet_type == PacketType::HandShake as u8 {
            let rsp = Self::decode_handshake_packet(&first_pkt)?;
            handshake_recved(self, &rsp.network_name)?;
            tracing::info!("handshake request: {:?}", rsp);
            self.record_control_rx(&rsp.network_name, first_pkt.buf_len() as u64);
            self.info = Some(rsp);
            self.is_client = Some(false);

            let send_digest = self.get_network_identity() == self.context.network_identity();
            self.send_handshake(send_digest, &self.get_network_identity().network_name)
                .await?;
        } else {
            return Err(Error::WaitRespError(format!(
                "unexpected packet type during handshake: {}",
                hdr.packet_type
            )));
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError("peer id conflict".to_owned()))
        } else {
            Ok(())
        }
    }

    #[tracing::instrument]
    pub async fn do_handshake_as_client(&mut self) -> Result<(), Error> {
        if self.is_secure_mode_enabled() {
            let noise = self.do_noise_handshake_as_client().await?;
            self.session_filter.set_session(noise.session.clone());
            self.session_filter.set_peer_id(noise.peer_id);
            self.session_filter.publish_authenticated_neighbor(&noise);
            if noise.experimental_strict_v1 {
                self.start_strict_ready_as_client(&noise)?;
            }

            let handshake_rsp = self.build_handshake_rsp(&noise);
            self.noise_handshake_result = Some(noise);
            self.info = Some(handshake_rsp);
            self.is_client = Some(true);
        } else {
            let network = self.context.network_identity();
            self.send_handshake(true, &network.network_name).await?;
            tracing::info!("waiting for handshake request from server");
            let rsp = self.wait_handshake_loop().await?;
            tracing::info!("handshake response: {:?}", rsp);
            self.info = Some(rsp);
            self.is_client = Some(true);
        }

        if self.get_peer_id() == self.my_peer_id {
            Err(Error::WaitRespError(
                "peer id conflict, are you connecting to yourself?".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn record_control_tx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_tx(network_name, bytes);
    }

    fn strict_ready_binding_for(
        &self,
        noise: &NoiseHandshakeResult,
        role_is_client: bool,
    ) -> Result<StrictReadyBinding, Error> {
        #[cfg(test)]
        if self.fail_ready_binding_for_test {
            return Err(Error::WaitRespError("injected strict ready binding failure".to_owned()));
        }
        let local_static: [u8; 32] = <[u8; 32]>::try_from(noise.local_static_pubkey.as_slice())
            .map_err(|_| Error::WaitRespError("local static key size".to_owned()))?;
        let remote_static: [u8; 32] = <[u8; 32]>::try_from(noise.remote_static_pubkey.as_slice())
            .map_err(|_| Error::WaitRespError("remote static key size".to_owned()))?;
        let (client_static, server_static) = if role_is_client {
            (local_static, remote_static)
        } else {
            (remote_static, local_static)
        };
        let (client_peer, server_peer) = if role_is_client {
            (self.my_peer_id, noise.peer_id)
        } else {
            (noise.peer_id, self.my_peer_id)
        };
        let binding = StrictReadyBinding {
            version: 1,
            transcript_hash: strict_ready_v1::transcript_binding_hash(&noise.transcript_hash)
                .map_err(|reason| Error::WaitRespError(reason.to_owned()))?,
            client_static,
            server_static,
            client_peer,
            server_peer,
            session_generation: noise.session.session_generation(),
        };
        if !binding.valid() {
            return Err(Error::WaitRespError(
                "strict v1 ready binding failed validation".to_owned(),
            ));
        }
        Ok(binding)
    }

    /// Responder side: send the authenticated Ready on this connection. The
    /// business-data phase stays denied until a verified Ack arrives.
    async fn start_strict_ready_as_server(&mut self, noise: &NoiseHandshakeResult) -> Result<(), Error> {
        let binding = self.strict_ready_binding_for(noise, false)?;
        let root_key = noise.session.root_key();
        let state = Arc::new(strict_ready_v1::StrictReadyV1State::new(false, binding, &root_key));
        use rand::RngCore as _;
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        let ready_pb = state.build_ready(challenge);
        let mut pkt = ZCPacket::new_with_payload(ready_pb.encode_to_vec().as_slice());
        pkt.fill_peer_manager_hdr(self.my_peer_id, noise.peer_id, PacketType::StrictReady as u8);
        let pkt_len = pkt.buf_len() as u64;
        self.sink.send(pkt).await?;
        self.record_control_tx(&noise.remote_network_name, pkt_len);
        self.session_filter.publish_strict_ready_phase(state.phase_cell());
        self.spawn_strict_ready_timeout(state.clone());
        self.strict_ready_state.store(Some(state));
        Ok(())
    }

    /// Initiator side: hold the client state machine until the verified
    /// Ready arrives; business data stays denied until then.
    fn start_strict_ready_as_client(&mut self, noise: &NoiseHandshakeResult) -> Result<(), Error> {
        let binding = self.strict_ready_binding_for(noise, true)?;
        let root_key = noise.session.root_key();
        let state = Arc::new(strict_ready_v1::StrictReadyV1State::new(true, binding, &root_key));
        self.session_filter.publish_strict_ready_phase(state.phase_cell());
        self.spawn_strict_ready_timeout(state.clone());
        self.strict_ready_state.store(Some(state));
        Ok(())
    }

    // The Ready/Ack exchange is sent once and never retried. Without this
    // deadline a lost Ready or Ack would leave a connection that stays up
    // (ping keeps working) but never carries data, with nothing to trigger a
    // redial. A timed-out connection is closed so the connection manager
    // retries with a fresh handshake. Only this connection is closed: the
    // peer session is shared by every connection to the same peer.
    const STRICT_READY_TIMEOUT: Duration = Duration::from_secs(10);

    fn spawn_strict_ready_timeout(&mut self, state: Arc<strict_ready_v1::StrictReadyV1State>) {
        let close_notifier = self.close_event_notifier.clone();
        let timeout = self.strict_ready_timeout;
        self.tasks.spawn(async move {
            tokio::time::sleep(timeout).await;
            if state.data_v1_ready() {
                return Ok(());
            }
            tracing::warn!(
                "strict data v1 Ready/Ack not completed in time; closing this connection so it can be redialed"
            );
            close_notifier.notify_close();
            Ok(())
        });
    }

    // Inject only this connection's Ready-binding failure in handshake tests.
    #[cfg(test)]
    pub(crate) fn fail_strict_ready_binding_for_test(&mut self) {
        self.fail_ready_binding_for_test = true;
    }

    // Tests shorten the deadline so a lost Ready or Ack can be exercised
    // without a real ten-second wait.
    #[cfg(test)]
    pub(crate) fn set_strict_ready_timeout_for_test(&mut self, timeout: Duration) {
        self.strict_ready_timeout = timeout;
    }

    /// Whether this connection completed the strict v1 Ready/Ack exchange.
    pub fn strict_data_v1_ready(&self) -> bool {
        self.strict_ready_state
            .load_full()
            .is_some_and(|state| state.data_v1_ready())
    }

    fn record_control_rx(&self, network_name: &str, bytes: u64) {
        self.context.record_control_rx(network_name, bytes);
    }

    pub async fn start_recv_loop(&mut self, packet_recv_chan: PacketRecvChan) {
        let mut stream = self.recv.lock().await.take().unwrap();
        let sink = self.sink.clone();
        let sender = packet_recv_chan.clone();
        let close_event_notifier = self.close_event_notifier.clone();
        let ctrl_sender = self.ctrl_resp_sender.clone();
        let conn_info_for_instrument = self.get_conn_info();
        let context = self.context.clone();
        let control_network_name = conn_info_for_instrument.network_name.clone();
        let strict_ready_state = self.strict_ready_state.clone();
        let my_peer_id = self.my_peer_id;
        let peer_id = self.get_peer_id();

        let is_foreign_network =
            conn_info_for_instrument.network_name != self.context.network_identity().network_name;
        let recv_limiter = self
            .context
            .recv_limiter(&conn_info_for_instrument.network_name, is_foreign_network);

        self.tasks.spawn(
            async move {
                tracing::info!("start recving peer conn packet");
                let mut task_ret = Ok(());
                while let Some(ret) = stream.next().await {
                    #[cfg(test)]
                    RESEARCH_INBOUND_PACKETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if ret.is_err() {
                        tracing::error!(error = ?ret, "peer conn recv error");
                        task_ret = Err(ret.err().unwrap());
                        break;
                    }

                    let mut zc_packet = ret.unwrap();
                    let buf_len = zc_packet.buf_len() as u64;
                    let Some(peer_mgr_hdr) = zc_packet.mut_peer_manager_header() else {
                        tracing::error!(
                            "unexpected packet: {:?}, cannot decode peer manager hdr",
                            zc_packet
                        );
                        break;
                    };

                    if peer_mgr_hdr.packet_type == PacketType::Ping as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        // v1 connections authenticate ping/pong through the
                        // session (decrypted above by the tunnel filter, and
                        // the reply is encrypted on send); a malformed ping is
                        // dropped instead of echoed.
                        if strict_ready_state.load_full().is_some() {
                            match super::peer_conn_ping::experimental_v1_pong_from_authenticated_ping(
                                &zc_packet, my_peer_id, peer_id,
                            ) {
                                Ok(pong) => {
                                    if let Err(e) = sink.send(pong).await {
                                        tracing::error!(?e, "peer conn send v1 pong error");
                                    } else {
                                        context.record_control_tx(&control_network_name, buf_len);
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(?e, "invalid v1 ping dropped");
                                }
                            }
                        } else {
                            peer_mgr_hdr.packet_type = PacketType::Pong as u8;
                            if let Err(e) = sink.send(zc_packet).await {
                                tracing::error!(?e, "peer conn send req error");
                            } else {
                                context.record_control_tx(&control_network_name, buf_len);
                            }
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::Pong as u8 {
                        context.record_control_rx(&control_network_name, buf_len);
                        if let Err(e) = ctrl_sender.send(zc_packet) {
                            tracing::error!(?e, "peer conn send ctrl resp error");
                        }
                    } else if peer_mgr_hdr.packet_type == PacketType::StrictReady as u8
                        || peer_mgr_hdr.packet_type == PacketType::StrictReadyAck as u8
                    {
                        // Connection-local strict v1 control. These packets
                        // arrive decrypted by the session filter; the state
                        // machine performs the full cryptographic
                        // verification. A failure leaves business data denied.
                        context.record_control_rx(&control_network_name, buf_len);
                        let is_ready = peer_mgr_hdr.packet_type == PacketType::StrictReady as u8;
                        let handled = if let Some(state) = strict_ready_state.load_full() {
                            let outcome: Result<Option<crate::proto::peer_rpc::StrictReadyAckV1Pb>, &str> =
                                if is_ready {
                                    strict_ready_v1::decode_ready(zc_packet.payload()).and_then(
                                        |pb| state.verify_ready_and_build_ack(&pb).map(Some),
                                    )
                                } else {
                                    strict_ready_v1::decode_ack(zc_packet.payload())
                                        .and_then(|pb| state.verify_ack(&pb).map(|_| None))
                                };
                            match outcome {
                                Ok(Some(ack_pb)) => {
                                    let mut ack_pkt =
                                        ZCPacket::new_with_payload(ack_pb.encode_to_vec().as_slice());
                                    ack_pkt.fill_peer_manager_hdr(
                                        my_peer_id,
                                        peer_id,
                                        PacketType::StrictReadyAck as u8,
                                    );
                                    let ack_len = ack_pkt.buf_len() as u64;
                                    if let Err(e) = sink.send(ack_pkt).await {
                                        tracing::error!(?e, "strict v1 ack send error");
                                    } else {
                                        context
                                            .record_control_tx(&control_network_name, ack_len);
                                    }
                                }
                                Ok(None) => {
                                    tracing::info!(
                                        "strict data v1 connection ready for business data"
                                    );
                                }
                                Err(reason) => {
                                    tracing::warn!(
                                        reason,
                                        "strict v1 ready exchange rejected; business data stays denied"
                                    );
                                }
                            }
                            true
                        } else {
                            tracing::warn!(
                                "strict v1 ready packet on a connection without strict state"
                            );
                            true
                        };
                        let _ = handled;
                    } else if sender.send(zc_packet).await.is_err() {
                        break;
                    }

                    if let Some(limiter) = recv_limiter.as_ref() {
                        limiter.consume(buf_len).await;
                    }
                }

                tracing::info!("end recving peer conn packet");

                drop(sink);
                close_event_notifier.notify_close();

                task_ret
            }
            .instrument(
                tracing::info_span!("peer conn recv loop", conn_info = ?conn_info_for_instrument),
            ),
        );
    }

    pub(super) fn request_liveness_check(&self) {
        self.ping_requested.store(true, Ordering::Relaxed);
    }

    pub fn start_pingpong(&mut self) {
        let mut pingpong = PeerConnPinger::new(
            self.my_peer_id,
            self.get_peer_id(),
            self.sink.clone(),
            self.ctrl_resp_sender.clone(),
            self.latency_stats.clone(),
            self.loss_rate_stats.clone(),
            self.throughput.clone(),
            self.context.clone(),
            self.get_conn_info().network_name,
        );

        let close_event_notifier = self.close_event_notifier.clone();

        let ping_requested = self.ping_requested.clone();
        self.tasks.spawn(async move {
            pingpong.pingpong(ping_requested).await;

            tracing::warn!(?pingpong, "pingpong task exit");

            close_event_notifier.notify_close();

            Ok(())
        });
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        Ok(self.sink.send(msg).await?)
    }

    // Does not authorize traffic by itself. This helper is intentionally not
    // wired into any default send or receive path in the research patch.
    #[allow(dead_code)]
    pub(crate) fn matches_expected_noise_key(&self, expected: &[u8]) -> bool {
        strict_noise_key_matches(
            expected,
            self.noise_handshake_result
                .as_ref()
                .map(|noise| noise.remote_static_pubkey.as_slice()),
        )
    }

    // Send-side counterpart of the wildcard-set policy: the selected
    // connection authorizes when its remote Noise static key is any one of
    // the enrolled keys for the destination peer.
    pub(crate) fn matches_expected_peer_keys(&self, expected_keys: &[[u8; 32]]) -> bool {
        expected_keys
            .iter()
            .any(|expected| self.matches_expected_noise_key(expected))
    }

    // Tests inspect the handshake capability; it is not a readiness ACK and
    // does not mean authenticated-header data is enabled.
    pub(crate) fn strict_experiment_v1(&self) -> bool {
        self.noise_handshake_result.as_ref().is_some_and(|noise| noise.experimental_strict_v1)
    }

    pub fn get_peer_id(&self) -> PeerId {
        self.info.as_ref().unwrap().my_peer_id
    }

    pub fn get_network_identity(&self) -> NetworkIdentity {
        let info = self.info.as_ref().unwrap();
        let mut ret = NetworkIdentity {
            network_name: info.network_name.clone(),
            network_secret: None,
            network_secret_digest: Some([0u8; 32]),
        };
        ret.network_secret_digest
            .as_mut()
            .unwrap()
            .copy_from_slice(&info.network_secret_digest);
        ret
    }

    fn network_secret_digest_is_empty(network: &NetworkIdentity) -> bool {
        network
            .secret_digest()
            .as_ref()
            .is_none_or(|digest| digest.iter().all(|byte| *byte == 0))
    }

    fn matches_local_secret_proof(&self) -> bool {
        let Some(secret_proof) = self
            .noise_handshake_result
            .as_ref()
            .and_then(|noise| noise.client_secret_proof.as_ref())
        else {
            return false;
        };

        self.context
            .secret_proof(&secret_proof.challenge)
            .is_some_and(|mac| mac.verify_slice(&secret_proof.proof).is_ok())
    }

    pub fn matches_local_network_secret(&self) -> bool {
        if self.matches_local_secret_proof() {
            return true;
        }

        let my_identity = self.context.network_identity();
        let peer_identity = self.get_network_identity();

        !Self::network_secret_digest_is_empty(&my_identity)
            && !Self::network_secret_digest_is_empty(&peer_identity)
            && my_identity.secret_digest() == peer_identity.secret_digest()
    }

    pub fn get_close_notifier(&self) -> Arc<PeerConnCloseNotify> {
        self.close_event_notifier.clone()
    }

    pub fn get_stats(&self) -> PeerConnStats {
        PeerConnStats {
            latency_us: self.latency_stats.get_latency_us(),

            tx_bytes: self.throughput.tx_bytes(),
            rx_bytes: self.throughput.rx_bytes(),

            tx_packets: self.throughput.tx_packets(),
            rx_packets: self.throughput.rx_packets(),
        }
    }

    pub fn get_conn_info(&self) -> PeerConnInfo {
        let info = self.info.as_ref().unwrap();
        PeerConnInfo {
            conn_id: self.conn_id.to_string(),
            my_peer_id: self.my_peer_id,
            peer_id: self.get_peer_id(),
            features: info.features.clone(),
            tunnel: self.tunnel_info.clone(),
            stats: Some(self.get_stats()),
            loss_rate: (f64::from(self.loss_rate_stats.load(Ordering::Relaxed)) / 100.0) as f32,
            is_client: self.is_client.unwrap_or_default(),
            network_name: info.network_name.clone(),
            is_closed: self.close_event_notifier.is_closed(),
            noise_local_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.local_static_pubkey.clone())
                .unwrap_or_default(),
            noise_remote_static_pubkey: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.remote_static_pubkey.clone())
                .unwrap_or_default(),
            secure_auth_level: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.secure_auth_level as i32)
                .unwrap_or_default(),
            peer_identity_type: self
                .noise_handshake_result
                .as_ref()
                .map(|x| x.peer_identity_type as i32)
                .unwrap_or(PeerIdentityType::Admin as i32),
        }
    }

    pub fn get_peer_identity_type(&self) -> PeerIdentityType {
        self.noise_handshake_result
            .as_ref()
            .map(|x| x.peer_identity_type)
            .unwrap_or(PeerIdentityType::Admin)
    }

    pub fn set_peer_id(&mut self, peer_id: PeerId) {
        if self.info.is_some() {
            panic!("set_peer_id should only be called before handshake");
        }
        self.my_peer_id = peer_id;
        self.session_filter.set_my_peer_id(peer_id);
    }

    pub fn get_my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }
}


#[cfg(test)]
mod handshake_close_tests {
    use std::io::ErrorKind;

    use super::{TunnelError, handshake_closed};

    #[test]
    fn only_close_kinded_io_errors_count_as_the_peer_closing() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::UnexpectedEof,
            ErrorKind::BrokenPipe,
        ] {
            assert!(handshake_closed(&TunnelError::IOError(std::io::Error::new(kind, "closed"))));
        }
        assert!(!handshake_closed(&TunnelError::IOError(std::io::Error::new(
            ErrorKind::TimedOut,
            "slow"
        ))));
        assert!(!handshake_closed(&TunnelError::InvalidPacket("bad".to_owned())));
    }
}

#[cfg(test)]
mod strict_noise_key_experiment_tests {
    use super::strict_noise_key_matches;

    #[test]
    fn only_exact_nonzero_32_byte_noise_static_key_matches() {
        let expected = [0x42; 32];
        let wrong = [0x43; 32];
        assert!(strict_noise_key_matches(&expected, Some(&expected)));
        assert!(!strict_noise_key_matches(&expected, None));
        assert!(!strict_noise_key_matches(&expected, Some(&wrong)));
        assert!(!strict_noise_key_matches(&expected, Some(&expected[..31])));
        assert!(!strict_noise_key_matches(&expected[..31], Some(&expected)));
        assert!(!strict_noise_key_matches(&expected, Some(&[0x42; 33])));
        assert!(!strict_noise_key_matches(&[0x42; 33], Some(&expected)));
        let mut different_last_byte = expected;
        different_last_byte[31] ^= 1;
        assert!(!strict_noise_key_matches(&expected, Some(&different_last_byte)));
        assert!(!strict_noise_key_matches(&[0u8; 32], Some(&[0u8; 32])));
        assert!(!strict_noise_key_matches(&[], Some(&[])));
    }
}

#[cfg(test)]
mod experimental_strict_version_wire_tests {
    use super::*;
    use prost::Message;

    // These legacy shims reproduce the fields used in these fixtures. They
    // stand for an old protobuf reader, not a real old-core integration test.
    #[derive(Clone, PartialEq, Message)]
    struct LegacyMsg1 {
        #[prost(uint32, tag="1")] version: u32,
        #[prost(string, tag="2")] network: String,
    }
    #[derive(Clone, PartialEq, Message)]
    struct LegacyMsg2 {
        #[prost(string, tag="1")] network: String,
        #[prost(uint32, tag="2")] role: u32,
    }
    #[derive(Clone, PartialEq, Message)]
    struct LegacyMsg3 {
        #[prost(bytes="vec", tag="4")] digest: Vec<u8>,
    }

    #[test]
    fn absent_fields_preserve_legacy_encoding_and_unknown_fields_are_ignored() {
        let old1 = LegacyMsg1 { version: 1, network: "n".into() };
        let mut new1 = PeerConnNoiseMsg1Pb { version: 1, a_network_name: "n".into(), ..Default::default() };
        assert_eq!(new1.encode_to_vec(), old1.encode_to_vec());
        new1.experimental_strict_data_offer = Some(1);
        let legacy = LegacyMsg1::decode(new1.encode_to_vec().as_slice()).unwrap();
        let stripped = PeerConnNoiseMsg1Pb::decode(legacy.encode_to_vec().as_slice()).unwrap();
        assert_eq!(stripped.experimental_strict_data_offer, None);

        let old2 = LegacyMsg2 { network: "n".into(), role: 1 };
        let mut new2 = PeerConnNoiseMsg2Pb { b_network_name: "n".into(), role_hint: 1, ..Default::default() };
        assert_eq!(new2.encode_to_vec(), old2.encode_to_vec());
        new2.experimental_strict_data_selection = Some(1);
        let legacy = LegacyMsg2::decode(new2.encode_to_vec().as_slice()).unwrap();
        let stripped = PeerConnNoiseMsg2Pb::decode(legacy.encode_to_vec().as_slice()).unwrap();
        assert_eq!(stripped.experimental_strict_data_selection, None);

        let old3 = LegacyMsg3 { digest: vec![1,2,3] };
        let mut new3 = PeerConnNoiseMsg3Pb { secret_digest: vec![1,2,3], ..Default::default() };
        assert_eq!(new3.encode_to_vec(), old3.encode_to_vec());
        new3.experimental_strict_data_ack = Some(1);
        let legacy = LegacyMsg3::decode(new3.encode_to_vec().as_slice()).unwrap();
        let stripped = PeerConnNoiseMsg3Pb::decode(legacy.encode_to_vec().as_slice()).unwrap();
        assert_eq!(stripped.experimental_strict_data_ack, None);
    }
}

impl Drop for PeerConn {
    fn drop(&mut self) {
        // if someone drop a conn manually, the notifier is not called.
        self.close_event_notifier.notify_close();
    }
}

#[cfg(test)]
mod strict_ingress_experiment_tests {
    use super::*;

    fn packet(from: PeerId, to: PeerId, kind: u8) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(b"fixture");
        packet.fill_peer_manager_hdr(from, to, kind);
        packet
    }

    #[test]
    fn neighbor_snapshot_never_mixes_peer_and_key() {
        let filter = PeerSessionTunnelFilter::new_with_peer(
            10, true, true, Arc::new(crate::peers::test_support::NoopPeerContext::default()),
        );
        let build = |peer_id: PeerId, byte: u8| Arc::new(AuthenticatedNeighbor {
            peer_id,
            remote_static_key: [byte; 32],
            experimental_strict_v1: false,
            session: Arc::new(PeerSession::new(peer_id, [byte; 32], 1, 0, "aes-gcm".to_owned(), "aes-gcm".to_owned(), Some([byte; 32]))),
        });
        let a = build(20, 2);
        let b = build(30, 3);
        filter.authenticated_neighbor.store(Some(a.clone()));
        let writer = filter.clone();
        let worker = std::thread::spawn(move || {
            for i in 0..10_000 {
                writer.authenticated_neighbor.store(Some(if i % 2 == 0 {a.clone()} else {b.clone()}));
            }
        });
        for _ in 0..10_000 {
            let identity = filter.authenticated_neighbor.load_full().unwrap();
            assert!(
                (identity.peer_id == 20 && identity.remote_static_key == [2; 32])
                    || (identity.peer_id == 30 && identity.remote_static_key == [3; 32])
            );
        }
        worker.join().unwrap();
    }

    #[test]
    fn rejects_relayed_and_unknown_source_data_before_delivery() {
        let filter = PeerSessionTunnelFilter::new_with_peer(10, false, true, Arc::new(crate::peers::test_support::NoopPeerContext::default()));
        filter.set_peer_id(20);
        assert!(filter.after_received(Ok(packet(20, 10, PacketType::Data as u8))).is_none());
        assert!(filter.after_received(Ok(packet(30, 10, PacketType::Data as u8))).is_none());
        assert!(filter.after_received(Ok(packet(0, 10, PacketType::Data as u8))).is_none());
        assert!(filter.after_received(Ok(packet(30, 10, 255))).is_none());
        let inner = packet(30, 10, PacketType::Data as u8);
        let mut wrapped = ZCPacket::new_for_foreign_network(&"net".to_owned(), 10, &inner);
        wrapped.fill_peer_manager_hdr(20, 10, PacketType::ForeignNetworkPacket as u8);
        assert!(filter.after_received(Ok(wrapped)).is_none());
        // Existing control-plane exception; not a guarantee against payloads in RPC.
        assert!(filter.after_received(Ok(packet(30, 10, PacketType::RpcReq as u8))).is_some());
        let mut malformed = ZCPacket::new_with_payload(b"ignored");
        malformed.mut_inner().clear();
        assert!(filter.after_received(Ok(malformed)).is_none());
        let no_peer = PeerSessionTunnelFilter::new_with_peer(10, false, true, Arc::new(crate::peers::test_support::NoopPeerContext::default()));
        assert!(no_peer.after_received(Ok(packet(20, 10, PacketType::Data as u8))).is_none());
        let legacy = PeerSessionTunnelFilter::new_with_peer(10, false, false, Arc::new(crate::peers::test_support::NoopPeerContext::default()));
        legacy.set_peer_id(20);
        assert!(legacy.after_received(Ok(packet(30, 10, PacketType::Data as u8))).is_some());
    }
}
