use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use rand::{Rng, thread_rng};
use tokio::{sync::broadcast, task::JoinSet};
use tracing::Instrument;

use crate::{
    config::PeerId,
    foundation::time::{Interval, interval, timeout},
    packet::{PacketType, ZCPacket},
    peers::{context::ArcPeerContext, error::Error},
    tunnel::{
        TunnelError,
        mpsc::MpscTunnelSender,
        stats::{Throughput, WindowLatency},
    },
};

// Research-only helpers. The caller must first authenticate the entire
// packet and its connection with the proposed v1 protocol. These helpers
// do not authenticate, encrypt, send, or modify the legacy ping path.
pub(crate) fn experimental_v1_pong_from_authenticated_ping(
    packet: &ZCPacket, local: PeerId, peer: PeerId,
) -> Result<ZCPacket, Error> {
    let header = packet.peer_manager_header()
        .ok_or_else(|| Error::WaitRespError("missing authenticated ping header".to_owned()))?;
    if local == 0 || peer == 0 || local == peer
        || header.from_peer_id.get() != peer || header.to_peer_id.get() != local
        || header.packet_type != PacketType::Ping as u8
        || packet.payload().len() != 4
    {
        return Err(Error::WaitRespError("invalid authenticated ping".to_owned()));
    }
    let mut reply = ZCPacket::new_with_payload(packet.payload());
    reply.fill_peer_manager_hdr(local, peer, PacketType::Pong as u8);
    Ok(reply)
}

#[allow(dead_code)]
fn experimental_v1_pong_sequence_after_authentication(
    packet: &ZCPacket, local: PeerId, peer: PeerId,
) -> Result<u32, Error> {
    let header = packet.peer_manager_header()
        .ok_or_else(|| Error::WaitRespError("missing authenticated pong header".to_owned()))?;
    if local == 0 || peer == 0 || local == peer
        || header.from_peer_id.get() != peer || header.to_peer_id.get() != local
        || header.packet_type != PacketType::Pong as u8
    {
        return Err(Error::WaitRespError("invalid authenticated pong".to_owned()));
    }
    let bytes: [u8; 4] = packet.payload().try_into()
        .map_err(|_| Error::WaitRespError("invalid authenticated pong length".to_owned()))?;
    Ok(u32::from_le_bytes(bytes))
}

struct PingIntervalController {
    throughput: Arc<Throughput>,
    loss_counter: Arc<AtomicU32>,

    interval: Interval,

    logic_time: u64,
    last_send_logic_time: u64,

    backoff_idx: i32,
    max_backoff_idx: i32,

    last_throughput: Throughput,
}

impl std::fmt::Debug for PingIntervalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingIntervalController")
            .field("throughput", &self.throughput)
            .field("loss_counter", &self.loss_counter)
            .field("logic_time", &self.logic_time)
            .field("last_send_logic_time", &self.last_send_logic_time)
            .field("backoff_idx", &self.backoff_idx)
            .field("max_backoff_idx", &self.max_backoff_idx)
            .field("last_throughput", &self.last_throughput)
            .finish()
    }
}

impl PingIntervalController {
    fn new(throughput: Arc<Throughput>, loss_counter: Arc<AtomicU32>) -> Self {
        let last_throughput = (*throughput).clone();

        Self {
            throughput,
            loss_counter,
            interval: interval(Duration::from_secs(1)),
            logic_time: 0,
            last_send_logic_time: 0,

            backoff_idx: 0,
            max_backoff_idx: 5,

            last_throughput,
        }
    }

    async fn tick(&mut self) {
        self.interval.tick().await;
        self.logic_time += 1;
    }

    fn tx_increase(&self) -> bool {
        self.throughput.tx_packets() > self.last_throughput.tx_packets()
    }

    fn rx_increase(&self) -> bool {
        self.throughput.rx_packets() > self.last_throughput.rx_packets()
    }

    fn should_send_ping(&mut self, requested: bool) -> bool {
        if requested || self.loss_counter.load(Ordering::Relaxed) > 0 {
            self.backoff_idx = 0;
        } else if self.tx_increase() && !self.rx_increase() {
            // if tx increase but rx not increase, we should do pingpong more frequently
            self.backoff_idx = 0;
        }

        self.last_throughput = (*self.throughput).clone();

        if (self.logic_time - self.last_send_logic_time) < (1 << self.backoff_idx) {
            return false;
        }

        self.backoff_idx = std::cmp::min(self.backoff_idx + 1, self.max_backoff_idx);

        // use this makes two peers not pingpong at the same time
        if self.backoff_idx > self.max_backoff_idx - 2 && thread_rng().gen_bool(0.2) {
            self.backoff_idx -= 1;
        }

        self.last_send_logic_time = self.logic_time;
        true
    }
}

pub struct PeerConnPinger {
    my_peer_id: PeerId,
    peer_id: PeerId,
    sink: MpscTunnelSender,
    ctrl_sender: broadcast::Sender<ZCPacket>,
    latency_stats: Arc<WindowLatency>,
    loss_rate_stats: Arc<AtomicU32>,
    throughput_stats: Arc<Throughput>,
    context: ArcPeerContext,
    network_name: String,
    tasks: JoinSet<Result<(), TunnelError>>,
}

impl std::fmt::Debug for PeerConnPinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnPinger")
            .field("my_peer_id", &self.my_peer_id)
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

impl PeerConnPinger {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        my_peer_id: PeerId,
        peer_id: PeerId,
        sink: MpscTunnelSender,
        ctrl_sender: broadcast::Sender<ZCPacket>,
        latency_stats: Arc<WindowLatency>,
        loss_rate_stats: Arc<AtomicU32>,
        throughput_stats: Arc<Throughput>,
        context: ArcPeerContext,
        network_name: String,
    ) -> Self {
        Self {
            my_peer_id,
            peer_id,
            sink,
            tasks: JoinSet::new(),
            latency_stats,
            ctrl_sender,
            loss_rate_stats,
            throughput_stats,
            context,
            network_name,
        }
    }

    fn new_ping_packet(my_node_id: PeerId, peer_id: PeerId, seq: u32) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&seq.to_le_bytes());
        packet.fill_peer_manager_hdr(my_node_id, peer_id, PacketType::Ping as u8);
        packet
    }

    async fn do_pingpong_once(
        my_node_id: PeerId,
        peer_id: PeerId,
        sink: &MpscTunnelSender,
        context: &ArcPeerContext,
        network_name: &str,
        receiver: &mut broadcast::Receiver<ZCPacket>,
        seq: u32,
    ) -> Result<u128, Error> {
        // should add seq here. so latency can be calculated more accurately
        let req = Self::new_ping_packet(my_node_id, peer_id, seq);
        let req_len = req.buf_len() as u64;
        sink.send(req).await?;
        context.record_control_tx(network_name, req_len);

        let now = Instant::now();
        // wait until we get a pong packet in ctrl_resp_receiver
        let resp = timeout(Duration::from_secs(2), async {
            loop {
                match receiver.recv().await {
                    Ok(p) => {
                        // Whole-payload extraction: a short or oversized pong
                        // must be skipped, not panic on a slice out of range.
                        let Ok(seq_buf) = p.payload().try_into() else {
                            tracing::debug!("pingpong recv invalid packet, continue");
                            continue;
                        };
                        let resp_seq = u32::from_le_bytes(seq_buf);
                        if resp_seq == seq {
                            break;
                        }
                    }
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "wait ping response error: {:?}",
                            e
                        )));
                    }
                }
            }
            Ok(())
        })
        .await;

        tracing::trace!(?resp, "wait ping response done");

        if resp.is_err() {
            return Err(Error::WaitRespError(
                "wait ping response timeout".to_owned(),
            ));
        }

        if resp.as_ref().unwrap().is_err() {
            return Err(resp.unwrap().err().unwrap());
        }

        Ok(now.elapsed().as_micros())
    }

    pub async fn pingpong(&mut self, ping_requested: Arc<AtomicBool>) {
        let sink = self.sink.clone();
        let context = self.context.clone();
        let network_name = self.network_name.clone();
        let my_node_id = self.my_peer_id;
        let peer_id = self.peer_id;
        let latency_stats = self.latency_stats.clone();

        let (ping_res_sender, mut ping_res_receiver) = tokio::sync::mpsc::channel(100);

        // one with 1% precision
        let loss_rate_stats_1 = WindowLatency::new(100);
        // disconnect the connection if lost 5 pingpong consecutively
        let loss_counter = Arc::new(AtomicU32::new(0));

        let stopped = Arc::new(AtomicU32::new(0));

        // Check for a pending probe on each one-second tick, even during idle backoff.
        let mut pingpong_tasks = JoinSet::new();
        let ctrl_resp_sender = self.ctrl_sender.clone();
        let stopped_clone = stopped.clone();
        let mut controller =
            PingIntervalController::new(self.throughput_stats.clone(), loss_counter.clone());
        self.tasks.spawn(
            async move {
                let mut req_seq = 0;
                loop {
                    controller.tick().await;

                    if stopped_clone.load(Ordering::Relaxed) != 0 {
                        return Ok(());
                    }

                    while pingpong_tasks.len() > 5 {
                        pingpong_tasks.join_next().await;
                    }

                    if !controller.should_send_ping(ping_requested.swap(false, Ordering::Relaxed)) {
                        continue;
                    }

                    tracing::debug!(
                        "pingpong controller send pingpong task, seq: {}, node_id: {}, controller: {:?}",
                        req_seq,
                        my_node_id,
                        controller,
                    );

                    let sink = sink.clone();
                    let context = context.clone();
                    let network_name = network_name.clone();
                    let receiver = ctrl_resp_sender.subscribe();
                    let ping_res_sender = ping_res_sender.clone();
                    pingpong_tasks.spawn(async move {
                        let mut receiver = receiver.resubscribe();
                        let pingpong_once_ret = Self::do_pingpong_once(
                            my_node_id,
                            peer_id,
                            &sink,
                            &context,
                            &network_name,
                            &mut receiver,
                            req_seq,
                        )
                        .await;

                        if let Err(e) = ping_res_sender.send(pingpong_once_ret).await {
                            tracing::info!(?e, "pingpong task send result error, exit..");
                        };
                    });

                    req_seq = req_seq.wrapping_add(1);
                }
            }
            .instrument(tracing::info_span!(
                "pingpong_controller",
                ?my_node_id,
                ?peer_id
            )),
        );

        let throughput = self.throughput_stats.clone();
        let mut last_rx_packets = throughput.rx_packets();

        while let Some(ret) = ping_res_receiver.recv().await {
            if let Ok(lat) = ret {
                latency_stats.record_latency(lat as u32);

                loss_rate_stats_1.record_latency(0);
            } else {
                loss_rate_stats_1.record_latency(1);
                loss_counter.fetch_add(1, Ordering::Relaxed);
            }

            let loss_rate_1: f64 = loss_rate_stats_1.get_latency_us();

            tracing::trace!(
                ?ret,
                ?self,
                ?loss_rate_1,
                "pingpong task recv pingpong_once result"
            );

            let current_rx_packets = throughput.rx_packets();
            if last_rx_packets != current_rx_packets {
                // if we receive some packet from peers, reset the counter to avoid conn close.
                // conn will close only if we have 5 continous round pingpong loss after no packet received.
                loss_counter.store(0, Ordering::Relaxed);
            }

            tracing::debug!(
                "loss_counter: {:?}, loss_rate_1: {}, cur_rx_packets: {}, last_rx: {}, node_id: {}",
                loss_counter,
                loss_rate_1,
                current_rx_packets,
                last_rx_packets,
                my_node_id
            );

            if loss_counter.load(Ordering::Relaxed) >= 5 {
                tracing::warn!(
                    ?ret,
                    ?self,
                    ?loss_rate_1,
                    ?loss_counter,
                    ?last_rx_packets,
                    ?current_rx_packets,
                    "pingpong loss too much pingpong packet and no other ingress packets, closing the connection",
                );
                break;
            }

            last_rx_packets = throughput.rx_packets();
            self.loss_rate_stats
                .store((loss_rate_1 * 100.0) as u32, Ordering::Relaxed);
        }

        stopped.store(1, Ordering::Relaxed);
        ping_res_receiver.close();
    }
}

#[tokio::test]
async fn credential_probe_interrupts_idle_backoff_without_counting_a_loss() {
    let losses = Arc::new(AtomicU32::new(0));
    let mut controller = PingIntervalController::new(Arc::new(Throughput::new()), losses.clone());
    controller.backoff_idx = controller.max_backoff_idx;
    controller.logic_time = 1;
    assert!(!controller.should_send_ping(false));
    assert!(controller.should_send_ping(true));
    assert_eq!(losses.load(Ordering::Relaxed), 0);
    controller.logic_time += 1;
    assert!(!controller.should_send_ping(false));
    controller.logic_time += 1;
    assert!(controller.should_send_ping(false));
}

#[cfg(test)]
mod experimental_v1_ping_tests {
    use super::*;

    fn make(from: PeerId, to: PeerId, kind: PacketType, payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(from, to, kind as u8);
        packet
    }

    #[test]
    fn builds_new_reverse_direction_pong_for_exact_sequence() {
        let original = make(20, 10, PacketType::Ping, &0x12345678u32.to_le_bytes());
        let reply = experimental_v1_pong_from_authenticated_ping(&original, 10, 20).unwrap();
        let hdr = reply.peer_manager_header().unwrap();
        assert_eq!(hdr.from_peer_id.get(), 10);
        assert_eq!(hdr.to_peer_id.get(), 20);
        assert_eq!(hdr.packet_type, PacketType::Pong as u8);
        assert_eq!(experimental_v1_pong_sequence_after_authentication(&reply, 20, 10).unwrap(), 0x12345678);
        assert_eq!(original.peer_manager_header().unwrap().packet_type, PacketType::Ping as u8);
    }

    #[test]
    fn rejects_malformed_wrong_direction_type_or_size() {
        for size in [0, 1, 2, 3, 5, 8] {
            let payload = vec![1u8; size];
            let ping = make(20, 10, PacketType::Ping, &payload);
            assert!(experimental_v1_pong_from_authenticated_ping(&ping, 10, 20).is_err());
            let pong = make(20, 10, PacketType::Pong, &payload);
            assert!(experimental_v1_pong_sequence_after_authentication(&pong, 10, 20).is_err());
        }
        for ping in [
            make(30, 10, PacketType::Ping, &[1; 4]),
            make(20, 11, PacketType::Ping, &[1; 4]),
            make(20, 10, PacketType::Data, &[1; 4]),
        ] { assert!(experimental_v1_pong_from_authenticated_ping(&ping, 10, 20).is_err()); }
        let valid = make(20, 10, PacketType::Ping, &[1; 4]);
        assert!(experimental_v1_pong_from_authenticated_ping(&valid, 0, 20).is_err());
        assert!(experimental_v1_pong_from_authenticated_ping(&valid, 20, 20).is_err());
        let wrong_pong = make(30, 10, PacketType::Pong, &[1; 4]);
        assert!(experimental_v1_pong_sequence_after_authentication(&wrong_pong, 10, 20).is_err());
        let mut malformed = make(20, 10, PacketType::Ping, &[1; 4]);
        malformed.mut_inner().clear();
        assert!(experimental_v1_pong_from_authenticated_ping(&malformed, 10, 20).is_err());
        assert!(experimental_v1_pong_sequence_after_authentication(&malformed, 10, 20).is_err());
    }
}
