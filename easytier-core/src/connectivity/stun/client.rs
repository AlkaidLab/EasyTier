//! Portable STUN clients and NAT classification.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use bytecodec::{DecodeExt as _, EncodeExt as _};
use quanta::Instant;
use rand::seq::IteratorRandom as _;
use stun_codec::{Message, MessageClass, MessageDecoder, MessageEncoder, TransactionId};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    sync::{Mutex, broadcast},
    task::JoinSet,
};
use tracing::{Instrument as _, Level};

use crate::{
    host::dns::{DnsQuery, DnsRecordResolver, DnsResolver},
    proto::common::NatType,
    socket::{
        IpVersion, SocketContext,
        tcp::{TcpBindOptions, TcpConnectOptions, VirtualTcpSocket, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};

use crate::packet::stun::{Attribute, ChangeRequest, tid_to_u32, u32_to_tid};
use stun_codec::rfc5389::methods::BINDING;

pub trait StunSocketRuntime: VirtualUdpSocketFactory + VirtualTcpSocketFactory {}

impl<T> StunSocketRuntime for T where T: VirtualUdpSocketFactory + VirtualTcpSocketFactory {}

pub trait StunDnsRuntime: DnsResolver + DnsRecordResolver {}

impl<T> StunDnsRuntime for T where T: DnsResolver + DnsRecordResolver {}

pub(super) struct HostResolverIter<D: ?Sized> {
    dns: Arc<D>,
    context: SocketContext,
    hostnames: Vec<String>,
    ips: Vec<SocketAddr>,
    max_ip_per_domain: u32,
    use_ipv6: bool,
}

impl<D> HostResolverIter<D>
where
    D: StunDnsRuntime + ?Sized,
{
    pub(super) fn new(
        dns: Arc<D>,
        context: SocketContext,
        hostnames: Vec<String>,
        max_ip_per_domain: u32,
        use_ipv6: bool,
    ) -> Self {
        Self {
            dns,
            context,
            hostnames,
            ips: Vec::new(),
            max_ip_per_domain,
            use_ipv6,
        }
    }

    async fn get_txt_record(&self, domain_name: &str) -> anyhow::Result<Vec<String>> {
        let txt_data = self
            .dns
            .resolve_txt(DnsQuery::new(domain_name, self.context.clone()))
            .await?;
        Ok(txt_data.split_whitespace().map(str::to_owned).collect())
    }

    pub(super) async fn next(&mut self) -> Option<SocketAddr> {
        loop {
            if let Some(addr) = self.ips.pop() {
                return Some(addr);
            }

            if self.hostnames.is_empty() {
                return None;
            }

            let endpoint = self.hostnames.remove(0);
            if let Some(domain_name) = endpoint.strip_prefix("txt:") {
                match self.get_txt_record(domain_name).await {
                    Ok(hosts) => {
                        tracing::info!(
                            ?domain_name,
                            ?hosts,
                            "get txt record success when resolve stun server"
                        );
                        self.hostnames.splice(0..0, hosts);
                    }
                    Err(error) => {
                        tracing::warn!(
                            ?domain_name,
                            ?error,
                            "get txt record failed when resolve stun server"
                        );
                    }
                }
                continue;
            }

            if let Some(addr) = explicit_socket_addr(&endpoint) {
                if addr.is_ipv6() == self.use_ipv6 {
                    return Some(addr);
                }
                continue;
            }

            let Some((host, port)) = host_and_port(&endpoint) else {
                tracing::warn!(?endpoint, "invalid stun server endpoint");
                continue;
            };
            match self
                .dns
                .resolve(DnsQuery::new(host.clone(), self.context.clone()))
                .await
            {
                Ok(ips) => {
                    self.ips = ips
                        .into_iter()
                        .filter(|ip| ip.is_ipv6() == self.use_ipv6)
                        .map(|ip| SocketAddr::new(ip, port))
                        .choose_multiple(&mut rand::thread_rng(), self.max_ip_per_domain as usize);
                }
                Err(error) => {
                    tracing::warn!(?host, ?error, "lookup host for stun failed");
                }
            }
        }
    }
}

fn explicit_socket_addr(endpoint: &str) -> Option<SocketAddr> {
    if let Ok(addr) = endpoint.parse() {
        return Some(addr);
    }
    endpoint
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 3478))
}

fn host_and_port(endpoint: &str) -> Option<(String, u16)> {
    match endpoint.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => {
            Some((host.to_owned(), port.parse::<u16>().ok()?))
        }
        _ => Some((endpoint.to_owned(), 3478)),
    }
}

#[derive(Debug, Clone)]
struct StunPacket {
    data: Vec<u8>,
    addr: SocketAddr,
}

type StunPacketReceiver = broadcast::Receiver<StunPacket>;

#[derive(Debug, Clone, Copy)]
pub(super) struct BindRequestResponse {
    pub(super) local_addr: SocketAddr,
    pub(super) stun_server_addr: SocketAddr,
    pub(super) recv_from_addr: SocketAddr,
    pub(super) mapped_socket_addr: Option<SocketAddr>,
    other_address: Option<SocketAddr>,
    #[allow(dead_code)]
    latency_us: u32,
}

#[derive(Debug, Clone)]
struct StunClient<S> {
    stun_server: SocketAddr,
    resp_timeout: Duration,
    req_repeat: u32,
    socket: Arc<S>,
    stun_packet_receiver: Arc<Mutex<StunPacketReceiver>>,
}

impl<S> StunClient<S>
where
    S: VirtualUdpSocket,
{
    fn new(
        stun_server: SocketAddr,
        socket: Arc<S>,
        stun_packet_receiver: StunPacketReceiver,
    ) -> Self {
        Self {
            stun_server,
            resp_timeout: Duration::from_millis(3000),
            req_repeat: 2,
            socket,
            stun_packet_receiver: Arc::new(Mutex::new(stun_packet_receiver)),
        }
    }

    async fn wait_stun_response(
        &self,
        tids: &[TransactionId],
        stun_host: SocketAddr,
        expected_source: SocketAddr,
    ) -> anyhow::Result<(Message<Attribute>, SocketAddr)> {
        let deadline = tokio::time::Instant::now() + self.resp_timeout;

        let mut rejected_response = false;
        let mut receiver = self.stun_packet_receiver.lock().await;
        loop {
            let packet = match tokio::time::timeout_at(deadline, receiver.recv()).await {
                Ok(packet) => packet?,
                Err(_) if rejected_response => anyhow::bail!("no acceptable STUN binding response"),
                Err(elapsed) => return Err(elapsed.into()),
            };

            // Even a reply from a third port is evidence against silence.
            let mut decoder = MessageDecoder::<Attribute>::new();
            let Ok(Ok(message)) = decoder.decode_from_bytes(&packet.data) else {
                // A damaged body may still have the STUN transaction ID in the header.
                if let Some(id) = packet.data.get(8..20) {
                    rejected_response |= tids.iter().any(|tid| tid.as_bytes() == id);
                }
                continue;
            };

            tracing::trace!(
                data = ?packet.data,
                ?tids,
                remote_addr = ?packet.addr,
                ?stun_host,
                "recv stun response: {message:#?}"
            );

            if message.method() != BINDING || !tids.contains(&message.transaction_id()) {
                continue;
            }

            if message.class() != MessageClass::SuccessResponse
                || packet.addr != expected_source
                || message.attributes().any(|attribute| matches!(
                    attribute, Attribute::ResponseOrigin(origin) if origin.address() != packet.addr
                ))
            {
                rejected_response = true;
                continue;
            }
            return Ok((message, packet.addr));
        }
    }

    fn extract_mapped_addr(message: &Message<Attribute>) -> Option<SocketAddr> {
        message.attributes().find_map(|attribute| match attribute {
            Attribute::MappedAddress(addr) => Some(addr.address()),
            Attribute::XorMappedAddress(addr) => Some(addr.address()),
            Attribute::XorMappedAddress2(addr) => Some(addr.address()),
            _ => None,
        })
    }

    fn extract_other_address(message: &Message<Attribute>) -> Option<SocketAddr> {
        message.attributes().find_map(|attribute| match attribute {
            Attribute::OtherAddress(addr) => Some(addr.address()),
            _ => None,
        })
    }

    #[tracing::instrument(ret, level = Level::TRACE, skip(self))]
    async fn bind_request(
        self,
        change_ip: bool,
        change_port: bool,
        expected_source: SocketAddr,
    ) -> anyhow::Result<BindRequestResponse> {
        let stun_host = self.stun_server;
        let mut tids = Vec::new();
        for _ in 0..self.req_repeat {
            let tid = u32_to_tid(rand::random::<u32>());
            let mut message = Message::<Attribute>::new(MessageClass::Request, BINDING, tid);
            if change_ip || change_port {
                message.add_attribute(ChangeRequest::new(change_ip, change_port));
            }
            let bytes = MessageEncoder::new()
                .encode_into_bytes(message.clone())
                .with_context(|| "encode stun message")?;
            tids.push(tid);
            tracing::trace!(?message, ?bytes, ?tid, "send stun request");
            self.socket.send_to(&bytes, stun_host).await?;
        }

        let now = Instant::now();
        let (message, recv_addr) = self
            .wait_stun_response(&tids, stun_host, expected_source)
            .await?;
        let other_address = Self::extract_other_address(&message);
        let response = BindRequestResponse {
            local_addr: self.socket.local_addr()?,
            stun_server_addr: stun_host,
            recv_from_addr: recv_addr,
            mapped_socket_addr: Self::extract_mapped_addr(&message),
            other_address,
            latency_us: now.elapsed().as_micros() as u32,
        };

        tracing::trace!(
            ?stun_host,
            ?recv_addr,
            ?other_address,
            "finish stun bind request"
        );
        Ok(response)
    }
}

struct StunClientBuilder<S>
where
    S: VirtualUdpSocket,
{
    socket: Arc<S>,
    tasks: JoinSet<()>,
    stun_packets: StunPacketReceiver,
}

impl<S> StunClientBuilder<S>
where
    S: VirtualUdpSocket,
{
    fn new(socket: Arc<S>) -> Self {
        // Only the listener owns a sender. On socket failure all subscribers,
        // including later control probes, must observe closure instead of silence.
        let (sender, stun_packets) = broadcast::channel(1024);
        let mut tasks = JoinSet::new();
        let listener_socket = socket.clone();
        tasks.spawn(
            async move {
                let mut buf = [0; 1620];
                tracing::trace!("start stun packet listener");
                loop {
                    let (len, addr) = match listener_socket.recv_from(&mut buf).await {
                        Ok(packet) => packet,
                        Err(error) => {
                            tracing::error!(kind = ?error.kind(), "STUN UDP receive failed");
                            break;
                        }
                    };
                    let data = buf[..len].to_vec();
                    tracing::trace!(?addr, ?data, "recv udp stun packet");
                    let _ = sender.send(StunPacket { data, addr });
                }
            }
            .instrument(tracing::info_span!("stun_packet_listener")),
        );
        Self {
            socket,
            tasks,
            stun_packets,
        }
    }

    fn new_stun_client(&self, stun_server: SocketAddr) -> StunClient<S> {
        StunClient::new(
            stun_server,
            self.socket.clone(),
            self.stun_packets.resubscribe(),
        )
    }

    async fn stop(&mut self) {
        self.tasks.shutdown().await;
    }
}

impl<S> Drop for StunClientBuilder<S>
where
    S: VirtualUdpSocket,
{
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunTransport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum UdpFiltering {
    #[default]
    Unknown,
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
}

fn classify_filtering(
    ip_and_port: &anyhow::Result<BindRequestResponse>,
    port_only: &anyhow::Result<BindRequestResponse>,
    primary_mapping: Option<SocketAddr>,
    controls_agree: bool,
) -> UdpFiltering {
    let valid = |result: &anyhow::Result<BindRequestResponse>| {
        primary_mapping.is_some()
            && result
                .as_ref()
                .is_ok_and(|response| response.mapped_socket_addr == primary_mapping)
    };
    let timed_out = |result: &anyhow::Result<BindRequestResponse>| {
        result
            .as_ref()
            .is_err_and(|error| error.is::<tokio::time::error::Elapsed>())
    };

    if valid(ip_and_port) {
        UdpFiltering::EndpointIndependent
    } else if controls_agree && timed_out(ip_and_port) && valid(port_only) {
        UdpFiltering::AddressDependent
    } else if controls_agree && timed_out(ip_and_port) && timed_out(port_only) {
        UdpFiltering::AddressAndPortDependent
    } else {
        UdpFiltering::Unknown
    }
}

#[derive(Debug, Clone)]
pub struct StunNatTypeDetectResult {
    transport: StunTransport,
    source_addr: SocketAddr,
    pub(super) stun_resps: Vec<BindRequestResponse>,
    pub(super) extra_bind_test: Option<BindRequestResponse>,
    udp_filtering: UdpFiltering,
}

impl StunNatTypeDetectResult {
    fn new(
        transport: StunTransport,
        source_addr: SocketAddr,
        stun_resps: Vec<BindRequestResponse>,
    ) -> Self {
        Self {
            transport,
            source_addr,
            stun_resps,
            extra_bind_test: None,
            udp_filtering: UdpFiltering::Unknown,
        }
    }

    fn is_open_internet(&self) -> bool {
        self.stun_resps
            .iter()
            .any(|resp| resp.mapped_socket_addr == Some(self.source_addr))
    }

    fn is_no_pat(&self) -> bool {
        self.stun_resps.iter().any(|resp| {
            resp.mapped_socket_addr.map(|addr| addr.port()) == Some(self.source_addr.port())
        })
    }

    fn stun_server_count(&self) -> usize {
        self.stun_resps
            .iter()
            .map(|resp| resp.recv_from_addr)
            .collect::<BTreeSet<_>>()
            .len()
    }

    fn is_cone(&self) -> bool {
        self.stun_resps
            .iter()
            .filter_map(|resp| resp.mapped_socket_addr)
            .collect::<BTreeSet<_>>()
            .len()
            == 1
    }

    fn direct_mappings(&self, same_socket: bool) -> BTreeMap<SocketAddr, SocketAddr> {
        self.stun_resps
            .iter()
            .filter_map(|response| {
                let mapping = response.mapped_socket_addr?;
                if same_socket
                    && (response.local_addr != self.source_addr
                        || mapping.is_ipv4() != self.source_addr.is_ipv4())
                {
                    return None;
                }
                (response.recv_from_addr == response.stun_server_addr)
                    .then_some((response.stun_server_addr, mapping))
            })
            .collect()
    }

    // Local scheduling evidence only. Changing IPs do not imply that unsolicited
    // traffic is accepted. Never promote these observations to cone or NoPAT.
    pub(super) fn has_port_preserving_egress(&self) -> bool {
        if !self.source_addr.is_ipv4() || self.source_addr.port() == 0 {
            return false;
        }
        let mut destinations = BTreeMap::new();
        let mut ips = BTreeSet::new();
        for response in &self.stun_resps {
            let server = response.stun_server_addr;
            if response.recv_from_addr != server {
                continue; // UDP filtering test, not a direct mapping.
            }
            let Some(mapped) = response.mapped_socket_addr else {
                return false;
            };
            if response.local_addr != self.source_addr
                || !server.is_ipv4()
                || !mapped.is_ipv4()
                || mapped.ip().is_unspecified()
                || mapped.ip().is_multicast()
                || mapped.ip().is_loopback()
                || mapped.port() != self.source_addr.port()
            {
                return false;
            }
            if let Some(previous) = destinations.insert(server.ip(), mapped.ip())
                && previous != mapped.ip()
            {
                return false; // Inconsistent even for the same destination IP.
            }
            ips.insert(mapped.ip());
        }
        ips.len() > 1
    }

    fn nat_type_udp(&self) -> NatType {
        self.classify_udp_mappings(&self.direct_mappings(false))
    }

    fn classify_udp_mappings(&self, mappings: &BTreeMap<SocketAddr, SocketAddr>) -> NatType {
        let distinct = mappings.values().collect::<BTreeSet<_>>();
        if distinct.len() > 1 {
            if self.public_ips().len() == 1
                && self.max_port() - self.min_port() <= 15
                && let Some(extra) = self
                    .extra_bind_test
                    .and_then(|extra| extra.mapped_socket_addr)
                && self.public_ips().first() == Some(&extra.ip())
            {
                let max_diff = extra.port().saturating_sub(self.max_port());
                let min_diff = self.min_port().saturating_sub(extra.port());
                if (1..100).contains(&max_diff) {
                    return NatType::SymmetricEasyInc;
                }
                if (1..100).contains(&min_diff) {
                    return NatType::SymmetricEasyDec;
                }
            }
            return NatType::Symmetric;
        }

        if distinct.is_empty()
            || mappings
                .keys()
                .map(|addr| addr.ip())
                .collect::<BTreeSet<_>>()
                .len()
                < 2
        {
            return NatType::Unknown;
        }

        match self.udp_filtering {
            UdpFiltering::EndpointIndependent if self.is_open_internet() => NatType::OpenInternet,
            UdpFiltering::EndpointIndependent if self.is_no_pat() => NatType::NoPat,
            UdpFiltering::EndpointIndependent => NatType::FullCone,
            UdpFiltering::AddressDependent => NatType::Restricted,
            UdpFiltering::AddressAndPortDependent => NatType::PortRestricted,
            UdpFiltering::Unknown => NatType::Unknown,
        }
    }

    fn nat_type_tcp(&self) -> NatType {
        if self.is_open_internet() {
            return NatType::OpenInternet;
        }
        if self.stun_server_count() < 2 || self.stun_resps.is_empty() {
            return NatType::Unknown;
        }
        if self.is_cone() {
            if self.is_no_pat() {
                NatType::NoPat
            } else {
                NatType::FullCone
            }
        } else {
            NatType::Symmetric
        }
    }

    // Count only comparable responses. A changed reply source tests UDP filtering,
    // and a different local endpoint can have a different mapping on the same NAT.
    fn mapping_counts(&self) -> (usize, usize, usize) {
        let mappings = self.direct_mappings(true);
        let ips = mappings
            .values()
            .map(|m| m.ip())
            .collect::<BTreeSet<_>>()
            .len();
        let ports = mappings
            .values()
            .map(|m| m.port())
            .collect::<BTreeSet<_>>()
            .len();
        let preserved = mappings
            .values()
            .filter(|m| m.port() == self.source_addr.port())
            .count();
        (ips, ports, preserved)
    }

    pub(super) fn log_nat_evidence(&self) {
        if !tracing::event_enabled!(target: "easytier_stun_nat", tracing::Level::INFO) {
            return;
        }
        let (egress_ips, mapped_ports, port_preserving) = self.mapping_counts();
        let udp = (self.transport == StunTransport::Udp).then(|| self.direct_mappings(false));
        let nat_type = match &udp {
            Some(mappings) => self.classify_udp_mappings(mappings),
            None => self.nat_type_tcp(),
        };
        tracing::info!(
            target: "easytier_stun_nat",
            transport = ?self.transport,
            ipv6 = self.source_addr.is_ipv6(),
            egress_ips, mapped_ports, port_preserving,
            multi_egress_port_preserved = self.has_port_preserving_egress(),
            ?nat_type,
            "mapping_sample"
        );
        if let Some(mappings) = udp {
            tracing::info!(
                target: "easytier_stun_nat",
                endpoints = mappings.len(),
                destination_ips = mappings.keys().map(|addr| addr.ip()).collect::<BTreeSet<_>>().len(),
                mappings = mappings.values().collect::<BTreeSet<_>>().len(),
                filtering = ?self.udp_filtering,
                ?nat_type,
                "udp_nat_sample"
            );
        }
    }

    pub fn nat_type(&self) -> NatType {
        match self.transport {
            StunTransport::Udp => self.nat_type_udp(),
            StunTransport::Tcp => self.nat_type_tcp(),
        }
    }

    pub fn public_ips(&self) -> Vec<IpAddr> {
        self.stun_resps
            .iter()
            .filter_map(|resp| resp.mapped_socket_addr.map(|addr| addr.ip()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn collect_available_stun_server(&self) -> Vec<SocketAddr> {
        let mut servers = Vec::new();
        for response in &self.stun_resps {
            if !servers.contains(&response.stun_server_addr) {
                servers.push(response.stun_server_addr);
            }
        }
        servers
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.source_addr
    }

    pub fn extend_result(&mut self, other: Self) {
        self.stun_resps.extend(other.stun_resps);
    }

    pub fn min_port(&self) -> u16 {
        self.stun_resps
            .iter()
            .filter_map(|response| response.mapped_socket_addr.map(|addr| addr.port()))
            .min()
            .unwrap_or(0)
    }

    pub fn max_port(&self) -> u16 {
        self.stun_resps
            .iter()
            .filter_map(|response| response.mapped_socket_addr.map(|addr| addr.port()))
            .max()
            .unwrap_or(u16::MAX)
    }

    pub fn usable_stun_resp_count(&self) -> usize {
        self.stun_resps
            .iter()
            .filter(|response| response.mapped_socket_addr.is_some())
            .count()
    }
}

pub struct UdpNatTypeDetector<R, D: ?Sized> {
    runtime: Arc<R>,
    dns: Arc<D>,
    socket_context: SocketContext,
    stun_server_hosts: Vec<String>,
    max_ip_per_domain: u32,
}

impl<R, D> UdpNatTypeDetector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    pub fn new(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        stun_server_hosts: Vec<String>,
        max_ip_per_domain: u32,
    ) -> Self {
        Self {
            runtime,
            dns,
            socket_context,
            stun_server_hosts,
            max_ip_per_domain,
        }
    }

    pub(super) async fn get_extra_bind_result(
        &self,
        source_port: u16,
        stun_server: SocketAddr,
    ) -> anyhow::Result<BindRequestResponse> {
        let socket = self
            .runtime
            .bind_udp(stun_udp_bind_options(
                self.socket_context.clone(),
                IpVersion::V4,
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), source_port),
            ))
            .await?;
        udp_bind_request(socket, stun_server).await
    }

    pub async fn detect_nat_type(
        &self,
        source_port: u16,
    ) -> anyhow::Result<StunNatTypeDetectResult> {
        let socket = self
            .runtime
            .bind_udp(stun_udp_bind_options(
                self.socket_context.clone(),
                IpVersion::V4,
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), source_port),
            ))
            .await?;
        self.detect_nat_type_with_socket(socket).await
    }

    #[tracing::instrument(skip(self, socket))]
    pub async fn detect_nat_type_with_socket(
        &self,
        socket: Arc<<R as VirtualUdpSocketFactory>::Socket>,
    ) -> anyhow::Result<StunNatTypeDetectResult> {
        let mut resolver = HostResolverIter::new(
            self.dns.clone(),
            self.socket_context.clone().with_ip_version(IpVersion::V4),
            self.stun_server_hosts.clone(),
            self.max_ip_per_domain,
            false,
        );
        let mut stun_servers = Vec::new();
        while let Some(addr) = resolver.next().await {
            stun_servers.push(addr);
        }

        let client_builder = StunClientBuilder::new(socket.clone());
        let stun_servers: BTreeSet<_> = stun_servers.into_iter().collect();
        let mut tasks = JoinSet::new();
        for &server in &stun_servers {
            tasks.spawn(
                client_builder
                    .new_stun_client(server)
                    .bind_request(false, false, server),
            );
        }

        let mut result =
            StunNatTypeDetectResult::new(StunTransport::Udp, socket.local_addr()?, Vec::new());
        while let Some(response) = tasks.join_next().await {
            if let Ok(Ok(response)) = response
                && response.mapped_socket_addr.is_some()
            {
                result.stun_resps.push(response);
            }
        }

        // Distinct mappings already establish endpoint-dependent mapping.
        // Otherwise a behavior server can add mapping samples and separate
        // filtering evidence, before any probes contact its alternate IP.
        let primaries = result.stun_resps.clone();
        let mut contacted = stun_servers;
        let mut attempts = 0;
        for primary in primaries {
            if attempts == 2 || result.nat_type_udp() != NatType::Unknown {
                break;
            }
            let server = primary.stun_server_addr;
            let Some(alternate) = primary.other_address else {
                continue;
            };
            if !is_disjoint_alternate(server, alternate, &contacted) {
                continue;
            }
            attempts += 1;
            let other_port = SocketAddr::new(server.ip(), alternate.port());
            let other_ip = SocketAddr::new(alternate.ip(), server.port());
            contacted.extend([alternate, other_ip, other_port]);

            let (both, port_only) = tokio::join!(
                client_builder
                    .new_stun_client(server)
                    .bind_request(true, true, alternate),
                client_builder
                    .new_stun_client(server)
                    .bind_request(false, true, other_port),
            );

            let (recheck, alternate_control, other_ip_control, other_port_control) = tokio::join!(
                client_builder
                    .new_stun_client(server)
                    .bind_request(false, false, server),
                client_builder
                    .new_stun_client(alternate)
                    .bind_request(false, false, alternate),
                client_builder
                    .new_stun_client(other_ip)
                    .bind_request(false, false, other_ip),
                client_builder
                    .new_stun_client(other_port)
                    .bind_request(false, false, other_port),
            );
            let rechecked_mapping = recheck.as_ref().ok().and_then(|r| r.mapped_socket_addr);
            if rechecked_mapping.is_some() && rechecked_mapping != primary.mapped_socket_addr {
                // Mapping changed over time on the same destination. Keep the first round.
                break;
            }
            let verified_pair = rechecked_mapping.is_some()
                && recheck
                    .as_ref()
                    .is_ok_and(|r| r.other_address == Some(alternate))
                && alternate_control.as_ref().is_ok_and(|response| {
                    response.mapped_socket_addr.is_some() && response.other_address == Some(server)
                });
            let controls_agree = verified_pair
                && other_port_control
                    .as_ref()
                    .is_ok_and(|response| response.mapped_socket_addr.is_some());
            result.udp_filtering = classify_filtering(
                &both,
                &port_only,
                primary.mapped_socket_addr,
                controls_agree,
            );
            if matches!(
                result.udp_filtering,
                UdpFiltering::AddressDependent | UdpFiltering::AddressAndPortDependent
            ) {
                // The controls have now opened the paths to the alternate sources.
                // Only use an earlier timeout if the server can actually change source.
                let confirm_change = |change_ip, source| {
                    let client = client_builder.new_stun_client(server);
                    async move {
                        client
                            .bind_request(change_ip, true, source)
                            .await
                            .is_ok_and(|response| {
                                response.mapped_socket_addr == primary.mapped_socket_addr
                            })
                    }
                };
                let (both_supported, port_supported) =
                    tokio::join!(confirm_change(true, alternate), async {
                        port_only.is_ok() || confirm_change(false, other_port).await
                    },);
                if !both_supported || !port_supported {
                    result.udp_filtering = UdpFiltering::Unknown;
                }
            }
            if verified_pair {
                result.stun_resps.extend(
                    [alternate_control, other_ip_control, other_port_control]
                        .into_iter()
                        .filter_map(Result::ok)
                        .filter(|response| response.mapped_socket_addr.is_some()),
                );
            }
        }

        Ok(result)
    }
}

fn is_disjoint_alternate(
    primary: SocketAddr,
    alternate: SocketAddr,
    contacted: &BTreeSet<SocketAddr>,
) -> bool {
    let (SocketAddr::V4(primary), SocketAddr::V4(alternate)) = (primary, alternate) else {
        return false;
    };
    let ip = alternate.ip();
    let [first, second, ..] = ip.octets();
    alternate.port() != 0
        && primary.ip() != ip
        && primary.port() != alternate.port()
        && first != 0
        && first < 224
        && !ip.is_link_local()
        && (!ip.is_loopback() || primary.ip().is_loopback())
        && (!ip.is_private() || primary.ip().is_private())
        && (!(first == 100 && (64..=127).contains(&second))
            || primary.ip().octets()[0] == 100 && (64..=127).contains(&primary.ip().octets()[1]))
        && !contacted.iter().any(|addr| addr.ip() == IpAddr::V4(*ip))
        && !contacted.contains(&SocketAddr::new(
            IpAddr::V4(*primary.ip()),
            alternate.port(),
        ))
}

pub(super) async fn udp_bind_request<S>(
    socket: Arc<S>,
    stun_server: SocketAddr,
) -> anyhow::Result<BindRequestResponse>
where
    S: VirtualUdpSocket,
{
    let mut clients = StunClientBuilder::new(socket);
    let result = clients
        .new_stun_client(stun_server)
        .bind_request(false, false, stun_server)
        .await;
    clients.stop().await;
    result
}

pub(super) fn stun_udp_bind_options(
    context: SocketContext,
    ip_version: IpVersion,
    local_addr: SocketAddr,
) -> UdpBindOptions {
    UdpBindOptions::stun_probe()
        .with_context(context.with_ip_version(ip_version))
        .with_local_addr(Some(local_addr))
}

struct TcpStunClient<R> {
    runtime: Arc<R>,
    socket_context: SocketContext,
    stun_server: SocketAddr,
    conn_timeout: Duration,
    io_timeout: Duration,
    source_port: u16,
}

impl<R> TcpStunClient<R>
where
    R: StunSocketRuntime,
{
    fn new(
        runtime: Arc<R>,
        socket_context: SocketContext,
        stun_server: SocketAddr,
        source_port: u16,
    ) -> Self {
        Self {
            runtime,
            socket_context,
            stun_server,
            conn_timeout: Duration::from_millis(1500),
            io_timeout: Duration::from_millis(3000),
            source_port,
        }
    }

    fn extract_mapped_addr(message: &Message<Attribute>) -> Option<SocketAddr> {
        message.attributes().find_map(|attribute| match attribute {
            Attribute::MappedAddress(addr) => Some(addr.address()),
            Attribute::XorMappedAddress(addr) => Some(addr.address()),
            _ => None,
        })
    }

    fn message_size_from_header(header: &[u8; 20]) -> anyhow::Result<usize> {
        if (header[0] & 0b1100_0000) != 0 {
            anyhow::bail!("invalid stun message type")
        }
        let message_len = u16::from_be_bytes([header[2], header[3]]) as usize;
        if !message_len.is_multiple_of(4) {
            anyhow::bail!("invalid stun message length")
        }
        let total = 20usize
            .checked_add(message_len)
            .context("invalid stun message size")?;
        if total > 4096 {
            anyhow::bail!("stun message too large")
        }
        Ok(total)
    }

    async fn tcp_read_stun_message<S>(
        stream: &mut S,
        timeout: Duration,
    ) -> anyhow::Result<Message<Attribute>>
    where
        S: AsyncRead + Unpin,
    {
        let mut header = [0u8; 20];
        tokio::time::timeout(timeout, stream.read_exact(&mut header)).await??;
        let total_size = Self::message_size_from_header(&header)?;
        let mut buf = vec![0u8; total_size];
        buf[..20].copy_from_slice(&header);
        if total_size > 20 {
            tokio::time::timeout(timeout, stream.read_exact(&mut buf[20..])).await??;
        }

        let mut decoder = MessageDecoder::<Attribute>::new();
        let Ok(message) = decoder
            .decode_from_bytes(&buf)
            .with_context(|| "decode tcp stun message")?
        else {
            anyhow::bail!("invalid stun message")
        };
        Ok(message)
    }

    async fn connect(&self) -> anyhow::Result<<R as VirtualTcpSocketFactory>::Socket> {
        let (bind_addr, ip_version) = match self.stun_server {
            SocketAddr::V4(_) => (
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), self.source_port),
                IpVersion::V4,
            ),
            SocketAddr::V6(_) => (
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), self.source_port),
                IpVersion::V6,
            ),
        };
        let bind = TcpBindOptions::default()
            .with_context(self.socket_context.clone().with_ip_version(ip_version))
            .with_local_addr(Some(bind_addr))
            .with_reuse_addr(true)
            .with_reuse_port(true)
            .with_only_v6(bind_addr.is_ipv6());
        tokio::time::timeout(
            self.conn_timeout,
            self.runtime.connect_tcp(
                TcpConnectOptions::stun_probe(self.stun_server, bind_addr).with_bind(bind),
            ),
        )
        .await?
    }

    #[tracing::instrument(ret, level = Level::TRACE, skip(self))]
    async fn bind_request(self) -> anyhow::Result<BindRequestResponse> {
        let mut stream = self.connect().await?;
        let local_addr = stream.local_addr()?;
        let stun_host = self.stun_server;
        let tid = rand::random::<u32>();
        let message = Message::<Attribute>::new(MessageClass::Request, BINDING, u32_to_tid(tid));
        let bytes = MessageEncoder::new()
            .encode_into_bytes(message)
            .with_context(|| "encode tcp stun message")?;
        tokio::time::timeout(self.io_timeout, stream.write_all(&bytes)).await??;

        let now = Instant::now();
        let message = Self::tcp_read_stun_message(&mut stream, self.io_timeout).await?;
        if message.class() != MessageClass::SuccessResponse
            || message.method() != BINDING
            || tid_to_u32(&message.transaction_id()) != tid
        {
            anyhow::bail!("unexpected stun response")
        }

        Ok(BindRequestResponse {
            local_addr,
            stun_server_addr: stun_host,
            recv_from_addr: stun_host,
            mapped_socket_addr: Self::extract_mapped_addr(&message),
            other_address: None,
            latency_us: now.elapsed().as_micros() as u32,
        })
    }
}

pub(super) async fn tcp_bind_request<R>(
    runtime: Arc<R>,
    socket_context: SocketContext,
    stun_server: SocketAddr,
    source_port: u16,
) -> anyhow::Result<BindRequestResponse>
where
    R: StunSocketRuntime,
{
    TcpStunClient::new(runtime, socket_context, stun_server, source_port)
        .bind_request()
        .await
}

pub struct TcpNatTypeDetector<R, D: ?Sized> {
    runtime: Arc<R>,
    dns: Arc<D>,
    socket_context: SocketContext,
    stun_server_hosts: Vec<String>,
    max_ip_per_domain: u32,
}

impl<R, D> TcpNatTypeDetector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    pub fn new(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        stun_server_hosts: Vec<String>,
        max_ip_per_domain: u32,
    ) -> Self {
        Self {
            runtime,
            dns,
            socket_context,
            stun_server_hosts,
            max_ip_per_domain,
        }
    }

    #[tracing::instrument(skip(self))]
    pub async fn detect_nat_type(
        &self,
        source_port: u16,
    ) -> anyhow::Result<StunNatTypeDetectResult> {
        let mut resolver = HostResolverIter::new(
            self.dns.clone(),
            self.socket_context.clone().with_ip_version(IpVersion::V4),
            self.stun_server_hosts.clone(),
            self.max_ip_per_domain,
            false,
        );
        let mut stun_servers = Vec::new();
        while let Some(addr) = resolver.next().await {
            stun_servers.push(addr);
        }

        let mut responses = Vec::new();
        let mut source_addr = None;
        let mut selected_source_port = (source_port != 0).then_some(source_port);
        for server in stun_servers {
            let response = TcpStunClient::new(
                self.runtime.clone(),
                self.socket_context.clone(),
                server,
                selected_source_port.unwrap_or(0),
            )
            .bind_request()
            .await;
            if let Ok(response) = response {
                if selected_source_port.is_none() {
                    selected_source_port = Some(response.local_addr.port());
                }
                source_addr.get_or_insert(response.local_addr);
                responses.push(response);
                if responses.len() >= 3 {
                    break;
                }
            }
        }

        let source_addr = source_addr.context("no TCP STUN response")?;
        Ok(StunNatTypeDetectResult::new(
            StunTransport::Tcp,
            source_addr,
            responses,
        ))
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use crate::host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord};

    use super::*;

    struct EmptyDns;

    #[async_trait]
    impl DnsResolver for EmptyDns {
        async fn resolve(&self, _query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            Ok(Vec::new())
        }
    }

    #[async_trait]
    impl DnsRecordResolver for EmptyDns {
        async fn resolve_txt(&self, _query: DnsQuery) -> anyhow::Result<String> {
            Ok(String::new())
        }

        async fn resolve_srv(&self, _query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
            Ok(Vec::new())
        }
    }

    fn response(server: &str, mapped: &str) -> BindRequestResponse {
        let server = server.parse().unwrap();
        BindRequestResponse {
            local_addr: "192.168.1.2:41000".parse().unwrap(),
            stun_server_addr: server,
            recv_from_addr: server,
            mapped_socket_addr: Some(mapped.parse().unwrap()),
            other_address: None,
            latency_us: 0,
        }
    }

    #[test]
    fn mapping_evidence_distinguishes_egress_changes_from_port_changes() {
        let a = response("192.0.2.1:3478", "203.0.113.1:41000");
        let b = response("192.0.2.2:3478", "203.0.113.2:41000");
        let c = response("192.0.2.2:3478", "203.0.113.1:43000");
        let mut sample = StunNatTypeDetectResult::new(StunTransport::Udp, a.local_addr, vec![a, b]);
        assert_eq!(sample.mapping_counts(), (2, 1, 2));
        sample.stun_resps.push(c);
        assert_eq!(sample.mapping_counts(), (1, 2, 1));
        sample.transport = StunTransport::Tcp;
        assert_eq!(sample.mapping_counts(), (1, 2, 1));
    }

    #[test]
    fn preserved_port_across_egress_ips_is_not_evidence_of_filtering() {
        let a = response("192.0.2.1:3478", "203.0.113.1:41000");
        let b = response("192.0.2.2:3478", "203.0.113.2:41000");
        let mut filter = response("192.0.2.3:3478", "203.0.113.3:43210");
        filter.recv_from_addr.set_port(3479);
        for transport in [StunTransport::Tcp, StunTransport::Udp] {
            let s = StunNatTypeDetectResult::new(transport, a.local_addr, vec![a, b, a, filter]);
            assert!(s.has_port_preserving_egress());
            assert_eq!(s.nat_type(), NatType::Symmetric);
            assert_eq!(s.udp_filtering, UdpFiltering::Unknown);
        }
    }

    #[test]
    fn multi_egress_requires_consistent_direct_samples_on_the_same_endpoint() {
        let a = response("192.0.2.1:3478", "203.0.113.1:41000");
        let b = response("192.0.2.2:3478", "203.0.113.2:41000");
        let mut other = b;
        other.local_addr.set_port(41100);
        let mut missing = b;
        missing.mapped_socket_addr = None;
        let mut filter = b;
        filter.recv_from_addr.set_port(3479);
        for responses in [
            vec![a, a],
            vec![a, other],
            vec![a, filter],
            vec![a, b, missing],
            vec![a, response("192.0.2.1:3479", "203.0.113.2:41000")],
            vec![a, response("192.0.2.2:3478", "203.0.113.1:41000")],
            vec![a, b, response("192.0.2.2:3478", "203.0.113.3:41000")],
            vec![a, b, response("192.0.2.3:3478", "203.0.113.3:41001")],
            vec![a, response("192.0.2.2:3478", "[2001:db8::1]:41000")],
            vec![
                response("192.0.2.1:3478", "203.0.113.1:42000"),
                response("192.0.2.2:3478", "203.0.113.2:42000"),
            ],
        ] {
            let s = StunNatTypeDetectResult::new(StunTransport::Tcp, a.local_addr, responses);
            assert!(!s.has_port_preserving_egress());
        }
    }

    #[test]
    fn mapping_evidence_excludes_unrelated_sockets_and_filtering_probes() {
        let a = response("192.0.2.1:3478", "203.0.113.1:44000");
        let mut other = response("192.0.2.2:3478", "203.0.113.2:42000");
        other.local_addr.set_port(45000);
        let mut changed = response("192.0.2.3:3478", "203.0.113.3:46000");
        changed.recv_from_addr.set_port(3479);
        let v6 = response("192.0.2.4:3478", "[2001:db8::1]:48000");
        let sample = StunNatTypeDetectResult::new(
            StunTransport::Udp,
            a.local_addr,
            vec![a, other, changed, v6],
        );
        assert_eq!(sample.mapping_counts(), (1, 1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_udp_listener_does_not_leave_stun_clients_waiting_for_timeouts() {
        struct FailedSocket;

        #[async_trait]
        impl VirtualUdpSocket for FailedSocket {
            fn local_addr(&self) -> std::io::Result<SocketAddr> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 41000)))
            }

            async fn send_to(&self, data: &[u8], _: SocketAddr) -> std::io::Result<usize> {
                Ok(data.len())
            }

            async fn recv_from(&self, _: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
                Err(std::io::ErrorKind::ConnectionReset.into())
            }
        }

        let server = SocketAddr::from(([192, 0, 2, 1], 3478));
        let builder = StunClientBuilder::new(Arc::new(FailedSocket));
        let start = tokio::time::Instant::now();
        // Cover both an in-flight request and a subscriber created after failure.
        for _ in 0..2 {
            let err = builder
                .new_stun_client(server)
                .bind_request(false, false, server)
                .await
                .unwrap_err();
            assert!(!err.is::<tokio::time::error::Elapsed>());
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn changed_source_rejects_a_third_port_but_allows_a_valid_retry() {
        use crate::host::testkit::TestUdpSocket;

        let server = SocketAddr::from(([192, 0, 2, 1], 3478));
        let expected = SocketAddr::new(server.ip(), 3479);
        let third = SocketAddr::new(server.ip(), 3480);
        let tids = [u32_to_tid(1), u32_to_tid(2)];
        for (first, retry) in [(u32_to_tid(3), false), (tids[0], false), (tids[0], true)] {
            let (sender, receiver) = broadcast::channel(4);
            let client = StunClient::new(server, Arc::new(TestUdpSocket(server)), receiver);
            let send = |addr, tid| {
                let msg = Message::<Attribute>::new(MessageClass::SuccessResponse, BINDING, tid);
                sender
                    .send(StunPacket {
                        data: MessageEncoder::new().encode_into_bytes(msg).unwrap(),
                        addr,
                    })
                    .unwrap();
            };
            send(third, first);
            if retry {
                send(expected, tids[1]);
            }
            let result = client.wait_stun_response(&tids, server, expected).await;
            if retry {
                assert_eq!(result.unwrap().1, expected);
            } else {
                assert_eq!(
                    result.unwrap_err().is::<tokio::time::error::Elapsed>(),
                    !tids.contains(&first)
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn truncated_binding_body_only_invalidates_the_matching_transaction() {
        use crate::host::testkit::TestUdpSocket;
        use stun_codec::rfc5389::attributes::XorMappedAddress;

        let server = SocketAddr::from(([192, 0, 2, 1], 3478));
        let tid = u32_to_tid(1);
        for id in [tid, u32_to_tid(2)] {
            let (tx, rx) = broadcast::channel(1);
            let client = StunClient::new(server, Arc::new(TestUdpSocket(server)), rx);
            let mut message = Message::<Attribute>::new(MessageClass::SuccessResponse, BINDING, id);
            message.add_attribute(XorMappedAddress::new(server));
            let mut data = MessageEncoder::new().encode_into_bytes(message).unwrap();
            data.pop();
            tx.send(StunPacket { data, addr: server }).unwrap();
            let error = client
                .wait_stun_response(&[tid], server, server)
                .await
                .unwrap_err();
            assert_eq!(error.is::<tokio::time::error::Elapsed>(), id != tid);
        }
    }

    #[tokio::test]
    async fn rejected_binding_response_does_not_mask_a_valid_retry_or_count_as_silence() {
        use crate::host::testkit::TestUdpSocket;

        let server: SocketAddr = "192.0.2.1:3478".parse().unwrap();
        let tids = [u32_to_tid(1), u32_to_tid(2)];
        for valid_retry in [false, true] {
            let (sender, receiver) = broadcast::channel(4);
            let mut client = StunClient::new(server, Arc::new(TestUdpSocket(server)), receiver);
            client.resp_timeout = Duration::from_millis(10);
            let send = |class, tid| {
                let message = Message::<Attribute>::new(class, BINDING, tid);
                sender
                    .send(StunPacket {
                        data: MessageEncoder::new().encode_into_bytes(message).unwrap(),
                        addr: server,
                    })
                    .unwrap();
            };
            send(MessageClass::ErrorResponse, tids[0]);
            if valid_retry {
                send(MessageClass::SuccessResponse, tids[1]);
            }
            let result = client.wait_stun_response(&tids, server, server).await;
            if valid_retry {
                assert_eq!(result.unwrap().0.transaction_id(), tids[1]);
            } else {
                assert!(!result.unwrap_err().is::<tokio::time::error::Elapsed>());
            }
        }
    }

    #[test]
    fn two_equal_basic_mappings_do_not_prove_filtering() {
        let samples = vec![
            response("8.8.8.8:3478", "1.2.3.4:53000"),
            response("9.9.9.9:3478", "1.2.3.4:53000"),
        ];
        let mut result =
            StunNatTypeDetectResult::new(StunTransport::Udp, samples[0].local_addr, samples);
        assert_eq!(result.nat_type(), NatType::Unknown);
        result.udp_filtering = UdpFiltering::AddressAndPortDependent;
        assert_eq!(result.nat_type(), NatType::PortRestricted);
        result.stun_resps[1].stun_server_addr = result.stun_resps[0].stun_server_addr;
        result.stun_resps[1].recv_from_addr = result.stun_resps[0].recv_from_addr;
        assert_eq!(result.nat_type(), NatType::Unknown);
    }

    #[test]
    fn equal_observer_ports_do_not_override_different_peer_mappings() {
        let first = response("192.0.2.1:3478", "203.0.113.1:64185");
        let second = response("192.0.2.2:3478", "203.0.113.1:64185");
        let a = response("192.0.2.3:3479", "203.0.113.1:64195");
        let b = response("192.0.2.3:3478", "203.0.113.1:64160");
        let mut sample =
            StunNatTypeDetectResult::new(StunTransport::Udp, first.local_addr, vec![first, second]);
        assert_eq!(sample.nat_type(), NatType::Unknown);
        sample.stun_resps.extend([a, b, a, b, first, second]);
        assert_eq!(sample.mapping_counts(), (1, 3, 0));
        assert_eq!(sample.nat_type(), NatType::Symmetric);
        assert!(!sample.has_port_preserving_egress());
    }

    #[test]
    fn differing_mappings_for_distinct_destinations_prove_symmetric() {
        let samples = vec![
            response("8.8.8.8:3478", "1.2.3.4:53000"),
            response("8.8.8.8:3479", "1.2.3.4:53100"),
        ];
        let result =
            StunNatTypeDetectResult::new(StunTransport::Udp, samples[0].local_addr, samples);
        assert_eq!(result.nat_type(), NatType::Symmetric);
    }

    #[tokio::test]
    async fn filtering_requires_matching_success_or_controlled_timeout() {
        let valid = Ok(response("8.8.8.8:3478", "1.2.3.4:53000"));
        let mapping = valid.as_ref().unwrap().mapped_socket_addr;
        let timeout: anyhow::Result<BindRequestResponse> = Err(tokio::time::timeout(
            Duration::ZERO,
            std::future::pending::<BindRequestResponse>(),
        )
        .await
        .unwrap_err()
        .into());
        let ignored = Err(anyhow::anyhow!(
            "STUN server did not use the requested response origin"
        ));
        let wrong_mapping = Ok(response("8.8.8.8:3478", "1.2.3.4:53001"));
        assert_eq!(
            classify_filtering(&valid, &timeout, mapping, false),
            UdpFiltering::EndpointIndependent
        );
        assert_eq!(
            classify_filtering(&wrong_mapping, &timeout, mapping, true),
            UdpFiltering::Unknown
        );
        assert_eq!(
            classify_filtering(&timeout, &valid, mapping, true),
            UdpFiltering::AddressDependent
        );
        assert_eq!(
            classify_filtering(&timeout, &timeout, mapping, true),
            UdpFiltering::AddressAndPortDependent
        );
        assert_eq!(
            classify_filtering(&timeout, &timeout, mapping, false),
            UdpFiltering::Unknown
        );
        assert_eq!(
            classify_filtering(&ignored, &valid, mapping, true),
            UdpFiltering::Unknown
        );
    }

    #[test]
    fn filtering_requires_an_uncontacted_alternate_endpoint() {
        let primary = "8.8.8.8:3478".parse().unwrap();
        let alternate = "9.9.9.9:3479".parse().unwrap();
        let mut contacted = BTreeSet::from([primary]);
        assert!(is_disjoint_alternate(primary, alternate, &contacted));
        assert!(!is_disjoint_alternate(
            primary,
            "192.168.1.1:3479".parse().unwrap(),
            &contacted
        ));
        contacted.insert("9.9.9.9:3478".parse().unwrap());
        assert!(!is_disjoint_alternate(primary, alternate, &contacted));
    }

    #[test]
    fn explicit_endpoints_keep_ports_and_default_bare_ips() {
        assert_eq!(
            explicit_socket_addr("127.0.0.1:5555"),
            Some("127.0.0.1:5555".parse().unwrap())
        );
        assert_eq!(
            explicit_socket_addr("[::1]:5555"),
            Some("[::1]:5555".parse().unwrap())
        );
        assert_eq!(
            explicit_socket_addr("2001:db8::1"),
            Some("[2001:db8::1]:3478".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn invalid_endpoint_does_not_hide_later_servers() {
        let mut resolver = HostResolverIter::new(
            Arc::new(EmptyDns),
            SocketContext::default(),
            vec![
                "bad.example:not-a-port".to_owned(),
                "127.0.0.1:3478".to_owned(),
            ],
            1,
            false,
        );

        assert_eq!(
            resolver.next().await,
            Some("127.0.0.1:3478".parse().unwrap())
        );
    }

    #[test]
    fn stun_udp_bind_request_preserves_context_and_family() {
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(crate::socket::NetNamespace::new("instance-a")));
        let local_addr = "0.0.0.0:0".parse().unwrap();

        let options = stun_udp_bind_options(context, IpVersion::V4, local_addr);

        assert_eq!(options.context.ip_version, IpVersion::V4);
        assert_eq!(options.context.socket_mark, Some(0));
        assert_eq!(
            options.context.netns.as_ref().map(|netns| netns.token()),
            Some("instance-a")
        );
        assert_eq!(options.local_addr, Some(local_addr));
        assert_eq!(
            options.purpose,
            crate::socket::udp::UdpSocketPurpose::StunProbe
        );
    }
}
