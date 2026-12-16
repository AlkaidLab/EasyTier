use std::{
    collections::HashSet,
    hash::Hash,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
    time::{Duration, Instant as StdInstant},
};

use anyhow::Context;
use async_trait::async_trait;
use dashmap::DashMap;
use quanta::Instant;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};

use crate::{
    config::{PeerId, runtime::CoreRuntimeConfigStore},
    connectivity::hole_punch::policy::{should_background_p2p_with_peer, should_try_p2p_with_peer},
    connectivity::stun::{StunInfoProvider, StunSocketMapper},
    connectivity::{
        LocalListenerUrls, NoLocalListeners,
        protocol::{
            ClientProtocolUpgrader, ProtocolTransport, protocol_transport, protocol_uses_udp,
        },
        transport::{self, ConnectedTransport, ConnectedUdpSession, UdpSessionMode},
    },
    foundation::task::{PeerTaskLauncher, PeerTaskManager},
    host::dns::DnsResolver,
    peers::{
        conn::peer_conn::PeerConnId, context::PeerContext,
        foreign_network::ForeignNetworkRpcRegistrar, peer_manager::PeerManagerCore,
        peer_rpc::PeerRpcManager,
    },
    process_runtime::ProtectedTcpPortRegistry,
    proto::{
        common::{FlagsInConfig, Void},
        peer_rpc::{
            DirectConnectorRpc, DirectConnectorRpcClientFactory, DirectConnectorRpcDescriptor,
            DirectConnectorRpcServer as GeneratedDirectConnectorRpcServer, GetIpListRequest,
            GetIpListResponse, SendUdpHolePunchPacketRequest,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion, SocketContext,
        tcp::{TcpBindOptions, TcpSocketPurpose},
        udp::{
            PreferredIpv6Source, UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory,
            send_v4_hole_punch_control_packet, send_v6_hole_punch_control_packet,
        },
    },
    tunnel::Tunnel,
};

use super::manual::{
    ManualConnectorHost, collect_bind_addrs, convert_idn_to_ascii, resolve_remote_addr,
    resolve_url_addrs,
};

mod udp;

const DIRECT_CONNECTOR_BLACKLIST_TIMEOUT: Duration = Duration::from_secs(300);
const INVALID_SERVICE_BLACKLIST_TIMEOUT: Duration = Duration::from_secs(3600);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DIRECT_TASK_LOOP_INTERVAL_MS: u64 = 5000;
const MAX_IPV6_HOLE_PUNCH_CONNECTOR_ADDRS: usize = 16;
const MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS: usize = 16;

#[async_trait]
pub trait DirectConnectorHost: ManualConnectorHost {
    async fn collect_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse;

    async fn collect_foreign_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse {
        self.collect_ip_addrs(context).await
    }

    fn mapped_listeners(&self) -> Vec<Url>;

    fn is_local_ip(&self, ip: &IpAddr) -> bool;

    async fn preferred_ipv6_source(
        &self,
        ip: Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source>;

    async fn preferred_foreign_ipv6_source(
        &self,
        ip: Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        self.preferred_ipv6_source(ip, context).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectTransport {
    Tcp(TcpSocketPurpose),
    Udp(UdpSessionMode),
}

impl DirectTransport {
    fn from_url(url: &Url) -> anyhow::Result<Self> {
        match protocol_transport(url.scheme()) {
            Some(ProtocolTransport::Tcp) => Ok(Self::Tcp(TcpSocketPurpose::DirectConnect)),
            Some(ProtocolTransport::FakeTcp) => Ok(Self::Tcp(TcpSocketPurpose::FakeTcp)),
            Some(ProtocolTransport::Udp(mode)) => Ok(Self::Udp(mode)),
            None => anyhow::bail!("unsupported direct transport scheme: {}", url.scheme()),
        }
    }

    fn is_udp(self) -> bool {
        matches!(self, Self::Udp(_))
    }

    fn supports_interface_bind(self) -> bool {
        !matches!(self, Self::Tcp(TcpSocketPurpose::FakeTcp))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectConnectorOptions {
    pub default_protocol: String,
    pub enable_ipv6: bool,
    pub allow_public_server: bool,
    pub bind_device: bool,
    pub allow_interface_bind: bool,
    pub tcp_bind: TcpBindOptions,
    pub udp_bind: UdpBindOptions,
    #[serde(skip)]
    pub testing: bool,
}

impl Default for DirectConnectorOptions {
    fn default() -> Self {
        Self {
            default_protocol: "tcp".to_owned(),
            enable_ipv6: true,
            allow_public_server: false,
            bind_device: false,
            allow_interface_bind: true,
            tcp_bind: TcpBindOptions::default(),
            udp_bind: UdpBindOptions::direct_connect(),
            testing: false,
        }
    }
}

impl DirectConnectorOptions {
    fn socket_context(&self, transport: DirectTransport, ip_version: IpVersion) -> SocketContext {
        let context = match transport {
            DirectTransport::Tcp(_) => self.tcp_bind.context.clone(),
            DirectTransport::Udp(_) => self.udp_bind.context.clone(),
        };
        context.with_ip_version(ip_version)
    }
}

#[derive(Debug)]
struct ExpiringSet<K>
where
    K: Eq + Hash,
{
    entries: DashMap<K, StdInstant>,
}

impl<K> Default for ExpiringSet<K>
where
    K: Eq + Hash,
{
    fn default() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }
}

impl<K> ExpiringSet<K>
where
    K: Eq + Hash + Clone,
{
    fn insert(&self, key: K, ttl: Duration) {
        self.entries.insert(key, StdInstant::now() + ttl);
    }

    fn contains(&self, key: &K) -> bool {
        let active = self
            .entries
            .get(key)
            .is_some_and(|expires_at| *expires_at > StdInstant::now());
        if !active {
            self.entries.remove(key);
        }
        active
    }

    fn cleanup(&self) {
        let now = StdInstant::now();
        self.entries.retain(|_, expires_at| *expires_at > now);
    }
}

#[derive(Debug, Hash, Eq, PartialEq, Clone)]
struct ListenerBlacklistKey(PeerId, String);

struct DirectConnectorData<H>
where
    H: DirectConnectorHost,
{
    peer_manager: Arc<PeerManagerCore>,
    host: Arc<H>,
    protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
    stun: Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>,
    running_listeners: Arc<dyn LocalListenerUrls>,
    dns: Arc<dyn DnsResolver>,
    protocol:
        Arc<dyn ClientProtocolUpgrader<<H as crate::socket::tcp::VirtualTcpSocketFactory>::Socket>>,
    options: DirectConnectorOptions,
    listener_blacklist: ExpiringSet<ListenerBlacklistKey>,
    peer_blacklist: ExpiringSet<PeerId>,
}

impl<H> std::fmt::Debug for DirectConnectorData<H>
where
    H: DirectConnectorHost,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectConnectorData")
            .field("peer_id", &self.peer_manager.my_peer_id())
            .field("network_name", &self.peer_manager.network_name())
            .finish()
    }
}

pub(crate) struct DirectConnectorManager<H>
where
    H: DirectConnectorHost,
{
    data: Arc<DirectConnectorData<H>>,
    client: PeerTaskManager<DirectConnectorLauncher<H>>,
}

impl<H> DirectConnectorManager<H>
where
    H: DirectConnectorHost,
{
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_running_listeners(
        peer_manager: Arc<PeerManagerCore>,
        host: Arc<H>,
        protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
        stun: Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>,
        running_listeners: Arc<dyn LocalListenerUrls>,
        dns: Arc<dyn DnsResolver>,
        protocol: Arc<
            dyn ClientProtocolUpgrader<<H as crate::socket::tcp::VirtualTcpSocketFactory>::Socket>,
        >,
        options: DirectConnectorOptions,
    ) -> Self {
        let data = Arc::new(DirectConnectorData {
            peer_manager: peer_manager.clone(),
            host,
            protected_tcp_ports,
            stun,
            running_listeners,
            dns,
            protocol,
            options,
            listener_blacklist: ExpiringSet::default(),
            peer_blacklist: ExpiringSet::default(),
        });
        let client = PeerTaskManager::new_with_external_signal(
            DirectConnectorLauncher(data.clone()),
            Some(peer_manager.p2p_demand_notify()),
        );
        Self { data, client }
    }

    pub fn run(&self) {
        self.run_as_server();
        self.run_as_client();
    }

    pub fn run_as_server(&self) {
        self.data
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_server()
            .registry()
            .register(
                GeneratedDirectConnectorRpcServer::new(DirectConnectorRpcHandler::for_direct(
                    &self.data,
                )),
                self.data.peer_manager.network_name(),
            );
    }

    pub fn run_as_client(&self) {
        self.client.start();
    }

    #[cfg(all(test, not(target_os = "wasi")))]
    pub(crate) async fn connect_for_test(&self, peer_id: PeerId) -> anyhow::Result<()> {
        self.data.clone().try_direct_connect(peer_id).await
    }

    #[cfg(all(test, not(target_os = "wasi")))]
    pub(crate) async fn request_listener_for_test(
        &self,
        peer_id: PeerId,
        opt_in: bool,
    ) -> Option<Url> {
        let list = self.data.request_ip_list(peer_id, opt_in).await.unwrap();
        list.listeners
            .into_iter()
            .map(Url::from)
            .find(|url| matches!(url.host(), Some(Host::Ipv6(_))))
    }

    pub async fn stop(&self) {
        self.client.stop().await;
        self.data
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_server()
            .registry()
            .unregister_descriptor(
                DirectConnectorRpcDescriptor,
                self.data.peer_manager.network_name(),
            );
    }

    pub(crate) async fn local_address_observations_with_stun(
        &self,
        stun_info: &crate::proto::common::StunInfo,
    ) -> GetIpListResponse {
        collect_address_observations(
            self.data.host.as_ref(),
            Some(self.data.peer_manager.as_ref()),
            &self.data.options.udp_bind.context,
            false,
            Some(stun_info),
        )
        .await
    }
}

struct DirectConnectorLauncher<H>(Arc<DirectConnectorData<H>>)
where
    H: DirectConnectorHost;

impl<H> Clone for DirectConnectorLauncher<H>
where
    H: DirectConnectorHost,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<H> PeerTaskLauncher for DirectConnectorLauncher<H>
where
    H: DirectConnectorHost,
{
    type CollectPeerItem = PeerId;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        let data = &self.0;
        data.peer_blacklist.cleanup();
        let my_peer_id = data.peer_manager.my_peer_id();
        let policy = data.peer_manager.p2p_policy_flags();
        let now = Instant::now();
        data.peer_manager
            .get_route()
            .list_routes()
            .await
            .into_iter()
            .filter(|route| {
                let static_allowed = should_background_p2p_with_peer(
                    route.feature_flag.as_ref(),
                    data.options.allow_public_server,
                    policy.lazy_p2p,
                    policy.disable_p2p,
                    policy.need_p2p,
                );
                let dynamic_allowed = should_try_p2p_with_peer(
                    route.feature_flag.as_ref(),
                    data.options.allow_public_server,
                    policy.disable_p2p,
                    policy.need_p2p,
                ) && data.peer_manager.has_recent_traffic(route.peer_id, now);
                route.peer_id != my_peer_id
                    && (static_allowed || dynamic_allowed)
                    && !data.peer_manager.has_directly_connected_conn(route.peer_id)
                    && !data.peer_blacklist.contains(&route.peer_id)
            })
            .map(|route| route.peer_id)
            .collect()
    }

    async fn launch_task(&self, peer_id: PeerId) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let data = self.0.clone();
        tokio::spawn(async move { data.try_direct_connect(peer_id).await })
    }

    fn loop_interval_ms(&self) -> u64 {
        DIRECT_TASK_LOOP_INTERVAL_MS
    }
}

impl<H> DirectConnectorData<H>
where
    H: DirectConnectorHost,
{
    async fn request_ip_list(
        &self,
        peer_id: PeerId,
        request_udp_ipv6_listener: bool,
    ) -> rpc_types::error::Result<GetIpListResponse> {
        let rpc = self
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_client()
            .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
                self.peer_manager.my_peer_id(),
                peer_id,
                self.peer_manager.network_name().to_owned(),
            );
        rpc.get_ip_list(
            BaseController::default(),
            GetIpListRequest {
                request_udp_ipv6_listener,
            },
        )
        .await
    }

    async fn try_direct_connect(self: Arc<Self>, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let backoffs_ms = [1000, 2000, 2000, 5000, 5000, 10000, 30000, 60000];
        let mut backoff_index = 0usize;
        let mut attempt = 0usize;

        loop {
            if self.peer_blacklist.contains(&dst_peer_id) {
                anyhow::bail!("peer {dst_peer_id} is blacklisted");
            }
            if attempt > 0 {
                crate::foundation::time::sleep(Duration::from_millis(backoffs_ms[backoff_index]))
                    .await;
                backoff_index = (backoff_index + 1).min(backoffs_ms.len() - 1);
            }
            attempt += 1;

            let request_udp6 = self.allow_ipv6_punch()
                && self
                    .collect_ipv6_hole_punch_candidates()
                    .await
                    .is_ok_and(|ips| !ips.is_empty());
            let ip_list = match self.request_ip_list(dst_peer_id, request_udp6).await {
                Ok(ip_list) => ip_list,
                Err(error @ rpc_types::error::Error::InvalidServiceKey(_, _)) => {
                    self.peer_blacklist
                        .insert(dst_peer_id, INVALID_SERVICE_BLACKLIST_TIMEOUT);
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            };

            tracing::info!(?ip_list, dst_peer_id, "got direct-connect IP list");
            let result = self
                .try_direct_connect_with_ip_list(dst_peer_id, ip_list)
                .await;
            tracing::info!(?result, dst_peer_id, "direct-connect attempt returned");
            if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                return Ok(());
            }
        }
    }

    async fn try_direct_connect_with_ip_list(
        self: &Arc<Self>,
        dst_peer_id: PeerId,
        ip_list: GetIpListResponse,
    ) -> anyhow::Result<()> {
        let mut available_listeners = ip_list
            .listeners
            .clone()
            .into_iter()
            .map(Into::<Url>::into)
            .filter(|listener| listener.scheme() != "ring")
            .filter(|listener| {
                mapped_listener_port(listener).is_some() && listener.host().is_some()
            })
            .filter(|listener| {
                self.options.enable_ipv6 || !matches!(listener.host(), Some(Host::Ipv6(_)))
            })
            .collect::<Vec<_>>();

        if available_listeners.is_empty() {
            anyhow::bail!("peer {dst_peer_id} has no valid listener");
        }

        let flags = self.peer_manager.core_context().flags();
        let allow_udp = udp_punch_allowed(&flags);
        let dual_stack = self.options.enable_ipv6
            && available_listeners.iter().any(|listener| {
                listener.scheme() == "udp" && matches!(listener.host(), Some(Host::Ipv6(_)))
            });
        let race_udp4 = flags.p2p_only && self.options.default_protocol == "tcp";
        let priority = |listener: &Url| {
            if listener.scheme() == self.options.default_protocol
                || (allow_udp && race_udp_listener(listener, dual_stack, race_udp4))
            {
                3
            } else if listener.scheme() == "udp" {
                2
            } else {
                1
            }
        };
        available_listeners.sort_by_key(priority);

        // A mapped address can also be expanded from a wildcard on the same
        // port. Give each URL just one retry budget per address response.
        let mut scheduled = HashSet::new();
        while let Some(last) = available_listeners.last() {
            let mut tasks = JoinSet::new();
            let done = CancellationToken::new();
            let mut schedule = |url: &Url| {
                let key = url.to_string();
                if scheduled.insert(key.clone()) {
                    tasks.spawn(Self::try_connect_to_url(
                        self.clone(),
                        dst_peer_id,
                        key,
                        done.clone(),
                    ));
                }
            };
            let current_priority = priority(last);
            let current_scheme = last.scheme().to_owned();
            while available_listeners.last().is_some_and(|listener| {
                priority(listener) == current_priority
                    && (current_priority == 3 || listener.scheme() == current_scheme)
            }) {
                let listener = available_listeners.pop().expect("listener should exist");
                self.for_each_direct_target(&ip_list, &listener, &mut schedule)
                    .await;
            }
            // Stop only outstanding dials and backoffs. Never interrupt a peer
            // registration or the cleanup of a mismatched peer.
            while let Some(result) = tasks.join_next().await {
                if let Err(error) = result {
                    tracing::warn!(?error, "direct connection task failed");
                }
                if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                    done.cancel();
                }
            }
            if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                return Ok(());
            }
        }
        Ok(())
    }

    async fn for_each_direct_target(
        &self,
        ip_list: &GetIpListResponse,
        listener: &Url,
        schedule: &mut impl FnMut(&Url),
    ) {
        let Ok(mut addrs) = resolve_mapped_listener_addrs(
            listener,
            self.options.tcp_bind.context.clone(),
            self.dns.as_ref(),
        )
        .await
        else {
            tracing::error!(?listener, "failed to resolve direct listener");
            return;
        };
        let listener_host = addrs.pop();
        let is_udp = protocol_uses_udp(listener.scheme());
        let local_listeners = self.running_listeners.local_listener_urls();
        let port_has_local_listener = |port: u16| {
            local_listeners.iter().any(|local| {
                local.port() == Some(port) && protocol_uses_udp(local.scheme()) == is_udp
            })
        };
        let should_deny_target = |target: &SocketAddr| {
            let port_is_protected = port_has_local_listener(target.port())
                || (!is_udp && self.protected_tcp_ports.contains(target.port()));
            port_is_protected && self.host.is_local_ip(&target.ip())
        };

        match listener_host {
            Some(SocketAddr::V4(socket_addr)) if socket_addr.ip().is_unspecified() => {
                for ip in ip_list
                    .interface_ipv4s
                    .iter()
                    .chain(ip_list.public_ipv4.iter())
                {
                    let target = SocketAddr::new(IpAddr::V4(ip.addr.into()), socket_addr.port());
                    if should_deny_target(&target) {
                        continue;
                    }
                    let mut url = listener.clone();
                    if url.set_ip_host(target.ip()).is_ok() {
                        schedule(&url);
                    }
                }
            }
            Some(SocketAddr::V4(socket_addr))
                if (!socket_addr.ip().is_loopback() || self.options.testing)
                    && !should_deny_target(&SocketAddr::V4(socket_addr)) =>
            {
                schedule(listener);
            }
            Some(SocketAddr::V6(socket_addr)) if socket_addr.ip().is_unspecified() => {
                let mut candidates = HashSet::new();
                for ip in ip_list
                    .interface_ipv6s
                    .iter()
                    .chain(ip_list.public_ipv6.iter())
                    .map(|ip| Ipv6Addr::from(*ip))
                {
                    if self.is_usable_public_ipv6(&ip).await {
                        candidates.insert(ip);
                    }
                }
                for ip in candidates {
                    let target = SocketAddr::new(IpAddr::V6(ip), socket_addr.port());
                    if should_deny_target(&target) {
                        continue;
                    }
                    let mut url = listener.clone();
                    if url.set_ip_host(target.ip()).is_ok() {
                        schedule(&url);
                    }
                }
            }
            Some(SocketAddr::V6(socket_addr))
                if self
                    .peer_manager
                    .is_easytier_managed_ipv6(socket_addr.ip())
                    .await =>
            {
                tracing::debug!(?listener, "skip managed IPv6 direct target");
            }
            Some(SocketAddr::V6(socket_addr))
                if (!socket_addr.ip().is_loopback() || self.options.testing)
                    && !should_deny_target(&SocketAddr::V6(socket_addr)) =>
            {
                schedule(listener);
            }
            _ => {}
        }
    }

    async fn try_connect_to_url(
        self: Arc<Self>,
        dst_peer_id: PeerId,
        url: String,
        done: CancellationToken,
    ) -> anyhow::Result<()> {
        self.listener_blacklist.cleanup();
        let key = ListenerBlacklistKey(dst_peer_id, url.clone());
        if self.listener_blacklist.contains(&key) {
            anyhow::bail!("direct listener URL is blacklisted");
        }

        let backoffs_ms = [1000i64, 2000, 4000];
        for attempt in 0..=backoffs_ms.len() {
            if self.peer_manager.has_directly_connected_conn(dst_peer_id) {
                return Ok(());
            }
            let result = self.connect_to_url_once(dst_peer_id, &url, &done).await;
            if done.is_cancelled()
                || result.is_ok()
                || self.peer_manager.has_directly_connected_conn(dst_peer_id)
            {
                return Ok(());
            }
            if attempt == backoffs_ms.len() {
                self.listener_blacklist
                    .insert(key, DIRECT_CONNECTOR_BLACKLIST_TIMEOUT);
                return result;
            }

            let base = backoffs_ms[attempt];
            let delta = base >> 1;
            let delay_ms = {
                let mut rng = rand::thread_rng();
                base + rng.gen_range(-delta..delta)
            };
            if done
                .run_until_cancelled(crate::foundation::time::sleep(Duration::from_millis(
                    delay_ms as u64,
                )))
                .await
                .is_none()
            {
                return Ok(());
            }
        }
        unreachable!("direct URL retry loop must return")
    }

    async fn connect_to_url_once(
        &self,
        dst_peer_id: PeerId,
        raw_url: &str,
        done: &CancellationToken,
    ) -> anyhow::Result<()> {
        let url = Url::parse(raw_url)?;
        let (peer_id, conn_id) = if url.scheme() == "udp"
            && matches!(url.host(), Some(Host::Ipv6(_)))
            && self.allow_ipv6_punch()
        {
            self.connect_public_ipv6(dst_peer_id, &url, done).await?
        } else {
            self.connect_direct(dst_peer_id, url.clone(), done).await?
        };

        if peer_id != dst_peer_id && !self.options.testing {
            self.peer_manager.close_peer_conn(peer_id, &conn_id).await?;
            anyhow::bail!("direct peer mismatch for {url}: expected {dst_peer_id}, got {peer_id}");
        }
        Ok(())
    }

    async fn connect_direct(
        &self,
        dst_peer_id: PeerId,
        url: Url,
        done: &CancellationToken,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        let dial = async {
            let transport = DirectTransport::from_url(&url)?;
            let normalized = convert_idn_to_ascii(url.clone())?;
            let default_port = mapped_listener_port(&normalized)
                .ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
            let udp4 = udp4_literal(&url);
            let remote_addr = if let Some(ip) = udp4 {
                SocketAddr::from((ip, default_port))
            } else {
                resolve_remote_addr(
                    self.peer_manager.as_ref(),
                    self.host.as_ref(),
                    self.dns.as_ref(),
                    &normalized,
                    default_port,
                    self.options.socket_context(transport, IpVersion::Both),
                )
                .await?
            };
            let bind_addrs = if self.options.bind_device
                && self.options.allow_interface_bind
                && transport.supports_interface_bind()
            {
                collect_bind_addrs(
                    self.peer_manager.as_ref(),
                    self.host.as_ref(),
                    transport.is_udp(),
                    remote_addr,
                )
                .await?
            } else {
                Vec::new()
            };
            let connected = match transport {
                DirectTransport::Tcp(purpose) => ConnectedTransport::Tcp(
                    transport::connect_tcp(
                        self.host.clone(),
                        remote_addr,
                        bind_addrs,
                        self.options.tcp_bind.clone(),
                        purpose,
                    )
                    .await?,
                ),
                DirectTransport::Udp(mode) => {
                    let reverse_addrs = (udp4.is_some_and(is_public_ipv4)
                        && udp_punch_allowed(&self.peer_manager.core_context().flags()))
                    .then(|| bind_addrs.clone());
                    let ordinary = transport::connect_udp(
                        self.host.clone(),
                        remote_addr,
                        bind_addrs,
                        self.options.udp_bind.clone(),
                        mode,
                    );
                    let session = if let Some(locals) = reverse_addrs {
                        udp::direct_or_reverse(
                            ordinary,
                            self.connect_public_ipv4(dst_peer_id, &url, remote_addr, locals),
                        )
                        .await?
                    } else {
                        ordinary.await?
                    };
                    ConnectedTransport::Udp(session)
                }
            };
            self.protocol.upgrade_client(connected, url).await
        };
        crate::foundation::time::timeout(DIRECT_CONNECT_TIMEOUT, async {
            let tunnel = done
                .run_until_cancelled(dial)
                .await
                .context("direct dial superseded")??;
            self.admit(tunnel, dst_peer_id).await
        })
        .await?
    }

    async fn connect_public_ipv4(
        &self,
        dst_peer_id: PeerId,
        url: &Url,
        remote_addr: SocketAddr,
        mut locals: Vec<SocketAddr>,
    ) -> anyhow::Result<ConnectedUdpSession> {
        if locals.is_empty() {
            locals.push(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
        }
        let attempts = locals.into_iter().map(|local| async move {
            // Policy may have changed during the direct dial's grace period
            // or while waiting for an interface to bind.
            let check_policy = || {
                anyhow::ensure!(
                    udp_punch_allowed(&self.peer_manager.core_context().flags()),
                    "UDP hole punching disabled"
                );
                Ok(())
            };
            check_policy()?;
            let bind = self
                .options
                .udp_bind
                .clone()
                .with_ip_version(IpVersion::V4)
                .with_local_addr(Some(local));
            let socket = self.host.bind_udp(bind).await?;
            check_policy()?;
            let connector_addr = self
                .stun
                .get_udp_port_mapping_with_socket(socket.clone())
                .await?;
            udp::with_reverse_punch(
                self.remote_send_udp_hole_punch_packet(
                    dst_peer_id,
                    vec![connector_addr],
                    None,
                    url,
                ),
                udp::connect_with_socket(self.host.clone(), socket, remote_addr),
            )
            .await
        });
        transport::first_success(attempts.collect()).await
    }

    async fn connect_public_ipv6(
        &self,
        dst_peer_id: PeerId,
        url: &Url,
        done: &CancellationToken,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        let dial = async {
            let socket = self
                .host
                .bind_udp(
                    UdpBindOptions::direct_connect()
                        .with_context(
                            self.options
                                .udp_bind
                                .context
                                .clone()
                                .with_ip_version(IpVersion::V6),
                        )
                        .with_local_addr(Some("[::]:0".parse().unwrap())),
                )
                .await?;
            let remote_addr = resolve_literal_url(url, IpVersion::V6)?;
            let punch = async {
                let connector_ips = self.collect_ipv6_hole_punch_candidates().await?;
                if connector_ips.is_empty() {
                    return Ok(());
                }
                let port = socket.local_addr()?.port();
                let connector_addrs = connector_ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(IpAddr::V6(ip), port))
                    .collect();
                let preferred_src = match url.host() {
                    Some(Host::Ipv6(ip)) => Some(ip),
                    _ => None,
                };
                self.remote_send_udp_hole_punch_packet(
                    dst_peer_id,
                    connector_addrs,
                    preferred_src,
                    url,
                )
                .await
            };
            let connected = udp::with_reverse_punch(
                punch,
                udp::connect_with_socket(self.host.clone(), socket.clone(), remote_addr),
            )
            .await?;
            self.protocol
                .upgrade_client(ConnectedTransport::Udp(connected), url.clone())
                .await
        };
        let tunnel = done
            .run_until_cancelled(dial)
            .await
            .context("direct dial superseded")??;
        self.admit(tunnel, dst_peer_id).await
    }

    async fn collect_ipv6_hole_punch_candidates(&self) -> anyhow::Result<Vec<Ipv6Addr>> {
        let mut candidates = Vec::new();
        for ip in self
            .stun
            .get_stun_info()
            .public_ip
            .into_iter()
            .filter_map(|ip| ip.parse().ok())
        {
            if let IpAddr::V6(ip) = ip {
                self.push_ipv6_candidate(&mut candidates, ip).await;
            }
        }
        let interface_addrs = self.host.interface_addrs().await?;
        for ip in interface_addrs
            .interface_ipv6s
            .into_iter()
            .chain(interface_addrs.public_ipv6)
        {
            self.push_ipv6_candidate(&mut candidates, ip).await;
        }
        Ok(candidates)
    }

    async fn push_ipv6_candidate(&self, candidates: &mut Vec<Ipv6Addr>, ip: Ipv6Addr) {
        if candidates.len() < MAX_IPV6_HOLE_PUNCH_CONNECTOR_ADDRS
            && self.is_usable_public_ipv6(&ip).await
            && !candidates.contains(&ip)
        {
            candidates.push(ip);
        }
    }

    fn allow_ipv6_punch(&self) -> bool {
        self.options.enable_ipv6 && udp_punch_allowed(&self.peer_manager.core_context().flags())
    }

    async fn is_usable_public_ipv6(&self, ip: &Ipv6Addr) -> bool {
        !self.peer_manager.is_easytier_managed_ipv6(ip).await
            && (self.options.testing
                || (ip.to_ipv4_mapped().is_none()
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_unique_local()
                    && !ip.is_unicast_link_local()
                    && !ip.is_multicast()))
    }

    async fn remote_send_udp_hole_punch_packet(
        &self,
        dst_peer_id: PeerId,
        connector_addrs: Vec<SocketAddr>,
        preferred_src_ipv6: Option<Ipv6Addr>,
        remote_url: &Url,
    ) -> anyhow::Result<()> {
        // Policy may have changed while resolving the mapping.
        if !udp_punch_allowed(&self.peer_manager.core_context().flags()) {
            return Ok(());
        }
        if remote_url.scheme() != "udp" {
            anyhow::bail!("UDP punch request requires a UDP listener: {remote_url}");
        }
        let listener_port = mapped_listener_port(remote_url)
            .ok_or_else(|| anyhow::anyhow!("listener has no port: {remote_url}"))?;
        let rpc_stub = self
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_client()
            .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
            self.peer_manager.my_peer_id(),
            dst_peer_id,
            self.peer_manager.network_name().to_owned(),
        );
        rpc_stub
            .send_udp_hole_punch_packet(
                BaseController::default(),
                SendUdpHolePunchPacketRequest {
                    connector_addr: connector_addrs.first().copied().map(Into::into),
                    listener_port: listener_port as u32,
                    preferred_src_ipv6: preferred_src_ipv6.map(Into::into),
                    connector_addrs: connector_addrs.into_iter().map(Into::into).collect(),
                },
            )
            .await
            .with_context(|| format!("send UDP punch request to peer {dst_peer_id}"))?;
        Ok(())
    }

    async fn admit(
        &self,
        tunnel: Box<dyn Tunnel>,
        dst_peer_id: PeerId,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        self.peer_manager
            .add_client_tunnel_with_peer_id_hint(tunnel, true, Some(dst_peer_id))
            .await
            .map_err(Into::into)
    }
}

pub(crate) struct DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    host: Arc<H>,
    peer_manager: Option<Weak<PeerManagerCore>>,
    running_listeners: Arc<dyn LocalListenerUrls>,
    socket_context: SocketContext,
    foreign_config: Option<CoreRuntimeConfigStore>,
    stun: Option<Arc<dyn StunInfoProvider>>,
    ipv6: Option<Arc<udp::OnDemandListener<H>>>,
}

impl<H> Clone for DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    fn clone(&self) -> Self {
        Self {
            host: self.host.clone(),
            peer_manager: self.peer_manager.clone(),
            running_listeners: self.running_listeners.clone(),
            socket_context: self.socket_context.clone(),
            foreign_config: self.foreign_config.clone(),
            stun: self.stun.clone(),
            ipv6: self.ipv6.clone(),
        }
    }
}

impl<H> DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    pub fn new_for_foreign_network_with_stun(
        host: Arc<H>,
        socket_context: SocketContext,
        stun: Option<Arc<dyn StunInfoProvider>>,
        runtime: CoreRuntimeConfigStore,
    ) -> Self {
        let running_listeners = Arc::new(NoLocalListeners);
        Self {
            host,
            peer_manager: None,
            running_listeners,
            socket_context,
            foreign_config: Some(runtime),
            stun,
            ipv6: None,
        }
    }

    fn for_direct(data: &Arc<DirectConnectorData<H>>) -> Self {
        Self {
            host: data.host.clone(),
            peer_manager: Some(Arc::downgrade(&data.peer_manager)),
            running_listeners: data.running_listeners.clone(),
            socket_context: data.options.udp_bind.context.clone(),
            foreign_config: None,
            stun: Some(data.stun.clone()),
            ipv6: Some(Arc::new(udp::OnDemandListener::new(data))),
        }
    }
}

async fn collect_address_observations<H>(
    host: &H,
    peer_manager: Option<&PeerManagerCore>,
    socket_context: &SocketContext,
    foreign_network: bool,
    stun_info: Option<&crate::proto::common::StunInfo>,
) -> GetIpListResponse
where
    H: DirectConnectorHost,
{
    let mut response = if foreign_network {
        host.collect_foreign_ip_addrs(socket_context).await
    } else {
        host.collect_ip_addrs(socket_context).await
    };
    if let Some(stun_info) = stun_info {
        for public_ip in &stun_info.public_ip {
            match public_ip.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => response.public_ipv4 = Some(ip.into()),
                Ok(IpAddr::V6(ip)) => response.public_ipv6 = Some(ip.into()),
                Err(_) => {}
            }
        }
    }
    if let Some(peer_manager) = peer_manager.filter(|_| !foreign_network) {
        let mut interface_ipv6s = Vec::with_capacity(response.interface_ipv6s.len());
        for ip in response.interface_ipv6s {
            if !peer_manager
                .is_easytier_managed_ipv6(&Ipv6Addr::from(ip))
                .await
            {
                interface_ipv6s.push(ip);
            }
        }
        response.interface_ipv6s = interface_ipv6s;
        if let Some(ip) = response.public_ipv6.map(Ipv6Addr::from)
            && peer_manager.is_easytier_managed_ipv6(&ip).await
        {
            response.public_ipv6 = None;
        }
    }
    response
}

pub(crate) struct ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    runtime: CoreRuntimeConfigStore,
}

impl<H> ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    pub fn new(
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        runtime: CoreRuntimeConfigStore,
    ) -> Self {
        Self {
            host,
            stun,
            runtime,
        }
    }
}

impl<H> ForeignNetworkRpcRegistrar for ForeignDirectConnectorRpcRegistrar<H>
where
    H: DirectConnectorHost,
{
    fn register_peer_rpc_services(
        &self,
        peer_rpc: &Arc<PeerRpcManager>,
        network_name: &str,
        socket_context: SocketContext,
    ) {
        peer_rpc.rpc_server().registry().register(
            GeneratedDirectConnectorRpcServer::new(
                DirectConnectorRpcHandler::new_for_foreign_network_with_stun(
                    self.host.clone(),
                    socket_context,
                    Some(self.stun.clone()),
                    self.runtime.clone(),
                ),
            ),
            network_name,
        );
    }
}

#[async_trait]
impl<H> DirectConnectorRpc for DirectConnectorRpcHandler<H>
where
    H: DirectConnectorHost,
{
    type Controller = BaseController;

    async fn get_ip_list(
        &self,
        _: BaseController,
        request: GetIpListRequest,
    ) -> rpc_types::error::Result<GetIpListResponse> {
        let peer_manager = self.peer_manager.as_ref().and_then(Weak::upgrade);
        let mut response = collect_address_observations(
            self.host.as_ref(),
            peer_manager.as_deref(),
            &self.socket_context,
            self.foreign_config.is_some(),
            self.stun
                .as_deref()
                .map(StunInfoProvider::get_stun_info)
                .as_ref(),
        )
        .await;
        response.listeners = self
            .host
            .mapped_listeners()
            .into_iter()
            .chain(self.running_listeners.local_listener_urls())
            .map(Into::into)
            .collect();
        if request.request_udp_ipv6_listener
            && let Some(listener) = &self.ipv6
        {
            match listener.advertise(&response).await {
                Ok(Some(url)) => response.listeners.push(url.into()),
                Ok(None) => {}
                Err(error) => tracing::debug!(?error, "temporary IPv6 listener unavailable"),
            }
        }
        Ok(response)
    }

    async fn send_udp_hole_punch_packet(
        &self,
        _: BaseController,
        request: SendUdpHolePunchPacketRequest,
    ) -> rpc_types::error::Result<Void> {
        let peer_manager = self.peer_manager.as_ref().and_then(Weak::upgrade);
        // A remote request must respect the receiving instance's current
        // policy, including requests registered for a foreign network.
        let allowed = || match &self.foreign_config {
            Some(runtime) => udp_punch_allowed(&runtime.snapshot().peer.flags),
            None => peer_manager
                .as_ref()
                .is_some_and(|manager| udp_punch_allowed(&manager.core_context().flags())),
        };
        if !allowed() {
            return Ok(Void::default());
        }
        let (listener_port, connector_addrs, preferred_src_ipv6) =
            connector_addrs_from_request(request)?;
        let preferred_source = match preferred_src_ipv6.map(Ipv6Addr::from) {
            Some(ip) => {
                if self.foreign_config.is_some() {
                    self.host
                        .preferred_foreign_ipv6_source(ip, self.socket_context.clone())
                        .await
                } else if let Some(peer_manager) = peer_manager.as_deref()
                    && peer_manager.is_easytier_managed_ipv6(&ip).await
                {
                    None
                } else {
                    self.host
                        .preferred_ipv6_source(ip, self.socket_context.clone())
                        .await
                }
            }
            None => None,
        };

        for round in 0..3 {
            if round > 0 {
                crate::foundation::time::sleep(Duration::from_millis(30)).await;
                if !allowed() {
                    break;
                }
            }
            for connector_addr in &connector_addrs {
                let result = match connector_addr {
                    SocketAddr::V4(addr) => {
                        send_v4_hole_punch_control_packet(
                            self.host.as_ref(),
                            self.socket_context.clone(),
                            listener_port,
                            *addr,
                        )
                        .await
                    }
                    SocketAddr::V6(addr) => {
                        send_v6_hole_punch_control_packet(
                            self.host.as_ref(),
                            self.socket_context.clone(),
                            listener_port,
                            *addr,
                            preferred_source,
                        )
                        .await
                    }
                };
                if let Err(error) = result {
                    tracing::debug!(?error, ?connector_addr, "send UDP punch packet failed");
                }
            }
        }
        Ok(Void::default())
    }
}

fn connector_addrs_from_request(
    request: SendUdpHolePunchPacketRequest,
) -> rpc_types::error::Result<(u16, Vec<SocketAddr>, Option<crate::proto::common::Ipv6Addr>)> {
    let listener_port = u16::try_from(request.listener_port)
        .map_err(|_| anyhow::anyhow!("listener_port out of range: {}", request.listener_port))?;
    let mut connector_addrs = request
        .connector_addrs
        .into_iter()
        .map(SocketAddr::from)
        .collect::<Vec<_>>();
    if connector_addrs.is_empty() {
        connector_addrs.push(
            request
                .connector_addr
                .ok_or_else(|| anyhow::anyhow!("connector_addr is required"))?
                .into(),
        );
    }
    let mut deduped = Vec::with_capacity(connector_addrs.len());
    for addr in connector_addrs {
        if !deduped.contains(&addr) {
            deduped.push(addr);
        }
        if deduped.len() >= MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS {
            break;
        }
    }
    Ok((listener_port, deduped, request.preferred_src_ipv6))
}

fn udp_punch_allowed(flags: &FlagsInConfig) -> bool {
    !flags.disable_p2p && !flags.disable_udp_hole_punching
}

// The url crate can return a Domain for a numeric host after serializing
// a non-special scheme. Only parse literal addresses, never DNS names.
fn udp4_literal(url: &Url) -> Option<Ipv4Addr> {
    if url.scheme() != "udp" {
        return None;
    }
    url.host_str()?.parse().ok()
}

fn race_udp_listener(url: &Url, dual_stack: bool, race_udp4: bool) -> bool {
    // P2P-only peers cannot carry data until direct admission. Include both
    // mapped IPv4 endpoints and wildcard listeners expanded from GetIpList.
    (dual_stack && url.scheme() == "udp") || (race_udp4 && udp4_literal(url).is_some())
}

fn mapped_listener_port(url: &Url) -> Option<u16> {
    url.port()
        .or_else(|| crate::connectivity::protocol::protocol_default_port(url.scheme()))
}

async fn resolve_mapped_listener_addrs(
    listener: &Url,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<Vec<SocketAddr>> {
    if listener.scheme() == "udp"
        && let Ok(addr) = resolve_literal_url(listener, IpVersion::Both)
    {
        return Ok(vec![addr]);
    }
    let port = mapped_listener_port(listener)
        .ok_or_else(|| anyhow::anyhow!("listener has no default port: {listener}"))?;
    resolve_url_addrs(
        listener,
        port,
        context.with_ip_version(IpVersion::Both),
        dns,
    )
    .await
}

fn resolve_literal_url(url: &Url, ip_version: IpVersion) -> anyhow::Result<SocketAddr> {
    let port =
        mapped_listener_port(url).ok_or_else(|| anyhow::anyhow!("listener has no port: {url}"))?;
    if matches!(ip_version, IpVersion::V4 | IpVersion::Both)
        && let Some(ip) = udp4_literal(url)
    {
        return Ok(SocketAddr::from((ip, port)));
    }
    match (url.host(), ip_version) {
        (Some(Host::Ipv6(ip)), IpVersion::V6 | IpVersion::Both) => {
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => anyhow::bail!("URL host does not match {ip_version:?}: {url}"),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<H> DirectConnectorRpcHandler<H>
    where
        H: DirectConnectorHost,
    {
        pub(crate) fn new_with_stun(
            host: Arc<H>,
            socket_context: SocketContext,
            stun: Option<Arc<dyn StunInfoProvider>>,
        ) -> Self {
            let running_listeners = Arc::new(NoLocalListeners);
            Self {
                host,
                peer_manager: None,
                running_listeners,
                socket_context,
                foreign_config: None,
                stun,
                ipv6: None,
            }
        }
    }

    #[test]
    fn only_public_udp4_literals_are_reverse_punch_candidates() {
        for s in [
            "udp://192.168.1.1:40121",
            "udp://127.0.0.1:40121",
            "udp://0.0.0.0:40121",
            "udp://169.254.1.2:40121",
            "udp://224.0.0.1:40121",
            "udp://255.255.255.255:40121",
            "udp://[::1]:40121",
            "udp://example.org:40121",
            "tcp://192.0.2.9:40121",
        ] {
            assert!(
                !udp4_literal(&Url::parse(s).unwrap()).is_some_and(is_public_ipv4),
                "{s}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn foreign_punch_requests_follow_live_policy_on_both_families() {
        use crate::host::testkit::TestHost;
        use std::sync::atomic::Ordering;

        let runtime = CoreRuntimeConfigStore::new(Default::default(), Default::default());
        let host = Arc::new(TestHost::default());
        let handler = DirectConnectorRpcHandler::new_for_foreign_network_with_stun(
            host.clone(),
            SocketContext::default(),
            None,
            runtime.clone(),
        );
        let request = SendUdpHolePunchPacketRequest {
            listener_port: 40121,
            connector_addrs: vec![
                SocketAddr::from(([127, 0, 0, 1], 50100)).into(),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 50101)).into(),
            ],
            ..Default::default()
        };
        let send =
            || handler.send_udp_hole_punch_packet(BaseController::default(), request.clone());
        runtime.update_peer_with(|peer| peer.flags.disable_udp_hole_punching = true);
        send().await.unwrap();
        runtime.update_peer_with(|peer| {
            peer.flags.disable_p2p = true;
            peer.flags.disable_udp_hole_punching = false;
        });
        send().await.unwrap();
        assert_eq!(host.udp_control_binds.load(Ordering::Relaxed), 0);
        runtime.update_peer_with(|peer| peer.flags.disable_p2p = false);
        send().await.unwrap();
        assert_eq!(host.udp_control_binds.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn public_udp4_survives_listener_expansion_and_url_round_trip() {
        let mut wildcard = Url::parse("udp://0.0.0.0:49152").unwrap();
        let addr: SocketAddr = "192.0.2.9:49152".parse().unwrap();
        wildcard.set_ip_host(addr.ip()).unwrap();
        for url in [wildcard.clone(), Url::parse(wildcard.as_str()).unwrap()] {
            assert_eq!(resolve_literal_url(&url, IpVersion::V4).unwrap(), addr);
        }
        for s in ["udp://example.org:49152", "udp://[::1]:49152"] {
            assert!(resolve_literal_url(&Url::parse(s).unwrap(), IpVersion::V4).is_err());
        }
    }

    #[test]
    fn udp4_race_includes_mapped_and_wildcard_listeners_without_adding_dns() {
        for (s, ipv4) in [
            ("udp://192.0.2.10:11010", true),
            ("udp://0.0.0.0:11010", true),
            ("udp://host.example:11010", false),
            ("udp://[::]:11010", false),
        ] {
            let url = Url::parse(s).unwrap();
            assert_eq!(race_udp_listener(&url, false, true), ipv4);
            assert!(!race_udp_listener(&url, false, false));
            assert!(race_udp_listener(&url, true, false));
        }
        let tcp = Url::parse("tcp://0.0.0.0:11010").unwrap();
        assert!(!race_udp_listener(&tcp, true, true));
    }

    #[test]
    fn faketcp_uses_specialized_tcp_socket_without_interface_binding() {
        let transport =
            DirectTransport::from_url(&"faketcp://127.0.0.1:11013".parse().unwrap()).unwrap();

        assert_eq!(transport, DirectTransport::Tcp(TcpSocketPurpose::FakeTcp));
        assert!(!transport.supports_interface_bind());
        assert!(!transport.is_udp());
    }

    #[test]
    fn connector_address_request_deduplicates_and_caps() {
        let mut request = SendUdpHolePunchPacketRequest {
            listener_port: 11010,
            ..Default::default()
        };
        for port in 1..=20 {
            request
                .connector_addrs
                .push(SocketAddr::from(([127, 0, 0, 1], port)).into());
        }
        request
            .connector_addrs
            .push(SocketAddr::from(([127, 0, 0, 1], 1)).into());

        let (_, addrs, _) = connector_addrs_from_request(request).unwrap();
        assert_eq!(addrs.len(), MAX_UDP_HOLE_PUNCH_CONNECTOR_ADDRS);
        assert_eq!(addrs[0], SocketAddr::from(([127, 0, 0, 1], 1)));
    }

    #[test]
    fn expiring_set_removes_expired_entries() {
        let set = ExpiringSet::default();
        set.insert(7u32, Duration::ZERO);
        assert!(!set.contains(&7));
    }
}
