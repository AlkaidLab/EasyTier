use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use tokio::{
    sync::{Mutex, watch},
    task::JoinSet,
};
use tokio_util::task::AbortOnDropHandle;
use url::{Host, Url};

use crate::{
    connectivity::{
        hole_punch::udp::UdpPunchSocket,
        transport::{ConnectedTransport, ConnectedUdpSession},
    },
    foundation::time::sleep,
    proto::peer_rpc::GetIpListResponse,
    socket::{
        IpVersion,
        udp::{
            UdpBindOptions, UdpSessionLayer, UdpSessionSocket, VirtualUdpSocket,
            VirtualUdpSocketFactory,
        },
    },
};

use super::{DirectConnectorData, DirectConnectorHost};

const LISTENER_IDLE: Duration = Duration::from_secs(30);
const MAX_PENDING_HANDSHAKES: usize = 16;
const IPV4_REVERSE_DELAY: Duration = Duration::from_millis(200);

struct Lease {
    url: Url,
    renew: watch::Sender<()>,
    _task: AbortOnDropHandle<()>,
}

// One ephemeral listener per local RPC registration. The peer manager owns the
// registry, so neither the registration nor the accept loop may keep it alive.
pub(super) struct OnDemandListener<H: DirectConnectorHost> {
    data: Weak<DirectConnectorData<H>>,
    lease: Mutex<Option<Lease>>,
}

impl<H: DirectConnectorHost> OnDemandListener<H> {
    pub(super) fn new(data: &Arc<DirectConnectorData<H>>) -> Self {
        Self {
            data: Arc::downgrade(data),
            lease: Mutex::new(None),
        }
    }

    pub(super) async fn advertise(
        &self,
        response: &GetIpListResponse,
    ) -> anyhow::Result<Option<Url>> {
        let Some(data) = self.data.upgrade() else {
            return Ok(None);
        };
        if !data.allow_ipv6_punch() {
            return Ok(None);
        }
        for url in response.listeners.iter().cloned().map(Url::from) {
            if url.scheme() == "udp"
                && url.port().is_some_and(|port| port != 0)
                && let Some(Host::Ipv6(ip)) = url.host()
                && (ip.is_unspecified() || data.is_usable_public_ipv6(&ip).await)
            {
                return Ok(None);
            }
        }
        let mut usable = false;
        for ip in response.interface_ipv6s.iter().chain(&response.public_ipv6) {
            if data.is_usable_public_ipv6(&(*ip).into()).await {
                usable = true;
                break;
            }
        }
        if !usable {
            return Ok(None);
        }
        let mut lease = self.lease.lock().await;
        if let Some(current) = lease.as_ref()
            && current.renew.send(()).is_ok()
        {
            return Ok(Some(current.url.clone()));
        }

        let socket = data
            .host
            .bind_udp(
                UdpBindOptions::hole_punch_candidate()
                    .with_only_v6(true)
                    .with_context(
                        data.options
                            .udp_bind
                            .context
                            .clone()
                            .with_ip_version(IpVersion::V6),
                    )
                    .with_local_addr(Some("[::]:0".parse()?)),
            )
            .await?;
        let addr = socket.local_addr()?;
        anyhow::ensure!(
            addr.is_ipv6() && addr.port() != 0,
            "invalid UDP6 bind address"
        );
        let url = Url::parse(&format!("udp://[::]:{}", addr.port()))?;
        let layer = Arc::new(UdpSessionLayer::new_with_stun_responder(
            socket,
            data.host.clone(),
        ));
        let peer_manager = Arc::downgrade(&data.peer_manager);
        let protocol = data.protocol.clone();
        let (renew, mut renewed) = watch::channel(());
        let task = tokio::spawn(async move {
            let mut admissions = JoinSet::new();
            loop {
                let idle = sleep(LISTENER_IDLE);
                tokio::pin!(idle);
                loop {
                    tokio::select! {
                        biased;
                        result = renewed.changed() => {
                            if result.is_err() { return; }
                            break;
                        }
                        _ = &mut idle => {
                            if layer.active_session_count() == 0 && admissions.is_empty() { return; }
                            break;
                        }
                        Some(_) = admissions.join_next(), if !admissions.is_empty() => {}
                        session = layer.accept(), if admissions.len() < MAX_PENDING_HANDSHAKES => {
                            let Ok(session) = session else { return };
                            let Ok(remote) = session.peer_addr() else { continue };
                            let Some(manager) = peer_manager.upgrade() else { return };
                            let protocol = protocol.clone();
                            let (connected, url) = UdpPunchSocket::new(session, remote, layer.clone()).into_connected();
                            admissions.spawn(async move {
                                let result: anyhow::Result<()> = async {
                                    let tunnel = protocol.upgrade_client(ConnectedTransport::Udp(connected), url).await?;
                                    manager.add_tunnel_as_server(tunnel, true).await?;
                                    Ok(())
                                }.await;
                                if let Err(error) = result {
                                    tracing::debug!(?error, "temporary UDP6 peer admission failed");
                                }
                            });
                        }
                    }
                }
            }
        });
        *lease = Some(Lease {
            url: url.clone(),
            renew,
            _task: AbortOnDropHandle::new(task),
        });
        Ok(Some(url))
    }
}

// Only a slow or failed ordinary dial should allocate a second socket for
// STUN. Its receive loop must not consume the first socket's UDP handshake.
// Race sessions only, leaving protocol upgrade and peer admission to the winner.
pub(super) async fn direct_or_reverse<T>(
    direct: impl Future<Output = anyhow::Result<T>>,
    reverse: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::pin!(direct, reverse);
    tokio::select! {
        biased;
        result = &mut direct => return match result {
            Ok(session) => Ok(session),
            Err(_) => reverse.await,
        },
        _ = sleep(IPV4_REVERSE_DELAY) => {}
    }
    tokio::select! {
        biased;
        result = &mut direct => match result {
            Ok(session) => Ok(session),
            Err(_) => reverse.await,
        },
        result = &mut reverse => match result {
            Ok(session) => Ok(session),
            Err(_) => direct.await,
        },
    }
}

// A delayed or unsupported reverse punch must never gate a successful session.
// Poll the RPC first so its first send overlaps the initial UDP SYN.
pub(super) async fn with_reverse_punch<T>(
    punch: impl Future<Output = anyhow::Result<()>>,
    connect: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::pin!(connect);
    tokio::select! {
        biased;
        _ = punch => connect.await,
        result = &mut connect => result,
    }
}

pub(super) async fn connect_with_socket<H>(
    host: Arc<H>,
    socket: Arc<<H as VirtualUdpSocketFactory>::Socket>,
    remote_addr: SocketAddr,
) -> anyhow::Result<ConnectedUdpSession>
where
    H: DirectConnectorHost,
{
    let layer = Arc::new(UdpSessionLayer::new_with_stun_responder(socket, host));
    let session = layer.connect(remote_addr).await?;
    Ok(ConnectedUdpSession::new(session, layer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn direct_udp4_failure_starts_reverse_without_waiting() {
        let result = direct_or_reverse(async { anyhow::bail!("dial failed") }, async { Ok(42) });
        assert_eq!(
            crate::foundation::time::timeout(Duration::from_millis(50), result)
                .await
                .unwrap()
                .unwrap(),
            42
        );
    }

    #[tokio::test]
    async fn quick_udp4_dial_never_starts_mapping() {
        let session =
            direct_or_reverse(async { Ok(7) }, async { panic!("unnecessary STUN query") })
                .await
                .unwrap();
        assert_eq!(session, 7);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_mapping_does_not_cancel_ordinary_udp4() {
        let direct = async {
            sleep(Duration::from_millis(350)).await;
            Ok(7)
        };
        let start = tokio::time::Instant::now();
        let reverse = async {
            assert_eq!(start.elapsed(), IPV4_REVERSE_DELAY);
            anyhow::bail!("no mapping")
        };
        assert_eq!(direct_or_reverse(direct, reverse).await.unwrap(), 7);
    }

    #[tokio::test]
    async fn handshake_can_finish_while_reverse_rpc_is_pending() {
        let (sent, started) = tokio::sync::oneshot::channel();
        let punch = async {
            sent.send(()).unwrap();
            std::future::pending().await
        };
        let connect = async {
            started.await?;
            Ok(42)
        };
        assert_eq!(
            crate::foundation::time::timeout(
                Duration::from_secs(1),
                with_reverse_punch(punch, connect)
            )
            .await
            .unwrap()
            .unwrap(),
            42
        );
    }

    #[tokio::test]
    async fn reverse_rpc_does_not_decide_session_success() {
        let rejected = async { anyhow::bail!("older peer rejected reverse RPC") };
        assert!(with_reverse_punch(rejected, async { Ok(()) }).await.is_ok());
        let failed = async { anyhow::bail!("no UDP handshake") };
        assert!(
            with_reverse_punch::<()>(async { Ok(()) }, failed)
                .await
                .is_err()
        );
    }
}
