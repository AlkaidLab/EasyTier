//! Shared virtual-socket and DNS fakes for core unit tests.
//!
//! `gateway` and `instance` tests drive the same portable host seams; both use
//! this kit instead of keeping parallel copies. The fakes are inert by
//! default: TCP connects only succeed for proxy-NAT purposes, listeners never
//! accept, UDP sockets never receive, and DNS answers only literal IP hosts.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord};
use crate::socket::{
    tcp::{
        TcpConnectOptions, TcpListenOptions, TcpListenPurpose, TcpSocketPurpose,
        VirtualTcpListener, VirtualTcpListenerFactory, VirtualTcpSocket, VirtualTcpSocketFactory,
    },
    udp::{UdpBindOptions, UdpSocketPurpose, VirtualUdpSocket, VirtualUdpSocketFactory},
};

pub struct TestTcpSocket(pub tokio::io::DuplexStream);

impl AsyncRead for TestTcpSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(_cx, buf)
    }
}

impl AsyncWrite for TestTcpSocket {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(_cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl VirtualTcpSocket for TestTcpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:20000".parse().unwrap())
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:20001".parse().unwrap())
    }
}

pub struct TestTcpListener {
    address: SocketAddr,
    active_listeners: Arc<AtomicUsize>,
    incoming: std::sync::Mutex<Option<TestTcpSocket>>,
}

impl Drop for TestTcpListener {
    fn drop(&mut self) {
        self.active_listeners.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl VirtualTcpListener for TestTcpListener {
    type Socket = TestTcpSocket;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }

    async fn accept(&self) -> io::Result<(Self::Socket, SocketAddr)> {
        if let Some(socket) = self.incoming.lock().unwrap().take() {
            let peer = socket.peer_addr()?;
            return Ok((socket, peer));
        }
        std::future::pending().await
    }
}

pub struct TestUdpSocket(pub SocketAddr);

pub enum HostUdpSocket {
    Inert(TestUdpSocket),
    #[cfg(not(target_os = "wasi"))]
    PublicAlias(tokio::net::UdpSocket),
    #[cfg(not(target_os = "wasi"))]
    Loopback(tokio::net::UdpSocket),
}

#[async_trait::async_trait]
impl VirtualUdpSocket for HostUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Inert(socket) => socket.local_addr(),
            #[cfg(not(target_os = "wasi"))]
            Self::PublicAlias(socket) | Self::Loopback(socket) => socket.local_addr(),
        }
    }
    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Inert(socket) => socket.send_to(data, addr).await,
            #[cfg(not(target_os = "wasi"))]
            Self::PublicAlias(socket) => {
                assert_eq!(addr.ip(), IpAddr::V4(TEST_PUBLIC_IP));
                socket
                    .send_to(data, (std::net::Ipv4Addr::LOCALHOST, addr.port()))
                    .await
            }
            #[cfg(not(target_os = "wasi"))]
            Self::Loopback(socket) => {
                assert!(addr.ip().is_loopback());
                socket.send_to(data, addr).await
            }
        }
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Inert(socket) => socket.recv_from(buf).await,
            #[cfg(not(target_os = "wasi"))]
            Self::PublicAlias(socket) => {
                let (len, addr) = socket.recv_from(buf).await?;
                assert!(addr.ip().is_loopback());
                Ok((len, SocketAddr::from((TEST_PUBLIC_IP, addr.port()))))
            }
            #[cfg(not(target_os = "wasi"))]
            Self::Loopback(socket) => socket.recv_from(buf).await,
        }
    }
}
#[async_trait::async_trait]
impl VirtualUdpSocket for TestUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.0)
    }

    async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
        Ok(data.len())
    }

    async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::pending().await
    }
}

type TcpPeers = tokio::sync::mpsc::UnboundedSender<(SocketAddr, tokio::io::DuplexStream)>;

fn paired_socket(peers: &TcpPeers, addr: SocketAddr) -> anyhow::Result<TestTcpSocket> {
    let (socket, peer) = tokio::io::duplex(1024);
    peers
        .send((addr, peer))
        .map_err(|_| anyhow::anyhow!("test TCP receiver is closed"))?;
    Ok(TestTcpSocket(socket))
}

pub const TEST_PUBLIC_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 9);

#[derive(Default)]
pub struct TestHost {
    pub tcp_binds: AtomicUsize,
    pub active_tcp_listeners: Arc<AtomicUsize>,
    pub udp_binds: AtomicUsize,
    pub udp_control_binds: AtomicUsize,
    pub udp_direct_binds: AtomicUsize,
    pub public_udp4: bool,
    pub udp4_interfaces: Vec<std::net::Ipv4Addr>,
    pub udp4_loopback: bool,
    pub udp6_loopback: bool,
    pub proxy_nat_connections: Option<TcpPeers>,
    /// Supply one client per forwarding listener and expose both ends to the test.
    pub port_forward_connections: Option<TcpPeers>,
    pub reject_socks5_listener: bool,
}

#[async_trait::async_trait]
impl VirtualTcpSocketFactory for TestHost {
    type Socket = TestTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        let peers = match options.purpose {
            TcpSocketPurpose::ProxyNat => self.proxy_nat_connections.as_ref(),
            TcpSocketPurpose::PortForward => self.port_forward_connections.as_ref(),
            _ => None,
        }
        .ok_or_else(|| anyhow::anyhow!("test host TCP connection is disabled"))?;
        paired_socket(peers, options.remote_addr)
    }
}

#[async_trait::async_trait]
impl VirtualTcpListenerFactory for TestHost {
    type Listener = TestTcpListener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
        self.tcp_binds.fetch_add(1, Ordering::Relaxed);
        if self.reject_socks5_listener && options.purpose == TcpListenPurpose::Socks5 {
            anyhow::bail!("test host rejected SOCKS5 listener");
        }
        let address = options
            .bind
            .local_addr
            .unwrap_or_else(|| "127.0.0.1:20000".parse().unwrap());
        // Ephemeral binds still report a fixed nonzero port: the gateway
        // smoltcp connector feeds `local_addr().port()` into the virtual
        // stack, which rejects source port 0 as unaddressable.
        let address = if address.port() == 0 {
            SocketAddr::new(address.ip(), 20000)
        } else {
            address
        };
        let incoming = match (&self.port_forward_connections, options.purpose) {
            (Some(peers), TcpListenPurpose::PortForward) => Some(paired_socket(peers, address)?),
            _ => None,
        };
        self.active_tcp_listeners.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(TestTcpListener {
            address,
            incoming: std::sync::Mutex::new(incoming),
            active_listeners: self.active_tcp_listeners.clone(),
        }))
    }
}

#[async_trait::async_trait]
impl VirtualUdpSocketFactory for TestHost {
    type Socket = HostUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        self.udp_binds.fetch_add(1, Ordering::Relaxed);
        let address = options
            .local_addr
            .unwrap_or_else(|| "127.0.0.1:20002".parse().unwrap());
        if options.purpose == UdpSocketPurpose::HolePunchControl {
            self.udp_control_binds.fetch_add(1, Ordering::Relaxed);
        }
        #[cfg(not(target_os = "wasi"))]
        if self.public_udp4
            && options.purpose == UdpSocketPurpose::DirectConnect
            && address.is_ipv4()
        {
            if !self.udp4_interfaces.is_empty() {
                // Only the second interface has a route. A wildcard bind would
                // silently bypass the caller's interface restriction.
                anyhow::ensure!(address.ip().is_loopback(), "unreachable test interface");
            }
            // The first path is silent. A fresh socket can reach the same
            // random listener via the documentation address, on loopback only.
            if self.udp_direct_binds.fetch_add(1, Ordering::Relaxed) == 0 {
                return Ok(Arc::new(HostUdpSocket::Inert(TestUdpSocket(address))));
            }
            let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            return Ok(Arc::new(HostUdpSocket::PublicAlias(socket)));
        }
        #[cfg(not(target_os = "wasi"))]
        if self.udp4_loopback && address.is_ipv4() {
            let socket =
                tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, address.port()))
                    .await?;
            return Ok(Arc::new(HostUdpSocket::Loopback(socket)));
        }
        #[cfg(not(target_os = "wasi"))]
        if self.udp6_loopback && address.is_ipv6() {
            let socket =
                tokio::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, address.port()))
                    .await?;
            return Ok(Arc::new(HostUdpSocket::Loopback(socket)));
        }
        let address = if address.port() == 0 {
            SocketAddr::new(address.ip(), 20002)
        } else {
            address
        };
        Ok(Arc::new(HostUdpSocket::Inert(TestUdpSocket(address))))
    }
}

pub struct TestDns;

#[async_trait::async_trait]
impl DnsResolver for TestDns {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        Ok(query.host.parse().into_iter().collect())
    }
}

#[async_trait::async_trait]
impl DnsRecordResolver for TestDns {
    async fn resolve_txt(&self, _query: DnsQuery) -> anyhow::Result<String> {
        anyhow::bail!("test DNS has no TXT records")
    }

    async fn resolve_srv(&self, _query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        Ok(Vec::new())
    }
}
