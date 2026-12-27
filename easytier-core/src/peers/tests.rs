use std::sync::Arc;

use crate::foundation::time::{Duration, timeout};

use crate::{
    packet::{PacketType, ZCPacket},
    peers::{
        conn::{peer_conn::PeerConn, peer_map::PeerMap, peer_session::PeerSessionStore},
        context::NetworkIdentity,
        create_packet_recv_chan,
        error::Error,
        test_support::NoopPeerContext,
    },
    tunnel::ring::create_ring_tunnel_pair,
};

impl PeerConn {
    #[tracing::instrument]
    async fn do_handshake_as_server(&mut self) -> Result<(), Error> {
        self.do_handshake_as_server_ext(|_, _| Ok(())).await
    }
}

#[tokio::test]
async fn peer_conn_handshake_over_memory_tunnel() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert_eq!(client.get_peer_id(), 2);
    assert_eq!(server.get_peer_id(), 1);
}

#[tokio::test]
async fn peer_conn_handshake_matches_plaintext_secret_identity() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::new(NetworkIdentity {
        network_name: "net".to_string(),
        network_secret: Some("secret".to_string()),
        network_secret_digest: None,
    }));
    let server_ctx = Arc::new(NoopPeerContext::new(NetworkIdentity {
        network_name: "net".to_string(),
        network_secret: Some("secret".to_string()),
        network_secret_digest: None,
    }));

    let mut client = PeerConn::new(1, client_ctx, client_tunnel, peer_session_store.clone());
    let mut server = PeerConn::new(2, server_ctx, server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client.do_handshake_as_client(),
        server.do_handshake_as_server()
    );

    client_ret.unwrap();
    server_ret.unwrap();
    assert!(client.matches_local_network_secret());
    assert!(server.matches_local_network_secret());
}

#[tokio::test]
async fn peer_map_forwards_packet_over_memory_tunnel() {
    let peer_session_store = Arc::new(PeerSessionStore::new());
    let (client_tunnel, server_tunnel) = create_ring_tunnel_pair();
    let client_ctx = Arc::new(NoopPeerContext::default());
    let server_ctx = Arc::new(NoopPeerContext::default());

    let mut client_conn = PeerConn::new(
        1,
        client_ctx.clone(),
        client_tunnel,
        peer_session_store.clone(),
    );
    let mut server_conn = PeerConn::new(2, server_ctx.clone(), server_tunnel, peer_session_store);

    let (client_ret, server_ret) = tokio::join!(
        client_conn.do_handshake_as_client(),
        server_conn.do_handshake_as_server()
    );
    client_ret.unwrap();
    server_ret.unwrap();

    let (client_tx, _client_rx) = create_packet_recv_chan();
    let (server_tx, mut server_rx) = create_packet_recv_chan();
    let client_map = PeerMap::new(client_tx, client_ctx, 1);
    let server_map = PeerMap::new(server_tx, server_ctx, 2);

    client_map.add_new_peer_conn(client_conn).await.unwrap();
    server_map.add_new_peer_conn(server_conn).await.unwrap();

    let mut packet = ZCPacket::new_with_payload(b"hello");
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    client_map.send_msg_directly(packet, 2).await.unwrap();

    let received = timeout(Duration::from_secs(1), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.payload(), b"hello");
}

// Isolated test fixture: deterministic removal after a successful direct-peer
// check, with a real in-memory connection to the simulated relay next hop.
// The route is deliberately fixed so route convergence cannot hide a fallback.
#[tokio::test]
async fn strict_p2p_direct_disappears_after_check_does_not_fallback() {
    use crate::{
        peers::{
            foreign_network::client::ForeignNetworkClient,
            peer_manager::send_msg_internal,
            relay_peer_map::{RelayPeerMap, RelayRouteTransport},
            route::{NextHopPolicy, Route, RouteInterfaceBox},
        },
        proto::{core_peer::peer::Route as CoreRoute, peer_rpc::RoutePeerInfo},
    };
    use cidr::{Ipv4Cidr, Ipv6Cidr};
    use quanta::Instant;
    use std::{
        collections::BTreeSet,
        net::{Ipv4Addr, Ipv6Addr},
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct FixedRoute;
    #[async_trait::async_trait]
    impl Route for FixedRoute {
        async fn open(&self, _: RouteInterfaceBox) -> Result<u8, ()> {
            Ok(0)
        }
        async fn close(&self) {}
        async fn get_next_hop(&self, peer_id: u32) -> Option<u32> {
            if peer_id == 3 { Some(2) } else { None }
        }
        async fn list_routes(&self) -> Vec<CoreRoute> {
            vec![]
        }
        async fn list_proxy_cidrs(&self) -> BTreeSet<Ipv4Cidr> {
            BTreeSet::new()
        }
        async fn list_proxy_cidrs_v6(&self) -> BTreeSet<Ipv6Cidr> {
            BTreeSet::new()
        }
        async fn get_peer_id_by_ipv4(&self, _: &Ipv4Addr) -> Option<u32> {
            None
        }
        async fn get_peer_id_by_ipv6(&self, _: &Ipv6Addr) -> Option<u32> {
            None
        }
        async fn get_peer_info(&self, _: u32) -> Option<RoutePeerInfo> {
            None
        }
        async fn get_peer_info_last_update_time(&self) -> Instant {
            Instant::now()
        }
        fn get_peer_groups(&self, _: u32) -> Arc<Vec<String>> {
            Arc::new(vec![])
        }
    }

    struct CountingRelay {
        peers: Arc<PeerMap>,
        count: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl RelayRouteTransport for CountingRelay {
        async fn get_route_peer_info(&self, _: u32) -> Option<RoutePeerInfo> {
            None
        }
        async fn send_msg_to_next_hop(
            &self,
            msg: ZCPacket,
            _: u32,
            _: NextHopPolicy,
        ) -> Result<(), Error> {
            self.peers.send_msg_directly(msg, 2).await?;
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    async fn connect(
        a: &Arc<PeerMap>,
        b: &Arc<PeerMap>,
        a_ctx: Arc<NoopPeerContext>,
        b_ctx: Arc<NoopPeerContext>,
        a_id: u32,
        b_id: u32,
    ) {
        let sessions = Arc::new(PeerSessionStore::new());
        let (a_tunnel, b_tunnel) = create_ring_tunnel_pair();
        let mut a_conn = PeerConn::new(a_id, a_ctx, a_tunnel, sessions.clone());
        let mut b_conn = PeerConn::new(b_id, b_ctx, b_tunnel, sessions);
        let (a_result, b_result) = tokio::join!(
            a_conn.do_handshake_as_client(),
            b_conn.do_handshake_as_server()
        );
        a_result.unwrap();
        b_result.unwrap();
        a.add_new_peer_conn(a_conn).await.unwrap();
        b.add_new_peer_conn(b_conn).await.unwrap();
    }

    fn packet() -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(b"test-payload");
        packet.fill_peer_manager_hdr(1, 3, PacketType::Data as u8);
        packet
    }

    let a_ctx = Arc::new(NoopPeerContext::default());
    let b_ctx = Arc::new(NoopPeerContext::default());
    let c_ctx = Arc::new(NoopPeerContext::default());
    let (a_tx, _a_rx) = create_packet_recv_chan();
    let (b_tx, mut b_rx) = create_packet_recv_chan();
    let (c_tx, mut c_rx) = create_packet_recv_chan();
    let a = Arc::new(PeerMap::new(a_tx.clone(), a_ctx.clone(), 1));
    let b = Arc::new(PeerMap::new(b_tx, b_ctx.clone(), 2));
    let c = Arc::new(PeerMap::new(c_tx, c_ctx.clone(), 3));
    a.add_route(Arc::new(FixedRoute)).await;
    connect(&a, &b, a_ctx.clone(), b_ctx, 1, 2).await;
    connect(&a, &c, a_ctx.clone(), c_ctx, 1, 3).await;
    let foreign = Arc::new(ForeignNetworkClient::new(a_ctx.clone(), a_tx, 1));
    let relay_transport = Arc::new(CountingRelay {
        peers: a.clone(),
        count: AtomicUsize::new(0),
    });
    let relay = RelayPeerMap::new(
        relay_transport.clone(),
        a_ctx,
        1,
        Arc::new(PeerSessionStore::new()),
    );

    // The legacy route can deliver when connected. Strict mode without an
    // explicitly injected peer key now fails closed, even with a direct peer.
    assert!(
        send_msg_internal(&a, &foreign, &relay, None, true, packet(), 3)
            .await
            .is_err()
    );
    send_msg_internal(&a, &foreign, &relay, None, false, packet(), 3)
        .await
        .unwrap();
    let direct = timeout(Duration::from_secs(1), c_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(direct.payload(), b"test-payload");

    // Reproduce check-success, disconnect, dispatch without scheduler timing.
    assert!(a.has_peer(3));
    a.close_peer(3).await.unwrap();
    assert!(!a.has_peer(3));
    assert!(a.has_peer(2));
    let result = send_msg_internal(&a, &foreign, &relay, None, true, packet(), 3).await;
    assert!(result.is_err());
    assert_eq!(relay_transport.count.load(Ordering::SeqCst), 0);
    assert!(
        timeout(Duration::from_millis(100), b_rx.recv())
            .await
            .is_err()
    );

    // Relay-positive control: same topology and dispatch, policy off.
    send_msg_internal(&a, &foreign, &relay, None, false, packet(), 3)
        .await
        .unwrap();
    let via_relay = timeout(Duration::from_secs(1), b_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(via_relay.payload(), b"test-payload");
    assert_eq!(relay_transport.count.load(Ordering::SeqCst), 1);
}
