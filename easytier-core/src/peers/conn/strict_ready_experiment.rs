//! Isolated test model. This does not authenticate a real Noise handshake,
//! commit a real session, serialize network packets or enable streaming.

use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, PartialEq, Eq)]
struct Binding {
    version: u32,
    transcript: [u8; 32],
    client_key: [u8; 32],
    server_key: [u8; 32],
    client_peer: u32,
    server_peer: u32,
    client_conn: [u8; 16],
    server_conn: [u8; 16],
    session_generation: u32,
}

impl Binding {
    fn valid(&self) -> bool {
        self.version == 1
            && self.session_generation != 0
            && self.client_peer != 0
            && self.server_peer != 0
            && self.client_peer != self.server_peer
            && self.transcript != [0; 32]
            && self.client_key != [0; 32]
            && self.server_key != [0; 32]
            && self.client_key != self.server_key
            && self.client_conn != [0; 16]
            && self.server_conn != [0; 16]
            && self.client_conn != self.server_conn
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"easytier/strict-ready/context/v1\0");
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.transcript);
        out.extend_from_slice(&self.client_key);
        out.extend_from_slice(&self.server_key);
        out.extend_from_slice(&self.client_peer.to_be_bytes());
        out.extend_from_slice(&self.server_peer.to_be_bytes());
        out.extend_from_slice(&self.client_conn);
        out.extend_from_slice(&self.server_conn);
        out.extend_from_slice(&self.session_generation.to_be_bytes());
        out
    }
}

// Test-only root material. Real code must bind this to a successfully
// authenticated Noise session, protect it and erase it on all exit paths.
struct Root([u8; 32]);

#[derive(Clone)]
struct Ready {
    binding: Binding,
    challenge: [u8; 32],
    tag: [u8; 32],
}

#[derive(Clone)]
struct Ack {
    binding: Binding,
    challenge: [u8; 32],
    tag: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
enum Reject {
    InvalidBinding,
    InvalidEvidence,
    MissingOrExpired,
    WrongState,
    WrongBinding,
    Authentication,
    Replay,
}

// HKDF-Extract followed by one HKDF-Expand block, with separate direction
// labels. The transcript is a public salt, not the secret input.
fn derive(root: &Root, binding: &Binding, label: &[u8]) -> [u8; 32] {
    let mut extract = <HmacSha256 as Mac>::new_from_slice(&binding.transcript).unwrap();
    extract.update(&root.0);
    let prk = extract.finalize().into_bytes();
    let mut expand = <HmacSha256 as Mac>::new_from_slice(&prk).unwrap();
    expand.update(b"easytier/strict-ready/key/v1\0");
    expand.update(label);
    expand.update(&binding.encode());
    expand.update(&[1]);
    expand.finalize().into_bytes().into()
}

fn ready_mac(root: &Root, binding: &Binding, challenge: &[u8; 32]) -> HmacSha256 {
    let key = derive(root, binding, b"server-to-client\0");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).unwrap();
    mac.update(b"easytier/strict-ready/message/v1\0");
    mac.update(&binding.encode());
    mac.update(challenge);
    mac
}

fn ack_mac(root: &Root, ready: &Ready) -> HmacSha256 {
    let key = derive(root, &ready.binding, b"client-to-server\0");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).unwrap();
    mac.update(b"easytier/strict-ack/message/v1\0");
    mac.update(&ready.binding.encode());
    mac.update(&ready.challenge);
    mac.update(&ready.tag);
    mac
}

// Synthetic evidence models sequencing only. Booleans are NOT production
// authentication or proof of a session commit.
struct SyntheticEvidence {
    noise_verified: bool,
    peer_authorized: bool,
    version_verified: bool,
    session_committed: bool,
}

enum ServerState {
    AwaitEvidence,
    AwaitAck(Ready),
    Confirmed,
    Closed,
}

struct Server {
    binding: Binding,
    root: Root,
    deadline: Instant,
    state: ServerState,
}

impl Server {
    fn new(binding: Binding, root: [u8; 32], deadline: Instant) -> Result<Self, Reject> {
        if !binding.valid() || root == [0; 32] {
            return Err(Reject::InvalidBinding);
        }
        Ok(Self {
            binding,
            root: Root(root),
            deadline,
            state: ServerState::AwaitEvidence,
        })
    }

    fn committed_ready(
        &mut self,
        evidence: SyntheticEvidence,
        challenge: [u8; 32],
        now: Instant,
    ) -> Result<Ready, Reject> {
        if !matches!(self.state, ServerState::AwaitEvidence) {
            return Err(Reject::WrongState);
        }
        if now >= self.deadline {
            self.state = ServerState::Closed;
            return Err(Reject::MissingOrExpired);
        }
        if !evidence.noise_verified
            || !evidence.peer_authorized
            || !evidence.version_verified
            || !evidence.session_committed
            || challenge == [0; 32]
        {
            self.state = ServerState::Closed;
            return Err(Reject::InvalidEvidence);
        }
        let tag = ready_mac(&self.root, &self.binding, &challenge)
            .finalize()
            .into_bytes()
            .into();
        let ready = Ready {
            binding: self.binding.clone(),
            challenge,
            tag,
        };
        self.state = ServerState::AwaitAck(ready.clone());
        Ok(ready)
    }

    // None means no ACK arrived; it is never interpreted as success.
    fn receive_ack(&mut self, ack: Option<&Ack>, now: Instant) -> Result<bool, Reject> {
        if matches!(self.state, ServerState::Confirmed) {
            return Err(Reject::Replay);
        }
        if now >= self.deadline {
            self.state = ServerState::Closed;
            return Err(Reject::MissingOrExpired);
        }
        let ServerState::AwaitAck(ready) = &self.state else {
            return Err(Reject::WrongState);
        };
        let Some(ack) = ack else {
            return Ok(false);
        };
        if ack.binding != ready.binding || ack.challenge != ready.challenge {
            self.state = ServerState::Closed;
            return Err(Reject::WrongBinding);
        }
        if ack_mac(&self.root, ready).verify_slice(&ack.tag).is_err() {
            self.state = ServerState::Closed;
            return Err(Reject::Authentication);
        }
        self.state = ServerState::Confirmed;
        Ok(true)
    }

    fn confirmed(&self) -> bool {
        matches!(self.state, ServerState::Confirmed)
    }
    fn business_enabled(&self) -> bool {
        false
    } // AAD data path is not wired.
}

enum ClientState {
    AwaitReady,
    AckPrepared,
    Closed,
}

struct Client {
    binding: Binding,
    root: Root,
    deadline: Instant,
    state: ClientState,
}

impl Client {
    fn new(binding: Binding, root: [u8; 32], deadline: Instant) -> Result<Self, Reject> {
        if !binding.valid() || root == [0; 32] {
            return Err(Reject::InvalidBinding);
        }
        Ok(Self {
            binding,
            root: Root(root),
            deadline,
            state: ClientState::AwaitReady,
        })
    }

    fn receive_ready(
        &mut self,
        ready: Option<&Ready>,
        now: Instant,
    ) -> Result<Option<Ack>, Reject> {
        if matches!(self.state, ClientState::AckPrepared) {
            return Err(Reject::Replay);
        }
        if now >= self.deadline {
            self.state = ClientState::Closed;
            return Err(Reject::MissingOrExpired);
        }
        if !matches!(self.state, ClientState::AwaitReady) {
            return Err(Reject::WrongState);
        }
        let Some(ready) = ready else {
            return Ok(None);
        };
        if ready.binding != self.binding || ready.challenge == [0; 32] {
            self.state = ClientState::Closed;
            return Err(Reject::WrongBinding);
        }
        if ready_mac(&self.root, &self.binding, &ready.challenge)
            .verify_slice(&ready.tag)
            .is_err()
        {
            self.state = ClientState::Closed;
            return Err(Reject::Authentication);
        }
        let tag = ack_mac(&self.root, ready).finalize().into_bytes().into();
        self.state = ClientState::AckPrepared;
        Ok(Some(Ack {
            binding: ready.binding.clone(),
            challenge: ready.challenge,
            tag,
        }))
    }

    fn business_enabled(&self) -> bool {
        false
    } // AAD data path is not wired.
}

fn fixture() -> Binding {
    Binding {
        version: 1,
        transcript: [1; 32],
        client_key: [2; 32],
        server_key: [3; 32],
        client_peer: 11,
        server_peer: 22,
        client_conn: [4; 16],
        server_conn: [5; 16],
        session_generation: 7,
    }
}

fn accepted_evidence() -> SyntheticEvidence {
    SyntheticEvidence {
        noise_verified: true,
        peer_authorized: true,
        version_verified: true,
        session_committed: true,
    }
}

#[test]
fn ready_ack_succeeds_once_but_data_remains_disabled() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(10);
    let root = [8; 32];
    let mut server = Server::new(fixture(), root, deadline).unwrap();
    let mut client = Client::new(fixture(), root, deadline).unwrap();
    let ready = server
        .committed_ready(accepted_evidence(), [9; 32], now)
        .unwrap();
    assert!(!server.confirmed() && !server.business_enabled() && !client.business_enabled());
    let ack = client.receive_ready(Some(&ready), now).unwrap().unwrap();
    assert!(!server.confirmed());
    assert_eq!(server.receive_ack(None, now).unwrap(), false); // dropped/reordered ACK
    assert!(!server.confirmed() && !server.business_enabled());
    assert!(server.receive_ack(Some(&ack), now).unwrap());
    assert!(server.confirmed() && !server.business_enabled() && !client.business_enabled());
    assert_eq!(server.receive_ack(Some(&ack), now), Err(Reject::Replay));
    assert!(matches!(
        client.receive_ready(Some(&ready), now),
        Err(Reject::Replay)
    ));
}

#[test]
fn server_needs_all_synthetic_evidence_and_ack_must_not_arrive_early() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(10);
    for missing in 0..4 {
        let mut s = Server::new(fixture(), [8; 32], deadline).unwrap();
        assert_eq!(s.receive_ack(None, now), Err(Reject::WrongState));
        let early_ack = Ack {
            binding: fixture(),
            challenge: [9; 32],
            tag: [7; 32],
        };
        assert_eq!(
            s.receive_ack(Some(&early_ack), now),
            Err(Reject::WrongState)
        );
        let mut e = accepted_evidence();
        match missing {
            0 => e.noise_verified = false,
            1 => e.peer_authorized = false,
            2 => e.version_verified = false,
            _ => e.session_committed = false,
        }
        assert!(matches!(
            s.committed_ready(e, [9; 32], now),
            Err(Reject::InvalidEvidence)
        ));
        assert!(!s.confirmed() && !s.business_enabled());
    }
}

#[test]
fn ready_timeout_and_lost_ack_never_enable_server() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let mut c = Client::new(fixture(), [8; 32], deadline).unwrap();
    assert!(c.receive_ready(None, now).unwrap().is_none());
    assert!(matches!(
        c.receive_ready(None, deadline),
        Err(Reject::MissingOrExpired)
    ));
    let mut s = Server::new(fixture(), [8; 32], deadline).unwrap();
    let _ready = s
        .committed_ready(accepted_evidence(), [9; 32], now)
        .unwrap();
    assert_eq!(s.receive_ack(None, now), Ok(false));
    assert_eq!(s.receive_ack(None, deadline), Err(Reject::MissingOrExpired));
    assert!(!s.confirmed() && !s.business_enabled());
}

#[test]
fn rejects_tamper_wrong_direction_and_cross_connection_replay() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(10);
    let root = [8; 32];
    let mut s = Server::new(fixture(), root, deadline).unwrap();
    let ready = s
        .committed_ready(accepted_evidence(), [9; 32], now)
        .unwrap();
    let mut tampered = ready.clone();
    tampered.tag[0] ^= 1;
    let mut c = Client::new(fixture(), root, deadline).unwrap();
    assert!(matches!(
        c.receive_ready(Some(&tampered), now),
        Err(Reject::Authentication)
    ));
    assert!(!c.business_enabled());
    let mut wrong_direction = ready.clone();
    wrong_direction.tag = ack_mac(&Root(root), &ready).finalize().into_bytes().into();
    let mut c = Client::new(fixture(), root, deadline).unwrap();
    assert!(matches!(
        c.receive_ready(Some(&wrong_direction), now),
        Err(Reject::Authentication)
    ));
    let mut another = fixture();
    another.client_conn = [6; 16];
    let mut c = Client::new(another, root, deadline).unwrap();
    assert!(matches!(
        c.receive_ready(Some(&ready), now),
        Err(Reject::WrongBinding)
    ));
    let mut c = Client::new(fixture(), root, deadline).unwrap();
    let mut ack = c.receive_ready(Some(&ready), now).unwrap().unwrap();
    ack.tag[0] ^= 1;
    assert_eq!(s.receive_ack(Some(&ack), now), Err(Reject::Authentication));
    assert!(!s.confirmed());
}

#[test]
fn altered_context_is_not_authenticated_even_if_expected_context_changes() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(10);
    let root = [8; 32];
    let mut s = Server::new(fixture(), root, deadline).unwrap();
    let ready = s
        .committed_ready(accepted_evidence(), [9; 32], now)
        .unwrap();
    for field in 0..8 {
        let mut altered = ready.clone();
        match field {
            0 => altered.binding.transcript[0] ^= 1,
            1 => altered.binding.client_key[0] ^= 1,
            2 => altered.binding.server_key[0] ^= 1,
            3 => altered.binding.client_peer += 1,
            4 => altered.binding.server_peer += 1,
            5 => altered.binding.client_conn[0] ^= 1,
            6 => altered.binding.server_conn[0] ^= 1,
            _ => altered.binding.session_generation += 1,
        }
        // Even an independently changed expected context does not validate the
        // old tag: every field is covered by the per-connection MAC.
        let mut c = Client::new(altered.binding.clone(), root, deadline).unwrap();
        assert!(matches!(
            c.receive_ready(Some(&altered), now),
            Err(Reject::Authentication)
        ));
    }
    let mut bad_version = ready.clone();
    bad_version.binding.version = 2;
    let mut c = Client::new(fixture(), root, deadline).unwrap();
    assert!(matches!(
        c.receive_ready(Some(&bad_version), now),
        Err(Reject::WrongBinding)
    ));
}

#[test]
fn ack_cannot_cross_connections_or_use_ready_direction_key() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(10);
    let root = [8; 32];
    let mut a = Server::new(fixture(), root, deadline).unwrap();
    let ready_a = a
        .committed_ready(accepted_evidence(), [9; 32], now)
        .unwrap();
    let mut client = Client::new(fixture(), root, deadline).unwrap();
    let ack_a = client.receive_ready(Some(&ready_a), now).unwrap().unwrap();
    let mut other = fixture();
    other.client_conn = [6; 16];
    let mut b = Server::new(other, root, deadline).unwrap();
    let _ready_b = b
        .committed_ready(accepted_evidence(), [10; 32], now)
        .unwrap();
    assert_eq!(b.receive_ack(Some(&ack_a), now), Err(Reject::WrongBinding));
    assert!(!b.confirmed() && !b.business_enabled());

    let mut a = Server::new(fixture(), root, deadline).unwrap();
    let ready = a
        .committed_ready(accepted_evidence(), [9; 32], now)
        .unwrap();
    let mut client = Client::new(fixture(), root, deadline).unwrap();
    let mut ack = client.receive_ready(Some(&ready), now).unwrap().unwrap();
    ack.tag = ready.tag; // server-to-client tag is not a valid client-to-server ACK
    assert_eq!(a.receive_ack(Some(&ack), now), Err(Reject::Authentication));
    assert!(!a.confirmed());
}
