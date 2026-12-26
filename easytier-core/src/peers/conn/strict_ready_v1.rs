//! Strict-data v1 Ready/Ack wire protocol (research wiring).
//!
//! After a completed Noise handshake on a connection that negotiated strict
//! data v1, the responder sends `StrictReady` and the initiator answers with
//! `StrictReadyAck`. Both messages are bound to the final Noise handshake
//! transcript, both static keys, both peer ids and the session generation, and
//! are MACed under keys derived from the session root key. Business data stays
//! denied on both endpoints until the connection-local phase reaches
//! `DataV1Ready`.
//!
//! Research scope: the phase is connection-local only, there is no revocation
//! race handling here, and no production policy provisions the expected peer
//! key. This module never authorizes a peer by itself.

use std::sync::{Arc, RwLock};

use crossbeam_utils::atomic::AtomicCell;
use hmac::{Hmac, Mac};
use prost::Message;
use sha2::{Digest as _, Sha256};
use zerocopy::AsBytes;

use crate::proto::peer_rpc::{StrictReadyAckV1Pb, StrictReadyV1Pb};

type HmacSha256 = Hmac<sha2::Sha256>;

const DOMAIN: &[u8] = b"easytier/strict-ready/wire/v1\0";
const LABEL_READY: &[u8] = b"et-strict-ready/v1/server-to-client\0";
const LABEL_ACK: &[u8] = b"et-strict-ready/v1/client-to-server\0";

const KEY_SIZE: usize = 32;
const PEER_ID_SIZE: usize = 4;
const VERSION_V1: u32 = 1;

pub(crate) const STRICT_PHASE_PENDING: u8 = 0;
pub(crate) const STRICT_PHASE_DATA_V1_READY: u8 = 1;

/// One immutable binding between a Ready/Ack exchange and the exact Noise
/// handshake, identities and session it authenticates.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StrictReadyBinding {
    pub version: u32,
    pub transcript_hash: [u8; KEY_SIZE],
    pub client_static: [u8; KEY_SIZE],
    pub server_static: [u8; KEY_SIZE],
    pub client_peer: u32,
    pub server_peer: u32,
    pub session_generation: u32,
}

impl StrictReadyBinding {
    pub fn valid(&self) -> bool {
        self.version == VERSION_V1
            && self.session_generation != 0
            && self.client_peer != 0
            && self.server_peer != 0
            && self.client_peer != self.server_peer
            && self.transcript_hash != [0u8; KEY_SIZE]
            && self.client_static != [0u8; KEY_SIZE]
            && self.server_static != [0u8; KEY_SIZE]
            && self.client_static != self.server_static
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN.len() + KEY_SIZE * 3 + PEER_ID_SIZE * 2 + 4 + 4);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.transcript_hash);
        out.extend_from_slice(&self.client_static);
        out.extend_from_slice(&self.server_static);
        out.extend_from_slice(&self.client_peer.to_be_bytes());
        out.extend_from_slice(&self.server_peer.to_be_bytes());
        out.extend_from_slice(&self.session_generation.to_be_bytes());
        out
    }

    fn matches_ready(&self, pb: &StrictReadyV1Pb) -> bool {
        self.version == pb.version
            && self.transcript_hash.as_bytes() == pb.transcript_hash.as_slice()
            && self.client_static.as_bytes() == pb.client_static.as_slice()
            && self.server_static.as_bytes() == pb.server_static.as_slice()
            && self.client_peer == pb.client_peer
            && self.server_peer == pb.server_peer
            && self.session_generation == pb.session_generation
    }

    fn matches_ack(&self, pb: &StrictReadyAckV1Pb) -> bool {
        self.version == pb.version
            && self.transcript_hash.as_bytes() == pb.transcript_hash.as_slice()
            && self.client_static.as_bytes() == pb.client_static.as_slice()
            && self.server_static.as_bytes() == pb.server_static.as_slice()
            && self.client_peer == pb.client_peer
            && self.server_peer == pb.server_peer
            && self.session_generation == pb.session_generation
    }
}

fn hkdf_label_key(root_key: &[u8; KEY_SIZE], label: &[u8]) -> [u8; KEY_SIZE] {
    // HKDF-SHA256 extract with a zero salt, then one expand block.
    let mut extract = HmacSha256::new_from_slice(&[0u8; KEY_SIZE]).unwrap();
    extract.update(root_key);
    let prk = extract.finalize().into_bytes();

    let mut expand = HmacSha256::new_from_slice(&prk).unwrap();
    expand.update(label);
    expand.update(&[1u8]);
    let okm = expand.finalize().into_bytes();
    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(&okm[..KEY_SIZE]);
    key
}

/// Derive the Ready (server-to-client) MAC key from a session root key.
pub(crate) fn strict_ready_key(root_key: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    hkdf_label_key(root_key, LABEL_READY)
}

/// Derive the Ack (client-to-server) MAC key from a session root key.
pub(crate) fn strict_ack_key(root_key: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    hkdf_label_key(root_key, LABEL_ACK)
}

fn mac(key: &[u8; KEY_SIZE], parts: &[&[u8]]) -> [u8; KEY_SIZE] {
    let mut m = HmacSha256::new_from_slice(key).unwrap();
    for part in parts {
        m.update(part);
    }
    let out = m.finalize().into_bytes();
    let mut tag = [0u8; KEY_SIZE];
    tag.copy_from_slice(&out[..KEY_SIZE]);
    tag
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Connection-local strict-data v1 phase machine. One instance is created per
/// v1 connection after its Noise handshake; it is not shared between
/// connections, so a replayed Ready or Ack from one connection can never
/// satisfy another (the binding includes the handshake transcript).
pub(crate) struct StrictReadyV1State {
    role_is_client: bool,
    binding: StrictReadyBinding,
    ready_key: [u8; KEY_SIZE],
    ack_key: [u8; KEY_SIZE],
    phase: Arc<AtomicCell<u8>>,
    // The responder remembers exactly what it sent so an Ack echoing anything
    // else never verifies.
    sent_ready: RwLock<Option<([u8; KEY_SIZE], [u8; KEY_SIZE])>>, // (challenge, tag)
}

impl StrictReadyV1State {
    pub fn new(
        role_is_client: bool,
        binding: StrictReadyBinding,
        root_key: &[u8; KEY_SIZE],
    ) -> Self {
        Self {
            role_is_client,
            ready_key: strict_ready_key(root_key),
            ack_key: strict_ack_key(root_key),
            binding,
            phase: Arc::new(AtomicCell::new(STRICT_PHASE_PENDING)),
            sent_ready: RwLock::new(None),
        }
    }

    pub fn phase_cell(&self) -> Arc<AtomicCell<u8>> {
        self.phase.clone()
    }

    pub fn data_v1_ready(&self) -> bool {
        self.phase.load() == STRICT_PHASE_DATA_V1_READY
    }

    pub fn build_ready(&self, challenge: [u8; KEY_SIZE]) -> StrictReadyV1Pb {
        let encoded = self.binding.encode();
        let tag = mac(&self.ready_key, &[&encoded, &challenge]);
        *self.sent_ready.write().unwrap() = Some((challenge, tag));
        StrictReadyV1Pb {
            version: self.binding.version,
            transcript_hash: self.binding.transcript_hash.to_vec(),
            client_static: self.binding.client_static.to_vec(),
            server_static: self.binding.server_static.to_vec(),
            client_peer: self.binding.client_peer,
            server_peer: self.binding.server_peer,
            session_generation: self.binding.session_generation,
            challenge: challenge.to_vec(),
            tag: tag.to_vec(),
        }
    }

    /// Client: verify a received Ready. On success atomically promote the
    /// phase to DataV1Ready and return the Ack to send back.
    pub fn verify_ready_and_build_ack(
        &self,
        pb: &StrictReadyV1Pb,
    ) -> Result<StrictReadyAckV1Pb, &'static str> {
        if !self.role_is_client {
            return Err("ready received by the responder role");
        }
        if pb.version != VERSION_V1 {
            return Err("unsupported strict ready version");
        }
        if pb.transcript_hash.len() != KEY_SIZE
            || pb.client_static.len() != KEY_SIZE
            || pb.server_static.len() != KEY_SIZE
            || pb.challenge.len() != KEY_SIZE
            || pb.tag.len() != KEY_SIZE
        {
            return Err("malformed strict ready field sizes");
        }
        if self.phase.load() != STRICT_PHASE_PENDING {
            return Err("strict ready replay on an already-ready connection");
        }
        if !self.binding.matches_ready(pb) {
            return Err("strict ready binding mismatch");
        }
        let encoded = self.binding.encode();
        let expected = mac(&self.ready_key, &[&encoded, &pb.challenge]);
        if !constant_time_eq(&expected, &pb.tag) {
            return Err("strict ready authentication failed");
        }

        let ack_tag = mac(&self.ack_key, &[&encoded, &pb.tag]);
        self.phase.store(STRICT_PHASE_DATA_V1_READY);
        Ok(StrictReadyAckV1Pb {
            version: self.binding.version,
            transcript_hash: self.binding.transcript_hash.to_vec(),
            client_static: self.binding.client_static.to_vec(),
            server_static: self.binding.server_static.to_vec(),
            client_peer: self.binding.client_peer,
            server_peer: self.binding.server_peer,
            session_generation: self.binding.session_generation,
            challenge: pb.challenge.clone(),
            ready_tag: pb.tag.clone(),
            tag: ack_tag.to_vec(),
        })
    }

    /// Server: verify a received Ack against exactly the Ready this
    /// connection sent. On success promote the phase to DataV1Ready.
    pub fn verify_ack(&self, pb: &StrictReadyAckV1Pb) -> Result<(), &'static str> {
        if self.role_is_client {
            return Err("ack received by the initiator role");
        }
        if pb.version != VERSION_V1 {
            return Err("unsupported strict ack version");
        }
        if pb.transcript_hash.len() != KEY_SIZE
            || pb.client_static.len() != KEY_SIZE
            || pb.server_static.len() != KEY_SIZE
            || pb.challenge.len() != KEY_SIZE
            || pb.ready_tag.len() != KEY_SIZE
            || pb.tag.len() != KEY_SIZE
        {
            return Err("malformed strict ack field sizes");
        }
        if self.phase.load() != STRICT_PHASE_PENDING {
            return Err("strict ack replay on an already-ready connection");
        }
        let (sent_challenge, sent_tag) = self
            .sent_ready
            .read()
            .unwrap()
            .ok_or("ack received before this connection sent ready")?;
        if !self.binding.matches_ack(pb) {
            return Err("strict ack binding mismatch");
        }
        if pb.challenge.as_slice() != sent_challenge.as_slice()
            || pb.ready_tag.as_slice() != sent_tag.as_slice()
        {
            return Err("strict ack does not echo the ready sent on this connection");
        }
        let encoded = self.binding.encode();
        let expected = mac(&self.ack_key, &[&encoded, &sent_tag]);
        if !constant_time_eq(&expected, &pb.tag) {
            return Err("strict ack authentication failed");
        }
        self.phase.store(STRICT_PHASE_DATA_V1_READY);
        Ok(())
    }
}

/// Decode and length-check a received Ready before any verification runs.
pub(crate) fn decode_ready(payload: &[u8]) -> Result<StrictReadyV1Pb, &'static str> {
    let pb = StrictReadyV1Pb::decode(payload).map_err(|_| "undecodable strict ready")?;
    if pb.version != VERSION_V1
        || pb.transcript_hash.len() != KEY_SIZE
        || pb.client_static.len() != KEY_SIZE
        || pb.server_static.len() != KEY_SIZE
        || pb.challenge.len() != KEY_SIZE
        || pb.tag.len() != KEY_SIZE
    {
        return Err("malformed strict ready field sizes");
    }
    Ok(pb)
}

/// Decode and length-check a received Ack before any verification runs.
pub(crate) fn decode_ack(payload: &[u8]) -> Result<StrictReadyAckV1Pb, &'static str> {
    let pb = StrictReadyAckV1Pb::decode(payload).map_err(|_| "undecodable strict ack")?;
    if pb.version != VERSION_V1
        || pb.transcript_hash.len() != KEY_SIZE
        || pb.client_static.len() != KEY_SIZE
        || pb.server_static.len() != KEY_SIZE
        || pb.challenge.len() != KEY_SIZE
        || pb.ready_tag.len() != KEY_SIZE
        || pb.tag.len() != KEY_SIZE
    {
        return Err("malformed strict ack field sizes");
    }
    Ok(pb)
}

/// Transcript binding for the wire protocol: the final Noise handshake hash
/// plus both static keys. Kept as a plain function so both construction sites
/// compute the identical value.
pub(crate) fn transcript_binding_hash(
    noise_transcript_hash: &[u8],
) -> Result<[u8; KEY_SIZE], &'static str> {
    let mut h = Sha256::new();
    h.update(b"easytier/strict-ready/transcript\0");
    h.update(noise_transcript_hash);
    let out = h.finalize();
    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(&out);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> StrictReadyBinding {
        StrictReadyBinding {
            version: 1,
            transcript_hash: [1; KEY_SIZE],
            client_static: [2; KEY_SIZE],
            server_static: [3; KEY_SIZE],
            client_peer: 7,
            server_peer: 9,
            session_generation: 4,
        }
    }

    fn root() -> [u8; KEY_SIZE] {
        [5; KEY_SIZE]
    }

    #[test]
    fn ready_ack_round_trip_promotes_once() {
        let client = StrictReadyV1State::new(true, binding(), &root());
        let server = StrictReadyV1State::new(false, binding(), &root());

        let ready = server.build_ready([7; KEY_SIZE]);
        assert!(!client.data_v1_ready());
        let ack = client.verify_ready_and_build_ack(&ready).unwrap();
        assert!(client.data_v1_ready());

        assert!(!server.data_v1_ready());
        server.verify_ack(&ack).unwrap();
        assert!(server.data_v1_ready());

        // Replays never verify again on either endpoint.
        let replay_client = StrictReadyV1State::new(true, binding(), &root());
        assert!(replay_client.verify_ready_and_build_ack(&ready).is_ok());
        assert!(replay_client.verify_ready_and_build_ack(&ready).is_err());
        assert!(server.verify_ack(&ack).is_err());
    }

    #[test]
    fn tampered_or_foreign_ready_is_rejected() {
        let client = StrictReadyV1State::new(true, binding(), &root());
        let server = StrictReadyV1State::new(false, binding(), &root());
        let ready = server.build_ready([7; KEY_SIZE]);

        // Wrong tag.
        let mut bad_tag = ready.clone();
        bad_tag.tag[0] ^= 1;
        assert_eq!(
            client.verify_ready_and_build_ack(&bad_tag).unwrap_err(),
            "strict ready authentication failed"
        );

        // Foreign binding (different transcript).
        let mut foreign = binding();
        foreign.transcript_hash = [9; KEY_SIZE];
        let other = StrictReadyV1State::new(false, foreign, &root());
        let foreign_ready = other.build_ready([7; KEY_SIZE]);
        assert_eq!(
            client
                .verify_ready_and_build_ack(&foreign_ready)
                .unwrap_err(),
            "strict ready binding mismatch"
        );

        // Different root key (different session).
        let other_session = StrictReadyV1State::new(false, binding(), &[6; KEY_SIZE]);
        let wrong_key_ready = other_session.build_ready([7; KEY_SIZE]);
        assert_eq!(
            client
                .verify_ready_and_build_ack(&wrong_key_ready)
                .unwrap_err(),
            "strict ready authentication failed"
        );

        // A Ready built with the ack-direction key is not accepted as Ready.
        let mut swapped = ready.clone();
        swapped.tag = mac(
            &strict_ack_key(&root()),
            &[&binding().encode(), &[7; KEY_SIZE]],
        )
        .to_vec();
        assert!(client.verify_ready_and_build_ack(&swapped).is_err());

        // Server role rejects a Ready.
        let server2 = StrictReadyV1State::new(false, binding(), &root());
        assert_eq!(
            server2.verify_ready_and_build_ack(&ready).unwrap_err(),
            "ready received by the responder role"
        );

        assert!(!client.data_v1_ready());
        assert!(!server2.data_v1_ready());
    }

    #[test]
    fn ack_must_echo_the_ready_sent_on_this_connection() {
        let client = StrictReadyV1State::new(true, binding(), &root());
        let server = StrictReadyV1State::new(false, binding(), &root());

        let ready = server.build_ready([7; KEY_SIZE]);
        let ack = client.verify_ready_and_build_ack(&ready).unwrap();

        // Ack echoing a different ready (wrong ready_tag) is rejected.
        let other = StrictReadyV1State::new(false, binding(), &root());
        let other_ready = other.build_ready([8; KEY_SIZE]);
        let other_ack = StrictReadyV1State::new(true, binding(), &root())
            .verify_ready_and_build_ack(&other_ready)
            .unwrap();
        assert_eq!(
            server.verify_ack(&other_ack).unwrap_err(),
            "strict ack does not echo the ready sent on this connection"
        );
        let _ = ack;

        // Ack before any ready was sent.
        let server3 = StrictReadyV1State::new(false, binding(), &root());
        let ready3 = StrictReadyV1State::new(false, binding(), &root()).build_ready([7; KEY_SIZE]);
        let ack3 = StrictReadyV1State::new(true, binding(), &root())
            .verify_ready_and_build_ack(&ready3)
            .unwrap();
        assert_eq!(
            server3.verify_ack(&ack3).unwrap_err(),
            "ack received before this connection sent ready"
        );
    }

    #[test]
    fn malformed_and_invalid_bindings_fail_closed() {
        assert!(
            !StrictReadyBinding {
                session_generation: 0,
                ..binding()
            }
            .valid()
        );
        assert!(
            !StrictReadyBinding {
                client_peer: 9,
                ..binding()
            }
            .valid()
        );
        assert!(
            !StrictReadyBinding {
                transcript_hash: [0; KEY_SIZE],
                ..binding()
            }
            .valid()
        );

        let client = StrictReadyV1State::new(true, binding(), &root());
        let server = StrictReadyV1State::new(false, binding(), &root());
        let ready = server.build_ready([7; KEY_SIZE]);
        let mut short = ready.clone();
        short.tag.truncate(31);
        assert!(client.verify_ready_and_build_ack(&short).is_err());

        assert!(decode_ready(&ready.encode_to_vec()).is_ok());
        assert!(decode_ready(&ready.encode_to_vec()[..10]).is_err());
    }
}
