use crate::{config::EncryptionAlgorithm, packet::ZCPacket};
use std::{collections::hash_map::DefaultHasher, hash::Hasher, sync::Arc};

#[cfg(feature = "aes-gcm")]
pub mod aes_gcm;
#[cfg(feature = "chacha20")]
pub mod chacha20;

pub mod xor;

// The disabled backends keep the same error Interface as the AEAD backends.
#[allow(dead_code)]
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("packet is too short. len: {0}")]
    PacketTooShort(usize),
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("invalid encryption algorithm: {0}")]
    InvalidAlgorithm(String),
    #[error("encryption algorithm is unavailable in this build: {0}")]
    AlgorithmUnavailable(String),
    #[error("experimental authenticated-header operation unsupported")]
    AuthenticatedHeaderUnsupported,
    #[error("invalid experimental strict-data header")]
    InvalidStrictHeader,
}

pub trait Encryptor: Send + Sync + 'static {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    fn encrypt_with_nonce(
        &self,
        zc_packet: &mut ZCPacket,
        _nonce: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.encrypt(zc_packet)
    }
    // Independent research API: default ciphers fail closed. The normal
    // encrypt/decrypt API and live network protocol do not call these.
    fn experimental_encrypt_with_aad(
        &self, _packet: &mut ZCPacket, _nonce: Option<&[u8]>, _aad: &[u8],
    ) -> Result<(), Error> {
        Err(Error::AuthenticatedHeaderUnsupported)
    }
    fn experimental_decrypt_with_aad(
        &self, _packet: &mut ZCPacket, _aad: &[u8],
    ) -> Result<(), Error> {
        Err(Error::AuthenticatedHeaderUnsupported)
    }
}

// Stable, versioned field encoding for an isolated strict-data experiment.
// This alone does not authenticate a packet before the real dispatcher classifies
// its untrusted outer type.
pub(crate) fn experimental_strict_data_v1_aad(packet: &ZCPacket) -> Result<Vec<u8>, Error> {
    const DOMAIN: &[u8] = b"easytier/strict-data/v1\0";
    const SEMANTIC_FLAGS: u8 = 0b0101_1100; // exit, no-proxy, compressed, not-send-to-tun
    const KNOWN_FLAGS: u8 = SEMANTIC_FLAGS | 0b0000_0011; // encrypted, latency
    let header = packet.peer_manager_header().ok_or(Error::InvalidStrictHeader)?;
    let from = header.from_peer_id.get();
    let to = header.to_peer_id.get();
    if from == 0 || to == 0 || header.flags & !KNOWN_FLAGS != 0 {
        return Err(Error::InvalidStrictHeader);
    }
    let mut aad = Vec::with_capacity(DOMAIN.len() + 10);
    aad.extend_from_slice(DOMAIN);
    aad.extend_from_slice(&from.to_be_bytes());
    aad.extend_from_slice(&to.to_be_bytes());
    aad.push(header.packet_type);
    aad.push(header.flags & SEMANTIC_FLAGS);
    Ok(aad)
}

#[cfg(test)]
pub(crate) fn experimental_strict_data_v1_encrypt(
    cipher: &dyn Encryptor, packet: &mut ZCPacket, nonce: Option<&[u8]>,
) -> Result<(), Error> {
    let aad = experimental_strict_data_v1_aad(packet)?;
    cipher.experimental_encrypt_with_aad(packet, nonce, &aad)
}

pub(crate) fn experimental_strict_data_v1_decrypt(
    cipher: &dyn Encryptor, packet: &mut ZCPacket,
) -> Result<(), Error> {
    let aad = experimental_strict_data_v1_aad(packet)?;
    cipher.experimental_decrypt_with_aad(packet, &aad)
}

pub struct NullCipher;

struct UnsupportedCipher {
    algorithm: String,
    unavailable: bool,
}

pub fn derive_key_128(secret: &str) -> [u8; 16] {
    let mut key = [0u8; 16];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    key[0..8].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key[0..8]);
    key[8..16].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key);
    key
}

pub fn derive_key_256(secret: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    hasher.write(b"easytier-256bit-key");
    for i in 0..4 {
        let chunk_start = i * 8;
        let chunk_end = chunk_start + 8;
        hasher.write(&key[0..chunk_start]);
        hasher.write(&[i as u8]);
        key[chunk_start..chunk_end].copy_from_slice(&hasher.finish().to_be_bytes());
    }
    key
}

impl Encryptor for NullCipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet.peer_manager_header().unwrap();
        if pm_header.is_encrypted() {
            Err(Error::DecryptionFailed)
        } else {
            Ok(())
        }
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Ok(())
    }
}

impl UnsupportedCipher {
    fn error(&self) -> Error {
        if self.unavailable {
            Error::AlgorithmUnavailable(self.algorithm.clone())
        } else {
            Error::InvalidAlgorithm(self.algorithm.clone())
        }
    }
}

impl Encryptor for UnsupportedCipher {
    fn decrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }
}

fn invalid_encryptor(algorithm: &str) -> Arc<dyn Encryptor> {
    Arc::new(UnsupportedCipher {
        algorithm: algorithm.to_owned(),
        unavailable: false,
    })
}

#[allow(dead_code)] // Selected disabled backends call this in reduced profiles.
fn unavailable_encryptor(algorithm: &str) -> Arc<dyn Encryptor> {
    Arc::new(UnsupportedCipher {
        algorithm: algorithm.to_owned(),
        unavailable: true,
    })
}

fn algorithm_is_available(algorithm: EncryptionAlgorithm) -> bool {
    match algorithm {
        EncryptionAlgorithm::Xor => true,
        EncryptionAlgorithm::AesGcm | EncryptionAlgorithm::Aes256Gcm => cfg!(feature = "aes-gcm"),
        EncryptionAlgorithm::ChaCha20 => cfg!(feature = "chacha20"),
    }
}

fn create_aes_128(key: [u8; 16]) -> Arc<dyn Encryptor> {
    #[cfg(feature = "aes-gcm")]
    {
        Arc::new(aes_gcm::AesGcmCipher::new_128(key))
    }
    #[cfg(not(feature = "aes-gcm"))]
    {
        let _ = key;
        unavailable_encryptor("aes-gcm")
    }
}

fn create_aes_256(key: [u8; 32]) -> Arc<dyn Encryptor> {
    #[cfg(feature = "aes-gcm")]
    {
        Arc::new(aes_gcm::AesGcmCipher::new_256(key))
    }
    #[cfg(not(feature = "aes-gcm"))]
    {
        let _ = key;
        unavailable_encryptor("aes-256-gcm")
    }
}

fn create_chacha20(key: [u8; 32]) -> Arc<dyn Encryptor> {
    #[cfg(feature = "chacha20")]
    {
        Arc::new(chacha20::ChaCha20Cipher::new(key))
    }
    #[cfg(not(feature = "chacha20"))]
    {
        let _ = key;
        unavailable_encryptor("chacha20")
    }
}

pub(crate) fn validate_algorithm(algorithm: &str) -> Result<(), Error> {
    let parsed = algorithm
        .parse::<EncryptionAlgorithm>()
        .map_err(|()| Error::InvalidAlgorithm(algorithm.to_owned()))?;
    if algorithm_is_available(parsed) {
        Ok(())
    } else {
        Err(Error::AlgorithmUnavailable(parsed.to_string()))
    }
}

pub(super) fn effective_algorithm_uses_xor(algorithm: &str) -> bool {
    algorithm.parse() == Ok(EncryptionAlgorithm::Xor)
}

/// Create an encryptor based on the algorithm name.
///
/// Callers that accept user configuration validate it during construction.
/// Protocol paths remain infallible here and receive an encryptor that returns
/// an explicit error if a peer names an invalid or unavailable algorithm.
pub fn create_encryptor(
    algorithm: &str,
    key_128: [u8; 16],
    key_256: [u8; 32],
) -> Arc<dyn Encryptor> {
    let Ok(algorithm) = algorithm.parse::<EncryptionAlgorithm>() else {
        return invalid_encryptor(algorithm);
    };

    match algorithm {
        EncryptionAlgorithm::Xor => Arc::new(xor::XorCipher::new(&key_128)),
        EncryptionAlgorithm::AesGcm => create_aes_128(key_128),
        EncryptionAlgorithm::Aes256Gcm => create_aes_256(key_256),
        EncryptionAlgorithm::ChaCha20 => create_chacha20(key_256),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_secret_key_derivation_is_stable() {
        assert_eq!(
            derive_key_128("secret"),
            [
                86, 90, 25, 219, 78, 240, 193, 33, 168, 172, 88, 14, 218, 248, 78, 166,
            ]
        );
        assert_eq!(
            derive_key_256("secret"),
            [
                199, 205, 248, 94, 194, 101, 97, 138, 79, 69, 167, 248, 140, 5, 165, 163, 192, 139,
                166, 217, 166, 152, 28, 230, 146, 109, 150, 196, 66, 242, 231, 140,
            ]
        );
    }

    #[test]
    fn effective_algorithm_only_reports_explicit_xor() {
        assert!(effective_algorithm_uses_xor("xor"));
        assert!(!effective_algorithm_uses_xor(""));
        assert!(!effective_algorithm_uses_xor("unsupported"));
        assert!(!effective_algorithm_uses_xor("aes-gcm"));
    }

    #[cfg(not(feature = "aes-gcm"))]
    #[test]
    fn unavailable_aes_is_known_but_rejected() {
        assert_eq!(
            validate_algorithm("aes-gcm").unwrap_err().to_string(),
            "encryption algorithm is unavailable in this build: aes-gcm"
        );
    }

    #[cfg(feature = "aes-gcm")]
    #[test]
    fn compiled_aes_is_available() {
        validate_algorithm("aes-gcm").unwrap();
        validate_algorithm("aes-256-gcm").unwrap();
    }

    #[cfg(not(feature = "chacha20"))]
    #[test]
    fn unavailable_chacha20_is_known_but_rejected() {
        assert_eq!(
            validate_algorithm("chacha20-poly1305")
                .unwrap_err()
                .to_string(),
            "encryption algorithm is unavailable in this build: chacha20"
        );
    }

    #[cfg(feature = "chacha20")]
    #[test]
    fn compiled_chacha20_is_available() {
        validate_algorithm("chacha20").unwrap();
    }

    #[test]
    fn invalid_algorithm_is_rejected() {
        assert_eq!(
            validate_algorithm("rot13").unwrap_err().to_string(),
            "invalid encryption algorithm: rot13"
        );
    }
}

// Cryptographic primitive tests only. These do not exercise the network
// dispatcher and do not make the legacy control-message exceptions safe.
#[cfg(test)]
mod experimental_strict_header_aad_v1_tests {
    use super::*;
    use crate::packet::{PacketType, ZCPacket};

    fn packet() -> ZCPacket {
        let mut p = ZCPacket::new_with_payload(b"fixture-data");
        p.fill_peer_manager_hdr(0x01020304, 0x05060708, PacketType::Data as u8);
        p
    }

    fn exercise(cipher: &dyn Encryptor) {
        let nonce = [7u8; 12];
        let mut encrypted = packet();
        experimental_strict_data_v1_encrypt(cipher, &mut encrypted, Some(&nonce)).unwrap();
        let mut delivered = encrypted.clone();
        experimental_strict_data_v1_decrypt(cipher, &mut delivered).unwrap();
        assert_eq!(delivered.payload(), b"fixture-data");

        for field in 0..4 {
            let mut forged = encrypted.clone();
            let hdr = forged.mut_peer_manager_header().unwrap();
            match field {
                0 => hdr.from_peer_id.set(0x11111111),
                1 => hdr.to_peer_id.set(0x22222222),
                2 => hdr.packet_type = PacketType::RpcReq as u8,
                3 => { hdr.set_compressed(true); },
                _ => unreachable!(),
            }
            assert!(experimental_strict_data_v1_decrypt(cipher, &mut forged).is_err(),
                "modified authenticated header field {field} accepted");
        }

        let mut stripped = encrypted.clone();
        stripped.mut_peer_manager_header().unwrap().set_encrypted(false);
        assert!(experimental_strict_data_v1_decrypt(cipher, &mut stripped).is_err());

        // These fields can legitimately change in legacy routing and are
        // excluded or normalized in the experimental canonical encoding.
        let mut mutable = encrypted.clone();
        let hdr = mutable.mut_peer_manager_header().unwrap();
        hdr.forward_counter = 6;
        hdr.len.set(999);
        hdr.set_latency_first(true);
        experimental_strict_data_v1_decrypt(cipher, &mut mutable).unwrap();
        assert_eq!(mutable.payload(), b"fixture-data");

        // Legacy API behavior stays equivalent to AEAD with empty AAD.
        let mut legacy = packet();
        cipher.encrypt_with_nonce(&mut legacy, Some(&nonce)).unwrap();
        let mut empty_aad = packet();
        cipher.experimental_encrypt_with_aad(&mut empty_aad, Some(&nonce), &[]).unwrap();
        assert_eq!(legacy.payload(), empty_aad.payload());
        let mut cross_mode = legacy.clone();
        assert!(experimental_strict_data_v1_decrypt(cipher, &mut cross_mode).is_err());
        cipher.decrypt(&mut legacy).unwrap();
        assert_eq!(legacy.payload(), b"fixture-data");
        let mut strict_as_legacy = encrypted.clone();
        assert!(cipher.decrypt(&mut strict_as_legacy).is_err());
    }

    #[cfg(feature = "aes-gcm")]
    #[test]
    fn aes_128_and_256_authenticate_strict_header_and_keep_legacy_control() {
        exercise(&aes_gcm::AesGcmCipher::new_128([9; 16]));
        exercise(&aes_gcm::AesGcmCipher::new_256([9; 32]));
    }

    #[cfg(feature = "chacha20")]
    #[test]
    fn chacha_authenticates_strict_header_and_keeps_legacy_control() {
        exercise(&chacha20::ChaCha20Cipher::new([9; 32]));
    }

    #[test]
    fn insecure_or_invalid_backends_reject_strict_operations() {
        let nonce = [7u8; 12];
        for cipher in [
            std::sync::Arc::new(NullCipher) as std::sync::Arc<dyn Encryptor>,
            create_encryptor("xor", [9; 16], [9; 32]),
            create_encryptor("invalid", [9; 16], [9; 32]),
        ] {
            assert!(experimental_strict_data_v1_encrypt(cipher.as_ref(), &mut packet(), Some(&nonce)).is_err());
        }
        let mut bad = packet();
        bad.mut_peer_manager_header().unwrap().from_peer_id.set(0);
        assert!(experimental_strict_data_v1_aad(&bad).is_err());
        let mut bad = packet();
        bad.mut_peer_manager_header().unwrap().flags |= 0b1000_0000;
        assert!(experimental_strict_data_v1_aad(&bad).is_err());
        let mut short = packet();
        short.mut_inner().clear();
        assert!(experimental_strict_data_v1_aad(&short).is_err());
    }
}
