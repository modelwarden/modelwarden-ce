//! Post-quantum hybrid TLS 1.3 crypto provider (`X25519MLKEM768` + `ring`).
//!
//! ModelWarden uses zero RSA for its own keys, certificates, and key exchange:
//! - Certificates: ECDSA P-256 (`prime256v1`) / Ed25519
//! - Audit signatures: Ed25519
//! - TLS 1.3 key exchange: FIPS 203 hybrid `X25519MLKEM768` (`0x11EC`, per
//!   `draft-ietf-tls-ecdhe-mlkem`) preferred first, with classical `X25519`,
//!   `SECP256R1`, and `SECP384R1` fallback for peers that do not yet support
//!   ML-KEM-768.
//!
//! Built strictly on pure-Rust `fips203` (ML-KEM-768) + `ring` (X25519/AEAD/ECDSA)
//! so Linux, macOS (including Apple Silicon), and Windows MSVC builds all work
//! without CMake, NASM, OpenSSL, or `aws-lc-sys`.

use std::fmt;
use std::sync::Arc;

use fips203::ml_kem_768::{self, CT_LEN, EK_LEN};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use tokio_rustls::rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use tokio_rustls::rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize;

const X25519_PUB_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = EK_LEN + X25519_PUB_LEN; // 1184 + 32 = 1216
const SERVER_SHARE_LEN: usize = CT_LEN + X25519_PUB_LEN; // 1088 + 32 = 1120

/// Static `X25519MLKEM768` hybrid post-quantum key exchange group (`0x11EC`).
///
/// Wire layout (`draft-ietf-tls-ecdhe-mlkem`):
/// - Client key share (1,216 B): `ML-KEM-768 ek (1,184 B) || X25519 pk (32 B)`
/// - Server key share (1,120 B): `ML-KEM-768 ct (1,088 B) || X25519 pk (32 B)`
/// - Shared secret (64 B):       `ML-KEM-768 ss (32 B)    || X25519 ss (32 B)`
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

/// Returns a `rustls` [`CryptoProvider`] backed by `ring` with FIPS 203 hybrid
/// [`X25519MLKEM768`] as the first (preferred) TLS 1.3 key exchange group.
pub fn pqc_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let mut groups = Vec::with_capacity(provider.kx_groups.len() + 1);
    groups.push(X25519MLKEM768);
    groups.extend(provider.kx_groups);
    provider.kx_groups = groups;
    Arc::new(provider)
}

/// Returns a classical-only `rustls` [`CryptoProvider`] backed by `ring`
/// (`X25519`, `SECP256R1`, `SECP384R1` — no post-quantum `X25519MLKEM768` share,
/// still zero RSA key exchange).
///
/// Only intended for opt-out compatibility behind strict corporate middleboxes
/// that drop hybrid post-quantum TLS 1.3 ClientHellos; disabling PQC reduces
/// transport security against harvest-now-decrypt-later attacks.
pub fn classical_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(tokio_rustls::rustls::crypto::ring::default_provider())
}

/// Returns [`pqc_crypto_provider`] when `post_quantum` is `true` (the default)
/// or [`classical_crypto_provider`] when explicitly disabled.
pub fn crypto_provider(post_quantum: bool) -> Arc<CryptoProvider> {
    if post_quantum {
        pqc_crypto_provider()
    } else {
        classical_crypto_provider()
    }
}

/// Returns the process-wide installed `rustls` [`CryptoProvider`], or falls
/// back to [`pqc_crypto_provider`] if no default has been installed yet.
pub fn active_crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(pqc_crypto_provider)
}

/// Reports whether the currently installed process-wide default `rustls`
/// [`CryptoProvider`] includes FIPS 203 hybrid [`NamedGroup::X25519MLKEM768`],
/// or `None` if no default provider has been installed yet.
pub fn default_provider_has_pqc() -> Option<bool> {
    CryptoProvider::get_default().map(|provider| {
        provider
            .kx_groups
            .iter()
            .any(|group| group.name() == NamedGroup::X25519MLKEM768)
    })
}

/// Installs the configured `rustls` default provider (`X25519MLKEM768` + `ring`
/// when `post_quantum` is `true`, classical `ring` ECDHE when `false`) if no
/// default provider has been installed yet.
///
/// Returns `true` when the active process default matches `post_quantum`, or
/// `false` if an earlier `CryptoProvider::install_default` won with a
/// conflicting post-quantum setting.
pub fn install_default_provider(post_quantum: bool) -> bool {
    let _ = CryptoProvider::install_default((*crypto_provider(post_quantum)).clone());
    default_provider_has_pqc() == Some(post_quantum)
}

/// Installs [`pqc_crypto_provider`] as the process-wide `rustls` default if no
/// default provider has been installed yet (so `reqwest` outbound HTTPS clients
/// also negotiate `X25519MLKEM768`).
pub fn install_default_pqc_provider() {
    let _ = install_default_provider(true);
}

#[derive(Debug)]
struct X25519MlKem768Group;

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = tokio_rustls::rustls::crypto::ring::kx_group::X25519.start()?;
        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|_| Error::General("ML-KEM-768 key generation failed".into()))?;
        let ek_bytes = ek.into_bytes();
        let classical_pub = classical.pub_key();
        if classical_pub.len() != X25519_PUB_LEN {
            return Err(Error::General("unexpected X25519 public key length".into()));
        }

        let mut combined_pub_key = Vec::with_capacity(CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(&ek_bytes);
        combined_pub_key.extend_from_slice(classical_pub);

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            dk,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (ek_slice, x25519_slice) = client_share.split_at(EK_LEN);

        let ek_arr: [u8; EK_LEN] = ek_slice
            .try_into()
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;

        let classical = tokio_rustls::rustls::crypto::ring::kx_group::X25519
            .start_and_complete(x25519_slice)?;
        let (pq_ss, ct) = ek
            .try_encaps()
            .map_err(|_| Error::General("ML-KEM-768 encapsulation failed".into()))?;

        let ct_bytes = ct.into_bytes();
        let mut combined_pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
        combined_pub_key.extend_from_slice(&ct_bytes);
        combined_pub_key.extend_from_slice(&classical.pub_key);

        let mut pq_bytes = pq_ss.into_bytes();
        let mut combined_secret =
            Vec::with_capacity(pq_bytes.len() + classical.secret.secret_bytes().len());
        combined_secret.extend_from_slice(&pq_bytes);
        combined_secret.extend_from_slice(classical.secret.secret_bytes());
        pq_bytes.zeroize();

        let secret = SharedSecret::from(combined_secret.as_slice());
        combined_secret.zeroize();

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: combined_pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<tokio_rustls::rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    dk: ml_kem_768::DecapsKey,
    combined_pub_key: Vec<u8>,
}

impl fmt::Debug for ActiveX25519MlKem768 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveX25519MlKem768")
            .field("group", &NamedGroup::X25519MLKEM768)
            .finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (ct_slice, x25519_slice) = peer_pub_key.split_at(CT_LEN);

        let ct_arr: [u8; CT_LEN] = ct_slice
            .try_into()
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;

        let classical_ss = self.classical.complete(x25519_slice)?;
        let pq_ss = self
            .dk
            .try_decaps(&ct)
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;

        let mut pq_bytes = pq_ss.into_bytes();
        let mut combined_secret =
            Vec::with_capacity(pq_bytes.len() + classical_ss.secret_bytes().len());
        combined_secret.extend_from_slice(&pq_bytes);
        combined_secret.extend_from_slice(classical_ss.secret_bytes());
        pq_bytes.zeroize();

        let secret = SharedSecret::from(combined_secret.as_slice());
        combined_secret.zeroize();

        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<tokio_rustls::rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::CipherSuite;

    #[test]
    fn pqc_provider_prefers_x25519mlkem768_and_has_no_rsa_key_exchange() {
        let provider = pqc_crypto_provider();
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(provider.kx_groups[0].usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!provider.kx_groups[0].usable_for_version(ProtocolVersion::TLSv1_2));
        // Classical fallback remains available after PQC hybrid
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == NamedGroup::X25519)
        );
        // ring never includes static RSA key exchange suites; assert explicitly
        for suite in &provider.cipher_suites {
            let debug = format!("{:?}", suite.suite());
            assert!(
                !matches!(
                    suite.suite(),
                    CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256
                        | CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384
                ),
                "unexpected RSA key-exchange suite: {debug}"
            );
        }
    }

    #[test]
    fn x25519mlkem768_key_exchange_roundtrip_and_fallback() {
        let client = X25519MLKEM768.start().expect("client start");
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client.pub_key().len(), CLIENT_SHARE_LEN);
        let (hybrid_group, hybrid_pub) = client.hybrid_component().expect("hybrid component");
        assert_eq!(hybrid_group, NamedGroup::X25519);
        assert_eq!(hybrid_pub.len(), X25519_PUB_LEN);

        let server = X25519MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server start_and_complete");
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), SERVER_SHARE_LEN);
        assert_eq!(server.secret.secret_bytes().len(), 64);

        let client_secret = client.complete(&server.pub_key).expect("client complete");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn x25519mlkem768_hybrid_classical_fallback_works() {
        let client = X25519MLKEM768.start().expect("client start");
        let (_, classical_client_pub) = client.hybrid_component().expect("hybrid component");
        let classical_server = tokio_rustls::rustls::crypto::ring::kx_group::X25519
            .start_and_complete(classical_client_pub)
            .expect("classical server");
        let client_secret = client
            .complete_hybrid_component(&classical_server.pub_key)
            .expect("hybrid fallback complete");
        assert_eq!(
            client_secret.secret_bytes(),
            classical_server.secret.secret_bytes()
        );
    }

    #[test]
    fn x25519mlkem768_rejects_malformed_shares() {
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 32]).is_err());
        assert!(
            X25519MLKEM768
                .start_and_complete(&[0u8; CLIENT_SHARE_LEN + 1])
                .is_err()
        );
        // Invalid ML-KEM-768 coefficient (>= q = 3329) must be rejected by FIPS 203 modulus check
        assert!(
            X25519MLKEM768
                .start_and_complete(&[0xFFu8; CLIENT_SHARE_LEN])
                .is_err()
        );

        let client = X25519MLKEM768.start().expect("client start");
        assert!(client.complete(&[0u8; 64]).is_err());
    }

    #[test]
    fn classical_opt_out_provider_omits_pqc_and_keeps_classical_ecdhe_groups() {
        let classical = crypto_provider(false);
        let classical_groups: Vec<NamedGroup> =
            classical.kx_groups.iter().map(|g| g.name()).collect();
        assert!(
            !classical_groups.contains(&NamedGroup::X25519MLKEM768),
            "classical opt-out provider must omit X25519MLKEM768"
        );
        assert_eq!(
            classical_groups,
            vec![
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        let pqc = crypto_provider(true);
        let pqc_groups: Vec<NamedGroup> = pqc.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            pqc_groups,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[test]
    fn seeded_property_x25519mlkem768_rejects_arbitrary_corrupted_shares_without_panic() {
        // Deterministic SplitMix64 generator (seed printed on failure, scalable via MW_PROP_CASES).
        let seed: u64 = 0x5051_435F_4D4C_4B45;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(64);
        let mut state = seed;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        // Invariant 1: provider toggle never admits RSA key exchange and toggles X25519MLKEM768 cleanly.
        for enable_pqc in [true, false] {
            let prov = crypto_provider(enable_pqc);
            let has_pqc = prov
                .kx_groups
                .iter()
                .any(|g| g.name() == NamedGroup::X25519MLKEM768);
            assert_eq!(
                has_pqc, enable_pqc,
                "seed={seed:#x} enable_pqc={enable_pqc}: X25519MLKEM768 presence mismatch"
            );
            assert!(
                prov.kx_groups
                    .iter()
                    .any(|g| g.name() == NamedGroup::X25519),
                "seed={seed:#x} enable_pqc={enable_pqc}: classical X25519 must stay available"
            );
        }

        // Invariant 2: arbitrary wrong-length shares always return Err without panicking.
        for case in 0..cases {
            let mut len = (next_u64() as usize) % (CLIENT_SHARE_LEN + 256);
            if len == CLIENT_SHARE_LEN {
                len += 1;
            }
            let buf: Vec<u8> = (0..len).map(|_| (next_u64() & 0xff) as u8).collect();
            assert!(
                X25519MLKEM768.start_and_complete(&buf).is_err(),
                "seed={seed:#x} case={case} len={len}: wrong-length client share must be rejected"
            );
            let server_len = if len == SERVER_SHARE_LEN {
                len + 1
            } else {
                len
            };
            let sbuf: Vec<u8> = (0..server_len).map(|_| (next_u64() & 0xff) as u8).collect();
            let client = X25519MLKEM768.start().expect("client start");
            assert!(
                client.complete(&sbuf).is_err(),
                "seed={seed:#x} case={case} len={server_len}: wrong-length server share must be rejected"
            );
        }

        // Invariant 3: flipping bits in valid ML-KEM-768 ciphertext/X25519 share never yields matching secrets.
        for case in 0..cases.min(16) {
            let client = X25519MLKEM768.start().expect("client start");
            let server = X25519MLKEM768
                .start_and_complete(client.pub_key())
                .expect("server complete");
            let mut tampered = server.pub_key.clone();
            let idx = (next_u64() as usize) % tampered.len();
            let mask = ((next_u64() % 255) as u8) | 1;
            tampered[idx] ^= mask;
            if let Ok(derived) = client.complete(&tampered) {
                // ML-KEM implicit rejection produces pseudorandom secret != server secret.
                assert_ne!(
                    derived.secret_bytes(),
                    server.secret.secret_bytes(),
                    "seed={seed:#x} case={case} idx={idx} mask={mask:#x}: tampered share matched server secret"
                );
            }
        }
    }
}
