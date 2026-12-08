//! Post-quantum hybrid TLS 1.3 crypto provider (`X25519MLKEM768` + `ring`)
//! and unified `rustls` root-store / `ClientConfig` construction.
//!
//! ModelWarden uses zero OpenSSL and zero RSA for its own keys, certificates,
//! and key exchange:
//! - Certificates: ECDSA P-256 (`prime256v1`) / Ed25519
//! - License & audit signatures: Ed25519
//! - TLS 1.3 key exchange: FIPS 203 hybrid `X25519MLKEM768` (`0x11EC`, per
//!   `draft-ietf-tls-ecdhe-mlkem`) preferred first, with classical `X25519`,
//!   `SECP256R1`, and `SECP384R1` fallback for peers that do not yet support
//!   ML-KEM-768.
//!
//! Built strictly on pure-Rust `fips203` (ML-KEM-768) + `ring` (X25519/AEAD/ECDSA)
//! so Linux, macOS, Windows MSVC static-CRT, and MinGW cross-builds all work
//! without CMake, NASM, OpenSSL, or `aws-lc-sys`.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fips203::ml_kem_768::{self, CT_LEN, EK_LEN};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use tokio_rustls::rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::{
    ClientConfig, Error, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore,
};
use zeroize::Zeroize;

const X25519_PUB_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = EK_LEN + X25519_PUB_LEN; // 1184 + 32 = 1216
const SERVER_SHARE_LEN: usize = CT_LEN + X25519_PUB_LEN; // 1088 + 32 = 1120

/// Process-wide live runtime preference for `proxy.tls.post_quantum_key_exchange`.
/// Updated at startup and on every live config reload so explicit per-connector
/// `rustls::ClientConfig` / `ServerConfig` builders observe live changes even
/// though `rustls::crypto::CryptoProvider::install_default` is boot-once.
static RUNTIME_PQC_ENABLED: AtomicBool = AtomicBool::new(true);

/// Read the current live runtime post-quantum key exchange preference.
pub fn runtime_pqc_enabled() -> bool {
    RUNTIME_PQC_ENABLED.load(Ordering::Acquire)
}

/// Update the live runtime post-quantum key exchange preference.
pub fn set_runtime_pqc_enabled(enabled: bool) {
    RUNTIME_PQC_ENABLED.store(enabled, Ordering::Release);
}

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
    // rustls 0.23.48+ deprecates `ring::default_provider()` because ring alone
    // lacks PQC; we pin explicit kx_groups with our pure-Rust FIPS 203
    // `X25519MLKEM768` first, followed by X25519 -> SECP256R1 -> SECP384R1.
    #[allow(deprecated)]
    let mut provider = tokio_rustls::rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        X25519MLKEM768,
        tokio_rustls::rustls::crypto::ring::kx_group::X25519,
        tokio_rustls::rustls::crypto::ring::kx_group::SECP256R1,
        tokio_rustls::rustls::crypto::ring::kx_group::SECP384R1,
    ];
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
    // Explicit classical-only opt-out path; `pqc_crypto_provider()` is the default.
    #[allow(deprecated)]
    let mut provider = tokio_rustls::rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        tokio_rustls::rustls::crypto::ring::kx_group::X25519,
        tokio_rustls::rustls::crypto::ring::kx_group::SECP256R1,
        tokio_rustls::rustls::crypto::ring::kx_group::SECP384R1,
    ];
    Arc::new(provider)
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
    set_runtime_pqc_enabled(post_quantum);
    let _ = CryptoProvider::install_default((*crypto_provider(post_quantum)).clone());
    default_provider_has_pqc() == Some(post_quantum)
}

/// Fail-closed startup wrapper around [`install_default_provider`].
///
/// Returns `Err` if another code path already installed a conflicting default
/// `rustls` `CryptoProvider`, preventing silent downgrade of PQC expectations.
pub fn ensure_default_provider(post_quantum: bool) -> Result<(), String> {
    if install_default_provider(post_quantum) {
        Ok(())
    } else {
        Err(format!(
            "rustls default CryptoProvider was already installed with a conflicting post_quantum_key_exchange setting (requested={post_quantum}, active={:?})",
            default_provider_has_pqc()
        ))
    }
}

/// Installs [`pqc_crypto_provider`] as the process-wide `rustls` default if no
/// default provider has been installed yet (so `reqwest` outbound HTTPS clients
/// also negotiate `X25519MLKEM768`).
pub fn install_default_pqc_provider() {
    let _ = install_default_provider(true);
}

/// Build a [`RootCertStore`] containing WebPKI public roots, optionally merged
/// with OS/system native roots (honoring `SSL_CERT_FILE` / `SSL_CERT_DIR` and
/// enterprise CA stores), plus any caller-supplied extra trust anchors.
pub fn build_root_cert_store(
    include_native_roots: bool,
    extra_roots: &[CertificateDer<'static>],
) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if include_native_roots {
        let loaded = rustls_native_certs::load_native_certs();
        if !loaded.errors.is_empty() {
            tracing::debug!(
                errors = loaded.errors.len(),
                "some OS native TLS root certificates could not be loaded"
            );
        }
        let (_added, ignored) = roots.add_parsable_certificates(loaded.certs);
        if ignored > 0 {
            tracing::debug!(
                ignored,
                "ignored unparseable OS native TLS root certificates"
            );
        }
    }
    for cert in extra_roots {
        roots.add(cert.clone()).map_err(|_| {
            "CA bundle holds a certificate that cannot be used as a trust anchor".to_string()
        })?;
    }
    Ok(roots)
}

/// Build an explicit `rustls` [`ClientConfig`] using [`crypto_provider(post_quantum)`]
/// and [`build_root_cert_store`]. Because the provider is attached explicitly
/// per `ClientConfig`, live reloads of `post_quantum_key_exchange` and
/// per-provider PQC opt-outs take effect immediately without restarting.
pub fn build_client_config(
    post_quantum: bool,
    include_native_roots: bool,
    extra_roots: &[CertificateDer<'static>],
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig, String> {
    let roots = build_root_cert_store(include_native_roots, extra_roots)?;
    let mut config = ClientConfig::builder_with_provider(crypto_provider(post_quantum))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS protocol version setup failed: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !alpn_protocols.is_empty() {
        config.alpn_protocols = alpn_protocols;
    }
    Ok(config)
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
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == NamedGroup::X25519)
        );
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
    fn build_client_config_honors_pqc_toggle_per_instance() {
        let pqc_cfg = build_client_config(true, false, &[], vec![b"http/1.1".to_vec()]).unwrap();
        let classical_cfg =
            build_client_config(false, false, &[], vec![b"http/1.1".to_vec()]).unwrap();
        assert!(
            pqc_cfg
                .crypto_provider()
                .kx_groups
                .iter()
                .any(|g| g.name() == NamedGroup::X25519MLKEM768)
        );
        assert!(
            !classical_cfg
                .crypto_provider()
                .kx_groups
                .iter()
                .any(|g| g.name() == NamedGroup::X25519MLKEM768)
        );
    }
}
