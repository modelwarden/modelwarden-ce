//! Post-quantum hybrid TLS 1.3 crypto provider (`X25519MLKEM768` + `ring`).
//!
//! Re-exported from [`mw_core::tls`] so `mw-core`, `mw-wrapper`, the proxy HTTP surface,
//! and `mw-proxy` share one pure-Rust FIPS 203 ML-KEM-768 + `ring` implementation
//! with zero OpenSSL and zero RSA key exchange.

pub use mw_core::tls::{
    X25519MLKEM768, active_crypto_provider, build_client_config, build_root_cert_store,
    classical_crypto_provider, crypto_provider, default_provider_has_pqc, ensure_default_provider,
    install_default_pqc_provider, install_default_provider, pqc_crypto_provider,
    runtime_pqc_enabled, set_runtime_pqc_enabled,
};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::{CipherSuite, NamedGroup, ProtocolVersion};

    const CLIENT_SHARE_LEN: usize = 1184 + 32;
    const SERVER_SHARE_LEN: usize = 1088 + 32;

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
    fn x25519mlkem768_key_exchange_roundtrip_and_fallback() {
        let client = X25519MLKEM768.start().expect("client start");
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client.pub_key().len(), CLIENT_SHARE_LEN);
        let (hybrid_group, hybrid_pub) = client.hybrid_component().expect("hybrid component");
        assert_eq!(hybrid_group, NamedGroup::X25519);
        assert_eq!(hybrid_pub.len(), 32);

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
                assert_ne!(
                    derived.secret_bytes(),
                    server.secret.secret_bytes(),
                    "seed={seed:#x} case={case} idx={idx} mask={mask:#x}: tampered share matched server secret"
                );
            }
        }
    }
}
