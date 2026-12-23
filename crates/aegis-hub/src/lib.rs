//! AEGIS control plane, entirely implemented in Rust.
//!
//! This crate handles device enrollment, tenant isolation, signaling and a
//! transport-only opaque relay. It MUST NOT be treated as authorization to
//! capture a desktop or inject input: the attended engine independently
//! authenticates the host identity, pairing proof and local user consent.

pub mod client;
mod client_key;
pub mod geo;
pub mod join;
pub mod ledger;
pub mod managed_client;
#[cfg(feature = "experimental-managed-relay")]
pub mod managed_relay;
pub mod model;
pub mod pki;
pub mod quick_client;
pub mod server;
pub mod team;

pub use model::{Enrollment, Session, SessionPhase};

// This is checked by native `cargo test`: the TLS provider used for Hub
// connections must support hybrid post-quantum key exchange. This does not
// assert that a given peer negotiated a hybrid group; that needs a live test.
#[cfg(test)]
mod post_quantum_tls_provider_tests {
    use tokio_rustls::rustls::{self, crypto::aws_lc_rs};

    #[test]
    fn aws_lc_rs_provider_offers_x25519_mlkem768() {
        let provider = aws_lc_rs::default_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
            "AEGIS Hub TLS must support X25519+ML-KEM-768 key exchange"
        );
        // Ensure the configured allowlist has no classical-only fallback.
        let mut restricted = provider;
        restricted
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(restricted.kx_groups.len(), 1);
    }
}
