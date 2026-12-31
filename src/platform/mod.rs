//! Shared publication and lazy client-only TLS configuration.
//! The prerelease provider still requires live, dual-platform verification.

pub mod atomic;

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
pub(crate) struct FileInfo {
    pub(crate) attributes: u32,
    pub(crate) times: [u32; 6],
    pub(crate) volume: u32,
    pub(crate) size: [u32; 2],
    pub(crate) links: u32,
    pub(crate) high: u32,
    pub(crate) low: u32,
}

use crate::types::{PocketError, Result};
use rustls::client::Resumption;
use rustls::crypto::{CryptoProvider, KeyProvider};
use rustls::{CipherSuite, ClientConfig, RootCertStore};
use std::sync::{Arc, OnceLock};

#[derive(Debug)]
struct NoopKeyProvider;
static NOOP_KEY_PROVIDER: NoopKeyProvider = NoopKeyProvider;

impl KeyProvider for NoopKeyProvider {
    fn load_private_key(
        &self,
        _: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        Err(rustls::Error::General("client keys disabled".into()))
    }
}

fn client_provider() -> CryptoProvider {
    // provider() returns a fresh, owned copy of the upstream defaults.
    let mut provider = rustls_rustcrypto::provider();
    provider.key_provider = &NOOP_KEY_PROVIDER;
    provider.cipher_suites.retain(|suite| {
        !matches!(
            suite.suite(),
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
    });
    provider
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsRoute {
    Provider,
    PinnedFetch,
}

fn base_config() -> Result<ClientConfig> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| {
        Arc::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    });
    if roots.is_empty() {
        return Err(PocketError::Tls);
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(client_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| PocketError::Tls)?
        .with_root_certificates(Arc::clone(roots))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_early_data = false;
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// Call once per provider route or fresh pinned hop. No global ticket store.
pub fn tls_config(route: TlsRoute) -> Result<Arc<ClientConfig>> {
    static TEMPLATE: OnceLock<Result<ClientConfig>> = OnceLock::new();
    let mut config = TEMPLATE
        .get_or_init(base_config)
        .as_ref()
        .map_err(|_| PocketError::Tls)?
        .clone();
    if route == TlsRoute::Provider {
        config.resumption = Resumption::in_memory_sessions(8);
    }
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SignatureScheme;

    #[test]
    fn client_only_preserves_verification_and_filters_only_tls12_chacha() {
        let provider = client_provider();
        let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            suites.len() + 2,
            rustls_rustcrypto::provider().cipher_suites.len()
        );
        for suite in [
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ] {
            assert!(suites.contains(&suite));
        }
        assert!(!suites.contains(&CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256));
        assert!(!suites.contains(&CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256));
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP384_SHA384));
        assert!(schemes.contains(&SignatureScheme::ED25519));
        assert!(schemes.contains(&SignatureScheme::RSA_PSS_SHA256));
        let dummy = rustls::pki_types::PrivatePkcs8KeyDer::from(vec![0]);
        assert!(
            matches!(provider.key_provider.load_private_key(dummy.into()),
            Err(rustls::Error::General(msg)) if msg == "client keys disabled")
        );
    }

    #[test]
    fn clients_share_immutable_provider_but_get_distinct_configs() {
        let provider = tls_config(TlsRoute::Provider).unwrap();
        let fetch = tls_config(TlsRoute::PinnedFetch).unwrap();
        assert!(!Arc::ptr_eq(&provider, &fetch));
        assert!(Arc::ptr_eq(
            provider.crypto_provider(),
            fetch.crypto_provider()
        ));
        for cfg in [&provider, &fetch] {
            assert!(cfg.enable_sni && !cfg.enable_early_data);
            assert_eq!(cfg.alpn_protocols, [b"http/1.1"]);
        }
    }
}
