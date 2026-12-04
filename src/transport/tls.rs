use rustls::{
    crypto::{CryptoProvider, GetRandomFailed},
    pki_types,
    server::{ProducesTickets, ServerConfig},
    ticketer::TicketRotator,
    ClientConfig, RootCertStore, SupportedCipherSuite,
};
use serde::{Deserialize, Serialize};

use crate::common;
use std::{
    io::{Error, ErrorKind, Result},
    sync::Arc,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream, TlsAcceptor, TlsConnector,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsSettings {
    #[serde(rename = "serverName")]
    server_name: Option<String>,

    #[serde(rename = "alpn")]
    alpn_protocols: Option<Vec<String>>,

    #[serde(rename = "allowInsecure")]
    allow_insecure: Option<bool>,

    #[serde(rename = "cipherSuites")]
    cipher_suites: Option<Vec<String>>,

    #[serde(rename = "certificates")]
    certificates: Option<Vec<Certificate>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    #[serde(rename = "keyFile")]
    key_file: String,
    #[serde(rename = "certFile", alias = "certificateFile")]
    cert_file: String,
}

fn resolve_cipher_suites(provider: &CryptoProvider, configured_suites: &[String]) -> Result<Vec<SupportedCipherSuite>> {
    if configured_suites.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "tlsSettings.cipherSuites must not be empty",
        ));
    }

    configured_suites
        .iter()
        .map(|configured_suite| {
            let suite_name = configured_suite.trim();
            provider
                .cipher_suites
                .iter()
                .copied()
                .find(|suite| suite.suite().as_str() == Some(suite_name))
                .ok_or_else(|| {
                    let supported_suites = provider
                        .cipher_suites
                        .iter()
                        .filter_map(|suite| suite.suite().as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "Unsupported tlsSettings.cipherSuites value `{}`. Supported values: {}",
                            configured_suite, supported_suites
                        ),
                    )
                })
        })
        .collect()
}

fn create_crypto_provider(settings: &TlsSettings) -> Result<Option<Arc<CryptoProvider>>> {
    let Some(configured_suites) = settings.cipher_suites.as_ref() else {
        return Ok(None);
    };

    let mut provider = ClientConfig::builder().crypto_provider().as_ref().clone();
    provider.cipher_suites = resolve_cipher_suites(&provider, configured_suites)?;

    Ok(Some(Arc::new(provider)))
}

fn create_server_config(
    settings: &TlsSettings,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<ServerConfig> {
    let mut cert_resolver = common::tls::CertificateResolver::new();
    match settings.certificates.as_ref() {
        Some(cert_configs) if !cert_configs.is_empty() => {
            for cert_config in cert_configs.iter() {
                cert_resolver.add_certificate(&cert_config.cert_file, &cert_config.key_file)?;
            }
        }
        _ => {
            cert_resolver.add_self_signed_certificate();
        }
    }

    let provider =
        create_crypto_provider(settings)?.unwrap_or_else(|| ServerConfig::builder().crypto_provider().clone());
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, format!("Invalid TLS configuration: {e}")))?;

    let mut config = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(cert_resolver));

    config.alpn_protocols = if let Some(alpn_protocols) = &settings.alpn_protocols {
        alpn_protocols.iter().map(|p| p.as_bytes().to_vec()).collect()
    } else {
        vec![
            b"h2".to_vec(),       // HTTP/2
            b"http/1.1".to_vec(), // HTTP/1.1
        ]
    };

    config.session_storage = rustls::server::ServerSessionMemoryCache::new(256);

    let ticket_generator = || {
        let generator = common::tls::SecureTicketGenerator::new().map_err(|_| GetRandomFailed)?;
        Ok(Box::new(generator) as Box<dyn ProducesTickets>)
    };

    config.ticketer = Arc::new(
        TicketRotator::new(3600, ticket_generator)
            .map_err(|e| Error::other(format!("Failed to create ticket rotator: {:?}", e)))?,
    );

    Ok(config)
}

fn create_client_config(
    settings: &TlsSettings,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<ClientConfig> {
    let mut root_cert_store = RootCertStore::empty();
    let cert_result = rustls_native_certs::load_native_certs();

    if !cert_result.errors.is_empty() {
        return Err(Error::other(format!(
            "Failed to load some native certs: {:?}",
            cert_result.errors
        )));
    }

    for cert in cert_result.certs {
        root_cert_store
            .add(cert)
            .map_err(|e| Error::other(format!("Failed to add cert: {:?}", e)))?;
    }

    let provider =
        create_crypto_provider(settings)?.unwrap_or_else(|| ClientConfig::builder().crypto_provider().clone());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, format!("Invalid TLS configuration: {e}")))?;

    let mut config = if settings.allow_insecure.unwrap_or(false) {
        let builder = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(common::tls::NoCertificateVerification));
        builder.with_no_client_auth()
    } else {
        builder.with_root_certificates(root_cert_store).with_no_client_auth()
    };

    if let Some(alpn_protocols) = &settings.alpn_protocols {
        config.alpn_protocols = alpn_protocols.iter().map(|p| p.as_bytes().to_vec()).collect();
    } else {
        config.alpn_protocols = vec![
            b"h3".to_vec(),       // HTTP/3
            b"h2".to_vec(),       // HTTP/2
            b"http/1.1".to_vec(), // HTTP/1.1
        ];
    }
    config.enable_secret_extraction = true;
    config.enable_sni = true;
    config.resumption = rustls::client::Resumption::in_memory_sessions(256);

    Ok(config)
}

const QUIC_ALPN: &[u8] = b"quic/1";

fn validate_quic_settings(settings: &TlsSettings) -> Result<()> {
    if settings
        .alpn_protocols
        .as_ref()
        .is_some_and(|protocols| protocols.len() != 1 || protocols[0].as_bytes() != QUIC_ALPN)
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "QUIC transport requires exactly quic/1 ALPN",
        ));
    }
    if let Some(name) = &settings.server_name {
        pki_types::ServerName::try_from(name.as_str()).map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    }
    Ok(())
}

pub(super) fn quic_client(settings: &TlsSettings) -> Result<(ClientConfig, Option<String>)> {
    validate_quic_settings(settings)?;
    let mut config = create_client_config(settings, &[&rustls::version::TLS13])?;
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    Ok((config, settings.server_name.clone()))
}

pub(super) fn quic_server(settings: &TlsSettings) -> Result<ServerConfig> {
    validate_quic_settings(settings)?;
    let mut config = create_server_config(settings, &[&rustls::version::TLS13])?;
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    Ok(config)
}

pub mod client {
    use super::*;

    #[derive(Clone)]
    pub struct Tls {
        connector: TlsConnector,
        server_name: Option<String>,
    }
    pub fn new(value: &TlsSettings) -> Result<Tls> {
        let tlsconnect = create_client_config(value, rustls::DEFAULT_VERSIONS).map(|cfg| {
            let arc_cfg = Arc::new(cfg);
            TlsConnector::from(arc_cfg)
        })?;
        Ok(Tls {
            server_name: value.server_name.clone(),
            connector: tlsconnect,
        })
    }
    pub fn new_http2(value: &TlsSettings) -> Result<Tls> {
        if value
            .alpn_protocols
            .as_ref()
            .is_some_and(|protocols| !protocols.iter().any(|p| p == "h2"))
        {
            return Err(Error::new(ErrorKind::InvalidInput, "HTTP/2 transport requires h2 ALPN"));
        }
        let mut config = create_client_config(value, rustls::DEFAULT_VERSIONS)?;
        config.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Tls {
            connector: TlsConnector::from(Arc::new(config)),
            server_name: value.server_name.clone(),
        })
    }

    impl Tls {
        pub async fn connect_http2<IO>(&self, endpoint_name: &str, stream: IO) -> Result<ClientTlsStream<IO>>
        where
            IO: AsyncRead + AsyncWrite + Unpin,
        {
            let name = endpoint_name.to_string();
            let name = pki_types::ServerName::try_from(name).map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
            let stream = self.connector.connect(name, stream).await?;
            if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(Error::new(ErrorKind::InvalidData, "server did not negotiate h2"));
            }
            Ok(stream)
        }

        /// The configured TLS serverName (SNI), if any.
        pub fn server_name(&self) -> Option<&str> {
            self.server_name.as_deref()
        }

        pub async fn connect<IO>(&self, addr: &std::net::SocketAddr, stream: IO) -> Result<ClientTlsStream<IO>>
        where
            IO: AsyncRead + AsyncWrite + Unpin,
        {
            let server_name = if let Some(name) = &self.server_name {
                name.clone()
            } else {
                match addr {
                    std::net::SocketAddr::V4(v4) => v4.ip().to_string(),
                    std::net::SocketAddr::V6(v6) => v6.ip().to_string(),
                }
            };
            let tls_server_name = pki_types::ServerName::try_from(server_name)
                .map_err(|_| Error::new(ErrorKind::AddrNotAvailable, "not invalid server name"))?;
            self.connector.connect(tls_server_name, stream).await
        }
    }
}

pub mod server {
    use super::*;
    #[derive(Clone)]
    pub struct Tls {
        acceptor: TlsAcceptor,
    }
    pub fn new(value: &TlsSettings) -> Result<Tls> {
        let tlsacceptor = create_server_config(value, rustls::DEFAULT_VERSIONS).map(|cfg| {
            let arc_cfg = Arc::new(cfg);
            TlsAcceptor::from(arc_cfg)
        })?;
        Ok(Tls { acceptor: tlsacceptor })
    }

    impl Tls {
        pub async fn accept<IO>(&self, stream: IO) -> Result<ServerTlsStream<IO>>
        where
            IO: AsyncRead + AsyncWrite + Unpin,
        {
            let tls_stream = self.acceptor.accept(stream).await?;
            Ok(tls_stream)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quic_settings() -> TlsSettings {
        TlsSettings {
            server_name: Some("localhost".into()),
            alpn_protocols: None,
            allow_insecure: Some(true),
            cipher_suites: None,
            certificates: None,
        }
    }

    #[test]
    fn quic_settings_validate_alpn_names_and_propagate_errors() {
        crate::common::tls::install_crypto_provider();
        let mut settings = quic_settings();
        let (config, name) = quic_client(&settings).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"quic/1".to_vec()]);
        assert_eq!(name.as_deref(), Some("localhost"));
        assert_eq!(quic_server(&settings).unwrap().alpn_protocols, config.alpn_protocols);
        settings.alpn_protocols = Some(vec!["quic/1".into()]);
        assert!(quic_client(&settings).is_ok());
        assert!(quic_server(&settings).is_ok());
        for protocols in [vec![], vec!["h3".into()], vec!["quic/1".into(), "h3".into()]] {
            settings.alpn_protocols = Some(protocols);
            assert_eq!(quic_client(&settings).unwrap_err().kind(), ErrorKind::InvalidInput);
            assert_eq!(quic_server(&settings).unwrap_err().kind(), ErrorKind::InvalidInput);
        }
        settings.alpn_protocols = None;
        settings.server_name = Some("invalid server name".into());
        assert_eq!(quic_client(&settings).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(quic_server(&settings).unwrap_err().kind(), ErrorKind::InvalidInput);
        settings.server_name = None;
        assert_eq!(quic_client(&settings).unwrap().1, None);
        settings.cipher_suites = Some(vec!["not-a-cipher".into()]);
        assert!(quic_client(&settings).is_err());
        assert!(quic_server(&settings).is_err());
        settings.cipher_suites = None;
        settings.certificates = Some(vec![Certificate {
            cert_file: "nonexistent-quic-cert.pem".into(),
            key_file: "nonexistent-quic-key.pem".into(),
        }]);
        assert!(quic_server(&settings).is_err());
    }

    #[tokio::test]
    async fn quic_uses_tls13_and_retains_verification_without_changing_tcp_versions() {
        crate::common::tls::install_crypto_provider();
        for (quic, insecure, tls12, succeeds) in [
            (true, true, false, true),
            (true, false, false, false),
            (true, true, true, false),
            (false, true, true, true),
        ] {
            let settings = TlsSettings {
                allow_insecure: Some(insecure),
                alpn_protocols: Some(vec!["quic/1".into()]),
                ..quic_settings()
            };
            let client_config = if quic {
                quic_client(&settings).unwrap().0
            } else {
                create_client_config(&settings, rustls::DEFAULT_VERSIONS).unwrap()
            };
            let server_config = if tls12 {
                create_server_config(&settings, &[&rustls::version::TLS12]).unwrap()
            } else {
                quic_server(&settings).unwrap()
            };
            let connector = TlsConnector::from(Arc::new(client_config));
            let acceptor = TlsAcceptor::from(Arc::new(server_config));
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let (connected, accepted) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(
                    connector.connect(pki_types::ServerName::try_from("localhost").unwrap(), client_io),
                    acceptor.accept(server_io)
                )
            })
            .await
            .expect("TLS handshake timed out");
            if succeeds {
                let expected = if tls12 {
                    rustls::ProtocolVersion::TLSv1_2
                } else {
                    rustls::ProtocolVersion::TLSv1_3
                };
                assert_eq!(connected.unwrap().get_ref().1.protocol_version(), Some(expected));
                assert_eq!(accepted.unwrap().get_ref().1.protocol_version(), Some(expected));
            } else {
                assert!(connected.is_err());
                assert!(accepted.is_err());
            }
        }
    }

    #[tokio::test]
    async fn http2_client_uses_endpoint_sni_and_requires_h2() {
        crate::common::tls::install_crypto_provider();
        let settings = TlsSettings {
            server_name: Some("global.invalid".into()),
            alpn_protocols: None,
            allow_insecure: Some(true),
            cipher_suites: None,
            certificates: None,
        };
        let client = client::new_http2(&settings).unwrap();
        for endpoint_name in ["sf.example.com", "sf.foo.com"] {
            for protocol in ["h2", "http/1.1"] {
                let server = server::new(&TlsSettings {
                    alpn_protocols: Some(vec![protocol.into()]),
                    ..settings.clone()
                })
                .unwrap();
                let (client_io, server_io) = tokio::io::duplex(16 * 1024);
                let (connected, accepted) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(client.connect_http2(endpoint_name, client_io), server.accept(server_io))
                })
                .await
                .expect("TLS handshake timed out");
                if protocol == "h2" {
                    let connected = connected.unwrap();
                    let accepted = accepted.unwrap();
                    assert_eq!(connected.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                    assert_eq!(accepted.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                    assert_eq!(accepted.get_ref().1.server_name(), Some(endpoint_name));
                } else {
                    assert!(connected.is_err(), "HTTP/1.1-only server must not be accepted");
                    assert!(accepted.is_err());
                }
            }
        }
    }

    #[test]
    fn server_config_builds_with_no_certificates() {
        // The self-signed fallback needs a rustls crypto provider, as the runtime
        // installs in main; ensure one is present for this unit test.
        crate::common::tls::install_crypto_provider();
        // Regression: `certificates` omitted must fall back to a self-signed
        // certificate instead of resolving no certificate chain.
        let settings = TlsSettings {
            server_name: None,
            alpn_protocols: None,
            allow_insecure: None,
            cipher_suites: None,
            certificates: None,
        };
        assert!(create_server_config(&settings, rustls::DEFAULT_VERSIONS).is_ok());
    }

    #[test]
    fn server_config_builds_with_empty_certificates() {
        crate::common::tls::install_crypto_provider();
        // Regression: `certificates: []` is equivalent to omitting it and must
        // fall back to a self-signed certificate rather than sending an empty
        // chain (which caused a TLS `AccessDenied` alert and a hung client).
        let settings = TlsSettings {
            server_name: None,
            alpn_protocols: None,
            allow_insecure: None,
            cipher_suites: None,
            certificates: Some(vec![]),
        };
        assert!(create_server_config(&settings, rustls::DEFAULT_VERSIONS).is_ok());
    }
}
