use super::ConnectionSink;
use crate::common::{Address, Protocol};
use bytes::Bytes;
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::io::{self, Error, ErrorKind};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use url::{Host, Position, Url};

#[derive(Clone, Debug)]
pub struct ProbeTarget {
    address: Address,
    url: Option<Url>,
}

fn invalid_target() -> Error {
    Error::new(ErrorKind::InvalidInput, "expected HTTP(S) URL or host:port")
}

impl ProbeTarget {
    pub fn parse(value: &str) -> io::Result<Self> {
        if value.contains("://") {
            return Self::http(value);
        }
        let authority = value.parse::<http::uri::Authority>().map_err(|_| invalid_target())?;
        if value.contains('@') || authority.port_u16().is_none() {
            return Err(invalid_target());
        }
        let mut target = Self::http(&format!("http://{value}"))?;
        target.url = None;
        Ok(target)
    }

    pub fn http(value: &str) -> io::Result<Self> {
        let url = Url::parse(value).map_err(|_| invalid_target())?;
        if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() || url.password().is_some() {
            return Err(invalid_target());
        }
        let port = url
            .port_or_known_default()
            .filter(|p| *p != 0)
            .ok_or_else(invalid_target)?;
        let address = match url.host().ok_or_else(invalid_target)? {
            Host::Domain(host) => Address::Domain(host.to_owned(), port),
            Host::Ipv4(ip) => Address::Inet((ip, port).into()),
            Host::Ipv6(ip) => Address::Inet((ip, port).into()),
        };
        Ok(Self {
            address,
            url: Some(url),
        })
    }
}

pub async fn probe_outbound_latency(sink: &ConnectionSink, target: &ProbeTarget, timeout: Duration) -> io::Result<u64> {
    let start = Instant::now();
    tokio::time::timeout(timeout, async {
        let stream = match sink {
            ConnectionSink::Proxy(proxy) => proxy.try_connect(&target.address, Protocol::Tcp).await?,
            ConnectionSink::Direct(direct) => direct.try_connect(&target.address, Protocol::Tcp).await?,
            ConnectionSink::Block => return Err(Error::other("blackhole outbound cannot probe")),
            ConnectionSink::Daemon(_) => return Err(Error::other("daemon outbound not supported for probing")),
        };
        if let Some(url) = &target.url {
            if url.scheme() == "https" {
                let host = url.host_str().ok_or_else(invalid_target)?.trim_matches(['[', ']']);
                let name = ServerName::try_from(host.to_owned()).map_err(|_| invalid_target())?;
                let tls = connector().await?.connect(name, stream).await?;
                head(tls, url).await?;
            } else {
                head(stream, url).await?;
            }
        }
        Ok(start.elapsed().as_millis() as u64)
    })
    .await
    .map_err(|_| Error::new(ErrorKind::TimedOut, "outbound probe timed out"))?
}

async fn connector() -> io::Result<&'static TlsConnector> {
    static CONNECTOR: tokio::sync::OnceCell<TlsConnector> = tokio::sync::OnceCell::const_new();
    CONNECTOR
        .get_or_try_init(|| async {
            tokio::task::spawn_blocking(|| {
                let mut roots = rustls::RootCertStore::empty();
                roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
                if roots.is_empty() {
                    return Err(Error::other("no trusted native certificates for HTTPS probe"));
                }
                let config = rustls::ClientConfig::builder_with_provider(crate::common::tls::crypto_provider())
                    .with_safe_default_protocol_versions()
                    .map_err(Error::other)?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Ok(TlsConnector::from(std::sync::Arc::new(config)))
            })
            .await
            .map_err(Error::other)?
        })
        .await
}

async fn head(stream: impl AsyncRead + AsyncWrite + Unpin, url: &Url) -> io::Result<()> {
    let request = http::Request::head(&url[Position::BeforePath..Position::AfterQuery])
        .header(http::header::HOST, &url[Position::BeforeHost..Position::AfterPort])
        .body(Empty::<Bytes>::new())
        .map_err(Error::other)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(Error::other)?;
    // Drive HTTP in the probe future so timeout/cancellation also drops the connection.
    let response = sender.send_request(request);
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => result,
        _ = connection => response.await,
    }
    .map(|_| ())
    .map_err(Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn direct() -> ConnectionSink {
        crate::app::OutboundSettings {
            settings: None,
            tag: None,
            stream_settings: None,
        }
        .build_sink(Arc::new(crate::route::DnsResolver))
        .unwrap()
    }

    #[test]
    fn validate_targets() {
        for input in [
            "ftp://example.org",
            "https://user:secret@example.org/",
            "localhost:80",
            "https://example.org:0",
        ] {
            assert!(ProbeTarget::http(input).is_err());
        }
        assert!(ProbeTarget::parse("localhost").is_err());
        assert_eq!(ProbeTarget::parse("[::1]:80").unwrap().address.to_string(), "[::1]:80");
    }

    #[tokio::test]
    async fn head_uses_url_and_accepts_any_status_but_requires_complete_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = ProbeTarget::http(&format!("http://{addr}/check?a=b#ignored")).unwrap();
        let sink = direct();
        for (reply, ok) in [
            ("HTTP/1.1 204 No Content\r\n\r\n", true),
            ("HTTP/1.1 302 Found\r\nLocation: /new\r\n\r\n", true),
            ("HTTP/1.1 405 Not Allowed\r\n\r\n", true),
            ("HTTP/1.1 503 Unavailable\r\nContent-Length: 512\r\n\r\n", true),
            ("HTTP/1.1 200 OK\r\n", false),
            ("invalid\r\n\r\n", false),
        ] {
            let server = async {
                let mut stream = BufReader::new(listener.accept().await.unwrap().0);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, "HEAD /check?a=b HTTP/1.1\r\n");
                line.clear();
                stream.read_line(&mut line).await.unwrap();
                assert!(line.eq_ignore_ascii_case(&format!("host: {addr}\r\n")));
                stream.write_all(reply.as_bytes()).await.unwrap();
            };
            let (result, ()) = tokio::join!(probe_outbound_latency(&sink, &target, Duration::from_secs(2)), server);
            assert_eq!(result.is_ok(), ok, "{reply}: {result:?}");
        }
    }

    #[tokio::test]
    async fn bare_address_only_connects_but_http_times_out_without_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sink = direct();
        let target = ProbeTarget::parse(&addr.to_string()).unwrap();
        probe_outbound_latency(&sink, &target, Duration::from_secs(2))
            .await
            .unwrap();
        let target = ProbeTarget::http(&format!("http://{addr}")).unwrap();
        let error = probe_outbound_latency(&sink, &target, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn https_rejects_untrusted_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(crate::common::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialized_der().to_vec()).unwrap(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = ProbeTarget::http(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
        let sink = direct();
        let server = async {
            let stream = listener.accept().await.unwrap().0;
            tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(stream).await
        };
        let (result, handshake) = tokio::join!(probe_outbound_latency(&sink, &target, Duration::from_secs(5)), server);
        assert!(handshake.is_err());
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
    }
}
