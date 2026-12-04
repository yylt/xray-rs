//! Project-specific QUIC byte streams (not Hysteria or Xray-core QUIC).
use super::*;
use quinn::{Connection, Endpoint};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{mpsc, Mutex},
    task::JoinSet,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 128;

struct ClientConnection {
    address: String,
    endpoint: Endpoint,
    connection: Connection,
}

pub struct Quic {
    settings: tls::TlsSettings,
    opt: sockopt::SocketOpt,
    server: Option<Address>,
    dns: Arc<crate::route::DnsResolver>,
    client: Mutex<Option<ClientConnection>>,
}

impl Quic {
    pub fn new(set: &StreamSettings, server: Option<Address>, dns: Arc<crate::route::DnsResolver>) -> Result<Self> {
        if set.security != Security::Tls {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "QUIC requires security: tls"));
        }
        let settings = set
            .tls_settings
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "QUIC requires tlsSettings"))?;
        // Validate TLS eagerly; build the role-specific configuration when used.
        tls::quic_client(&settings)?;
        if matches!(server, Some(Address::Unix(_))) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC does not support Unix sockets",
            ));
        }
        Ok(Self {
            settings,
            opt: set.sockopt.clone(),
            server,
            dns,
            client: Mutex::new(None),
        })
    }

    pub fn dns(&self) -> &Arc<crate::route::DnsResolver> {
        &self.dns
    }

    pub async fn connect(&self, dest: &Address, proto: Protocol) -> Result<TrStream> {
        if proto != Protocol::Tcp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "QUIC transport supports byte streams only",
            ));
        }
        tokio::time::timeout(CONNECT_TIMEOUT, self.connect_inner(self.server.as_ref().unwrap_or(dest)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC connection timed out"))?
    }

    async fn connect_inner(&self, dest: &Address) -> Result<TrStream> {
        let mut cached = self.client.lock().await;
        if cached
            .as_ref()
            .is_some_and(|c| c.address != dest.to_string() || c.connection.close_reason().is_some())
        {
            *cached = None;
        }
        if cached.is_none() {
            let (addresses, default_name): (Vec<SocketAddr>, String) = match dest {
                Address::Inet(addr) => (vec![*addr], addr.ip().to_string()),
                Address::Domain(name, port) => (
                    self.dns
                        .resolve(name)
                        .await?
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, *port))
                        .collect(),
                    name.clone(),
                ),
                Address::Unix(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "QUIC does not support Unix sockets",
                    ))
                }
            };
            let (config, name) = tls::quic_client(&self.settings)?;
            let mut config = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(config).map_err(io::Error::other)?,
            ));
            let mut transport = quinn::TransportConfig::default();
            transport.keep_alive_interval(Some(Duration::from_secs(10)));
            transport.max_concurrent_uni_streams(0u32.into());
            config.transport_config(Arc::new(transport));
            let attempt_timeout = CONNECT_TIMEOUT / (addresses.len().max(1).min(u32::MAX as usize) as u32);
            let mut last_error = io::Error::new(io::ErrorKind::NotFound, "No QUIC server addresses resolved");
            for addr in addresses {
                let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let mut endpoint = Endpoint::new(
                    quinn::EndpointConfig::default(),
                    None,
                    self.opt.bind_udp(bind.parse().unwrap())?,
                    Arc::new(quinn::TokioRuntime),
                )?;
                endpoint.set_default_client_config(config.clone());
                let connecting = endpoint
                    .connect(addr, name.as_deref().unwrap_or(&default_name))
                    .map_err(io::Error::other)?;
                match tokio::time::timeout(attempt_timeout, connecting).await {
                    Ok(Ok(connection)) => {
                        *cached = Some(ClientConnection {
                            address: dest.to_string(),
                            endpoint,
                            connection,
                        });
                        break;
                    }
                    Ok(Err(error)) => last_error = io::Error::other(error),
                    Err(_) => last_error = io::Error::new(io::ErrorKind::TimedOut, "QUIC address attempt timed out"),
                }
            }
            if cached.is_none() {
                return Err(last_error);
            }
        }
        let client = cached.as_ref().unwrap();
        let connection = client.connection.clone();
        let endpoint = client.endpoint.clone();
        drop(cached);
        let (mut send, recv) = connection.open_bi().await.map_err(io::Error::other)?;
        // Opening a QUIC stream is lazy. A preface makes even server-first protocols visible.
        send.write_all(&[0]).await.map_err(io::Error::other)?;
        Ok(TrStream::Quic(Box::new(QuicStream {
            send,
            recv,
            _connection: connection,
            _endpoint: endpoint,
        })))
    }

    pub async fn listen(&self, addr: &Address) -> Result<BoxStream<(TrStream, Address), io::Error>> {
        let Address::Inet(addr) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC listen requires an IP address",
            ));
        };
        Ok(Self::incoming(self.bind(*addr)?))
    }

    fn bind(&self, addr: SocketAddr) -> Result<Endpoint> {
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls::quic_server(&self.settings)?)
            .map_err(io::Error::other)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(0u32.into());
        transport.max_concurrent_bidi_streams(128u32.into());
        config.transport_config(Arc::new(transport));
        Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(config),
            self.opt.bind_udp(addr)?,
            Arc::new(quinn::TokioRuntime),
        )
    }

    fn incoming(endpoint: Endpoint) -> BoxStream<(TrStream, Address), io::Error> {
        Box::pin(async_stream::stream! {
            let (tx, mut rx) = mpsc::channel(256);
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = endpoint.accept(), if tasks.len() < MAX_CONNECTIONS => {
                        let Some(incoming) = incoming else { break; };
                        let tx = tx.clone();
                        let endpoint = endpoint.clone();
                        tasks.spawn(async move {
                            let connection = match tokio::time::timeout(CONNECT_TIMEOUT, incoming).await {
                                Ok(Ok(connection)) => connection,
                                Ok(Err(error)) => { let _ = tx.send(Err(io::Error::other(error))).await; return; }
                                Err(_) => { let _ = tx.send(Err(io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake timed out"))).await; return; }
                            };
                            let peer = Address::Inet(connection.remote_address());
                            let mut streams = JoinSet::new();
                            loop {
                                tokio::select! {
                                    accepted = connection.accept_bi(), if streams.len() < 128 => {
                                        let (send, mut recv) = match accepted { Ok(pair) => pair, Err(_) => break };
                                        let tx = tx.clone();
                                        let connection = connection.clone();
                                        let endpoint = endpoint.clone();
                                        let peer = peer.clone();
                                        streams.spawn(async move {
                                            let result = match tokio::time::timeout(CONNECT_TIMEOUT, recv.read_u8()).await {
                                                Ok(Ok(0)) => Ok((TrStream::Quic(Box::new(QuicStream { send, recv, _connection: connection, _endpoint: endpoint })), peer)),
                                                Ok(Ok(_)) => Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid QUIC stream preface")),
                                                Ok(Err(error)) => Err(error),
                                                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "QUIC stream preface timed out")),
                                            };
                                            let _ = tx.send(result).await;
                                        });
                                    }
                                    _ = streams.join_next(), if !streams.is_empty() => {}
                                }
                            }
                        });
                    }
                    Some(result) = rx.recv() => yield result,
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        })
    }
}

pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _connection: Connection,
    _endpoint: Endpoint,
}

impl AsyncRead for QuicStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().send), cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().send), cx)
    }
}

#[cfg(test)]
mod tests;
