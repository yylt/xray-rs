use serde::{Deserialize, Serialize};

use crate::common::*;
use bytes::{Bytes, BytesMut};
use futures::{Sink, Stream};
use std::io::{self, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::{TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::WebSocketStream;

mod sockopt;

pub mod balancer;
pub mod grpc;
pub mod kcp;
pub mod quic;
pub mod raw;
pub mod tls;
pub mod websocket;
pub mod xhttp;

#[allow(dead_code)]
pub(crate) const UNIX_SOCKET_UNSUPPORTED: &str = "Unix domain sockets are unsupported on this platform";

#[allow(dead_code)]
pub(crate) fn unix_socket_supported() -> bool {
    cfg!(unix)
}

/// Bind a UDS listen path with an optional comma-separated octal mode.
#[cfg(unix)]
fn parse_unix_listener_path(path: &std::path::Path) -> io::Result<(std::path::PathBuf, u32)> {
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    let Some(index) = bytes.iter().rposition(|byte| *byte == b',') else {
        return Ok((path.to_path_buf(), 0o666));
    };
    let mode = std::str::from_utf8(&bytes[index + 1..])
        .ok()
        .filter(|mode| !mode.is_empty() && mode.bytes().all(|byte| matches!(byte, b'0'..=b'7')))
        .and_then(|mode| u32::from_str_radix(mode, 8).ok())
        .filter(|mode| *mode <= 0o777)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDS permissions must be octal between 0000 and 0777",
            )
        })?;
    let path = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..index]));
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDS listen path must not be empty"));
    }
    Ok((path, mode))
}

#[cfg(unix)]
fn bind_unix_listener(path: &std::path::Path) -> io::Result<(tokio::net::UnixListener, std::path::PathBuf)> {
    use std::os::unix::fs::PermissionsExt;

    let (path, mode) = parse_unix_listener_path(path)?;
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let listener = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    Ok((listener, path))
}

#[cfg(all(test, unix))]
mod unix_listener_tests {
    use super::parse_unix_listener_path;
    use std::path::Path;

    #[test]
    fn parses_default_and_explicit_modes() {
        assert_eq!(
            parse_unix_listener_path(Path::new("/tmp/proxy.sock")).unwrap(),
            ("/tmp/proxy.sock".into(), 0o666)
        );
        assert_eq!(
            parse_unix_listener_path(Path::new("/tmp/proxy.sock,0660")).unwrap(),
            ("/tmp/proxy.sock".into(), 0o660)
        );
    }

    #[test]
    fn rejects_invalid_modes_and_empty_paths() {
        for path in [
            "/tmp/proxy.sock,",
            "/tmp/proxy.sock,888",
            "/tmp/proxy.sock,1000",
            ",0660",
        ] {
            assert!(parse_unix_listener_path(Path::new(path)).is_err(), "{path}");
        }
    }
}

const DEFAULT_CHANNEL_CLIENT_CAPACITY: usize = 128;
const DEFAULT_CHANNEL_SERVER_CAPACITY: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StreamSettings {
    #[serde(rename = "network", default)]
    network: Network,

    #[serde(rename = "security", default)]
    security: Security,

    #[serde(rename = "sockopt", default)]
    sockopt: sockopt::SocketOpt,

    #[serde(rename = "tlsSettings")]
    tls_settings: Option<tls::TlsSettings>,

    #[serde(rename = "wsSettings")]
    ws_settings: Option<websocket::WsSettings>,

    #[serde(rename = "grpcSettings")]
    grpc_settings: Option<grpc::GrpcSettings>,

    #[serde(rename = "kcpSettings")]
    kcp_settings: Option<kcp::KcpSettings>,

    #[serde(rename = "xhttpSettings")]
    xhttp_settings: Option<xhttp::XhttpSettings>,
}

impl StreamSettings {
    pub fn network_name(&self) -> &'static str {
        match self.network {
            Network::Tcp => "tcp",
            Network::Grpc => "grpc",
            Network::Ws => "ws",
            Network::Xhttp => "xhttp",
            Network::Quic => "quic",
            Network::Kcp => "kcp",
        }
    }

    pub fn security_name(&self) -> &'static str {
        match self.security {
            Security::None => "none",
            Security::Tls => "tls",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub enum Network {
    #[default]
    #[serde(rename = "tcp", alias = "raw")]
    Tcp,
    #[serde(rename = "grpc")]
    Grpc,
    #[serde(rename = "ws", alias = "websocket")]
    Ws,
    #[serde(rename = "xhttp", alias = "splithttp")]
    Xhttp,
    #[serde(rename = "kcp")]
    Kcp,
    #[serde(rename = "quic")]
    Quic,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub enum Security {
    #[default]
    #[serde(rename = "none")]
    None,
    #[serde(rename = "tls")]
    Tls,
}

// Trait alias for streams that are both readable and writable
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Sync + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> AsyncStream for T {}

pub enum TrStream {
    Tcp(TcpStream),
    TlsClient(tokio_rustls::client::TlsStream<TcpStream>),
    TlsServer(tokio_rustls::server::TlsStream<TcpStream>),
    #[cfg(unix)]
    Unix(UnixStream),
    Udp(UdpSocket),
    Buffered(Box<BufferedStream>),
    Grpc(grpc::GrpcStream),
    WebSocketTls(Box<WebSocketIo<tokio_rustls::client::TlsStream<TcpStream>>>),
    WebSocketTlsServer(Box<WebSocketIo<tokio_rustls::server::TlsStream<TcpStream>>>),
    WebSocketPlain(Box<WebSocketIo<TcpStream>>),
    Tun(Box<dyn AsyncStream>),
    Xhttp(Box<xhttp::XhttpStream>),
    Quic(Box<quic::QuicStream>),
    Kcp(Box<tokio::io::DuplexStream>),
}

pub struct WebSocketIo<IO> {
    inner: WebSocketStream<IO>,
    read_buf: BytesMut,
    write_buf: BytesMut,
}

impl<IO> WebSocketIo<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn new(inner: WebSocketStream<IO>) -> Self {
        Self {
            inner,
            read_buf: BytesMut::new(),
            write_buf: BytesMut::with_capacity(8192),
        }
    }

    fn new_with_read_buf(inner: WebSocketStream<IO>, data: Bytes) -> Self {
        let mut read_buf = BytesMut::with_capacity(data.len());
        read_buf.extend_from_slice(&data);
        Self {
            inner,
            read_buf,
            write_buf: BytesMut::with_capacity(8192),
        }
    }

    fn flush_write_buf(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if this.write_buf.is_empty() {
            return std::task::Poll::Ready(Ok(()));
        }

        match std::pin::Pin::new(&mut this.inner).poll_ready(cx) {
            std::task::Poll::Ready(Ok(())) => {
                let data = this.write_buf.split().freeze();
                std::pin::Pin::new(&mut this.inner)
                    .start_send(Message::Binary(data))
                    .map_err(websocket_err_to_io)?;
                std::pin::Pin::new(&mut this.inner)
                    .poll_flush(cx)
                    .map_err(websocket_err_to_io)
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(websocket_err_to_io(err))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

fn websocket_err_to_io(err: tokio_tungstenite::tungstenite::Error) -> io::Error {
    io::Error::other(err)
}

impl<IO> AsyncRead for WebSocketIo<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if !this.read_buf.is_empty() {
            let to_copy = std::cmp::min(this.read_buf.len(), buf.remaining());
            let chunk = this.read_buf.split_to(to_copy);
            buf.put_slice(&chunk[..]);
            return std::task::Poll::Ready(Ok(()));
        }

        loop {
            match std::pin::Pin::new(&mut this.inner).poll_next(cx) {
                std::task::Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    let to_copy = std::cmp::min(data.len(), buf.remaining());
                    buf.put_slice(&data[..to_copy]);
                    if to_copy < data.len() {
                        this.read_buf.extend_from_slice(&data[to_copy..]);
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    let data = text.to_string().into_bytes();
                    let to_copy = std::cmp::min(data.len(), buf.remaining());
                    buf.put_slice(&data[..to_copy]);
                    if to_copy < data.len() {
                        this.read_buf.extend_from_slice(&data[to_copy..]);
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(Ok(Message::Ping(_))))
                | std::task::Poll::Ready(Some(Ok(Message::Pong(_)))) => {
                    continue;
                }
                std::task::Poll::Ready(Some(Ok(Message::Close(_)))) => {
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(Ok(_))) => {
                    continue;
                }
                std::task::Poll::Ready(Some(Err(err))) => {
                    return std::task::Poll::Ready(Err(websocket_err_to_io(err)));
                }
                std::task::Poll::Ready(None) => {
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl<IO> AsyncWrite for WebSocketIo<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.write_buf.extend_from_slice(buf);

        if this.write_buf.len() >= 8192 {
            return std::pin::Pin::new(&mut *this)
                .flush_write_buf(cx)
                .map(|res| res.map(|()| buf.len()));
        }

        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.write_buf.is_empty() {
            match std::pin::Pin::new(&mut *this).flush_write_buf(cx) {
                std::task::Poll::Ready(Ok(())) => {}
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }

        std::pin::Pin::new(&mut this.inner)
            .poll_flush(cx)
            .map_err(websocket_err_to_io)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::pin::Pin::new(&mut this.inner)
            .poll_close(cx)
            .map_err(websocket_err_to_io)
    }
}

impl TrStream {
    /// Only unwrap byte prefixes, never transports that need userspace framing or crypto.
    pub fn is_plain_tcp(&self) -> bool {
        match self {
            Self::Tcp(_) => true,
            Self::Buffered(buffered) => buffered.inner.is_plain_tcp(),
            _ => false,
        }
    }

    /// Preserve every unread prefix in outer-to-inner read order.
    pub fn into_tcp_with_prefix(self) -> Option<(TcpStream, Bytes)> {
        match self {
            Self::Tcp(stream) => Some((stream, Bytes::new())),
            Self::Buffered(buffered) => {
                let BufferedStream {
                    inner,
                    buffer,
                    buffer_pos,
                } = *buffered;
                let (stream, inner_prefix) = inner.into_tcp_with_prefix()?;
                let mut prefix = BytesMut::new();
                if let Some(buffer) = buffer {
                    prefix.extend_from_slice(&buffer[buffer_pos..]);
                }
                prefix.extend_from_slice(&inner_prefix);
                Some((stream, prefix.freeze()))
            }
            _ => None,
        }
    }
}

// Buffered stream wrapper for HTTP proxy
pub struct BufferedStream {
    inner: Box<TrStream>,
    buffer: Option<Bytes>,
    buffer_pos: usize,
}

impl BufferedStream {
    pub fn new(inner: TrStream, buffer: impl Into<Bytes>) -> Self {
        Self {
            inner: Box::new(inner),
            buffer: Some(buffer.into()),
            buffer_pos: 0,
        }
    }
}

impl AsyncRead for BufferedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // First, send the buffered data
        let this = &mut *self;
        if let Some(data) = &this.buffer {
            if this.buffer_pos < data.len() {
                let remaining = &data[this.buffer_pos..];
                let to_copy = std::cmp::min(buf.remaining(), remaining.len());
                buf.put_slice(&remaining[..to_copy]);
                this.buffer_pos += to_copy;

                if this.buffer_pos >= data.len() {
                    this.buffer = None;
                }

                return std::task::Poll::Ready(Ok(()));
            }
        }

        // Then forward to inner stream
        std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BufferedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for TrStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            TrStream::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TrStream::TlsClient(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TrStream::TlsServer(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            TrStream::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TrStream::Udp(_) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "UDP does not support stream read",
            ))),
            TrStream::Buffered(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            TrStream::Grpc(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TrStream::WebSocketTls(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            TrStream::WebSocketTlsServer(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            TrStream::WebSocketPlain(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            TrStream::Tun(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            TrStream::Xhttp(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            TrStream::Quic(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
            TrStream::Kcp(s) => std::pin::Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TrStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            TrStream::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TrStream::TlsClient(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TrStream::TlsServer(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            TrStream::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TrStream::Udp(_) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "UDP does not support stream write",
            ))),
            TrStream::Buffered(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            TrStream::Grpc(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TrStream::WebSocketTls(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            TrStream::WebSocketTlsServer(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            TrStream::WebSocketPlain(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            TrStream::Tun(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            TrStream::Xhttp(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            TrStream::Quic(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
            TrStream::Kcp(s) => std::pin::Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            TrStream::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            TrStream::TlsClient(s) => std::pin::Pin::new(s).poll_flush(cx),
            TrStream::TlsServer(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            TrStream::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
            TrStream::Udp(_) => std::task::Poll::Ready(Ok(())),
            TrStream::Buffered(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            TrStream::Grpc(s) => std::pin::Pin::new(s).poll_flush(cx),
            TrStream::WebSocketTls(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            TrStream::WebSocketTlsServer(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            TrStream::WebSocketPlain(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            TrStream::Tun(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            TrStream::Xhttp(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            TrStream::Quic(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
            TrStream::Kcp(s) => std::pin::Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            TrStream::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TrStream::TlsClient(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TrStream::TlsServer(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            TrStream::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TrStream::Udp(_) => std::task::Poll::Ready(Ok(())),
            TrStream::Buffered(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            TrStream::Grpc(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TrStream::WebSocketTls(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            TrStream::WebSocketTlsServer(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            TrStream::WebSocketPlain(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            TrStream::Tun(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            TrStream::Xhttp(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            TrStream::Quic(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
            TrStream::Kcp(s) => std::pin::Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

// all should support inbound and outbound
pub enum Transport {
    Raw(raw::Raw), // Tcp, Udp, Unix,
    WebSocket(websocket::WebSocket),
    Grpc(grpc::Grpc),
    Xhttp(xhttp::Xhttp),
    Quic(quic::Quic),
    Kcp(kcp::Kcp),
}

impl Transport {
    pub fn new(
        set: &StreamSettings,
        server: Option<Address>,
        dns: std::sync::Arc<crate::route::DnsResolver>,
    ) -> Result<Self> {
        match set.network {
            Network::Tcp => Ok(Transport::Raw(raw::Raw::new(set, dns))),
            Network::Grpc => Ok(Transport::Grpc(grpc::Grpc::new(set, server, dns)?)),
            Network::Ws => Ok(Transport::WebSocket(websocket::WebSocket::new(set, dns)?)),
            Network::Xhttp => Ok(Transport::Xhttp(xhttp::Xhttp::new(set, server, dns)?)),
            Network::Quic => Ok(Transport::Quic(quic::Quic::new(set, server, dns)?)),
            Network::Kcp => Ok(Transport::Kcp(kcp::Kcp::new(set, server, dns)?)),
        }
    }

    /// Get DNS resolver reference
    pub fn dns(&self) -> &std::sync::Arc<crate::route::DnsResolver> {
        match self {
            Transport::Grpc(grpc) => grpc.dns(),
            Transport::WebSocket(ws) => ws.dns(),
            Transport::Raw(raw) => raw.dns(),
            Transport::Xhttp(xhttp) => xhttp.dns(),
            Transport::Quic(quic) => quic.dns(),
            Transport::Kcp(kcp) => kcp.dns(),
        }
    }

    pub async fn listen(&self, addr: &Address) -> Result<BoxStream<(TrStream, Address), std::io::Error>> {
        match self {
            Transport::Raw(raw) => raw.listen(addr).await,
            Transport::WebSocket(ws) => ws.listen(addr).await,
            Transport::Grpc(grpc) => grpc.listen(addr).await,
            Transport::Xhttp(xhttp) => xhttp.listen(addr).await,
            Transport::Quic(quic) => quic.listen(addr).await,
            Transport::Kcp(kcp) => kcp.listen(addr).await,
        }
    }

    pub async fn connect(&self, dest: &Address, proto: Protocol, pre_data: Option<Bytes>) -> Result<TrStream> {
        if let Transport::WebSocket(ws) = self {
            return ws.connect(dest, pre_data).await;
        }

        let mut stream = match self {
            Transport::Raw(raw) => raw.connect(dest, proto).await,
            Transport::Grpc(grpc) => grpc.connect(dest, proto).await,
            Transport::Xhttp(xhttp) => xhttp.connect(dest, proto).await,
            Transport::Quic(quic) => quic.connect(dest, proto).await,
            Transport::Kcp(kcp) => kcp.connect(dest, proto).await,
            Transport::WebSocket(_) => unreachable!(),
        }?;

        if let Some(pre_data) = pre_data {
            stream.write_all(&pre_data).await?;
            stream.flush().await?;
        }

        Ok(stream)
    }
}

/// Listen backlog used by all TCP inbound listeners.  tokio's
/// `TcpListener::bind` hard-codes 128 via mio; a larger backlog lets the
/// kernel queue more pending connections under burst load.
pub const DEFAULT_LISTEN_BACKLOG: u32 = 1024;

/// Binds a TCP listener with `SO_REUSEADDR` and [`DEFAULT_LISTEN_BACKLOG`]
/// instead of tokio's hard-coded backlog of 128.
pub fn bind_tcp_listener(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(DEFAULT_LISTEN_BACKLOG)
}
