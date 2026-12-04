//! Xray-core mKCP byte streams, header=none and no seed (not standard ikcp).
use super::*;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::DuplexStream, sync::mpsc, task::JoinSet};

mod session;
mod wire;

const MAX_SESSIONS: usize = 128;
const WINDOW: u32 = 64;
const BUFFER: usize = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct KcpSettings {
    mtu: usize,
    tti: u64,
    header: Header,
    seed: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Header {
    #[serde(rename = "type")]
    kind: HeaderType,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
enum HeaderType {
    #[default]
    #[serde(rename = "none")]
    None,
}

impl Default for KcpSettings {
    fn default() -> Self {
        Self {
            mtu: 1350,
            tti: 50,
            header: Header::default(),
            seed: None,
        }
    }
}

pub struct Kcp {
    settings: KcpSettings,
    opt: sockopt::SocketOpt,
    server: Option<Address>,
    dns: Arc<crate::route::DnsResolver>,
}

impl Kcp {
    pub fn new(set: &StreamSettings, server: Option<Address>, dns: Arc<crate::route::DnsResolver>) -> Result<Self> {
        let settings = set.kcp_settings.clone().unwrap_or_default();
        if set.security != Security::None
            || settings.seed.is_some()
            || !(576..=1460).contains(&settings.mtu)
            || !(10..=100).contains(&settings.tti)
            || matches!(server, Some(Address::Unix(_)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mKCP requires security=none, no seed, mtu=576..1460, tti=10..100, and IP/domain addresses",
            ));
        }
        Ok(Self {
            settings,
            opt: set.sockopt.clone(),
            server,
            dns,
        })
    }

    pub fn dns(&self) -> &Arc<crate::route::DnsResolver> {
        &self.dns
    }

    pub async fn connect(&self, dest: &Address, proto: Protocol) -> Result<TrStream> {
        if proto != Protocol::Tcp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "mKCP supports byte streams only"));
        }
        let dest = self.server.as_ref().unwrap_or(dest);
        let addresses = match dest {
            Address::Inet(addr) => vec![*addr],
            Address::Domain(name, port) => tokio::time::timeout(Duration::from_secs(10), self.dns.resolve(name))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mKCP DNS timeout"))??
                .into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect(),
            Address::Unix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mKCP does not support Unix sockets",
                ))
            }
        };
        let mut error = io::Error::new(io::ErrorKind::NotFound, "No mKCP addresses resolved");
        for peer in addresses {
            let bind = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let socket = Arc::new(UdpSocket::from_std(self.opt.bind_udp(bind.parse().unwrap())?)?);
            if let Err(e) = socket.connect(peer).await {
                error = e;
                continue;
            }
            let conv = rand::random::<u16>();
            let (stream, io) = tokio::io::duplex(BUFFER);
            let settings = self.settings.clone();
            tokio::spawn(async move {
                let (tx, rx) = mpsc::channel(128);
                let receive = async {
                    let mut packet = [0; 2048];
                    loop {
                        let n = match socket.recv(&mut packet).await {
                            Ok(n) => n,
                            Err(e) => break Err::<(), io::Error>(e),
                        };
                        if let Some(segments) = wire::decode(&packet[..n]) {
                            if segments.iter().all(|s| s.conv() == conv) {
                                let _ = tx.try_send(segments);
                            }
                        }
                    }
                };
                tokio::select! {
                    _ = receive => {},
                    _ = session::run(io, socket.clone(), peer, conv, settings, rx) => {},
                }
            });
            return Ok(TrStream::Kcp(Box::new(stream)));
        }
        Err(error)
    }

    pub async fn listen(&self, addr: &Address) -> Result<BoxStream<(TrStream, Address), io::Error>> {
        let Address::Inet(addr) = addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mKCP listen requires an IP address",
            ));
        };
        let socket = Arc::new(UdpSocket::from_std(self.opt.bind_udp(*addr)?)?);
        Ok(self.incoming(socket))
    }

    fn incoming(&self, socket: Arc<UdpSocket>) -> BoxStream<(TrStream, Address), io::Error> {
        let settings = self.settings.clone();
        Box::pin(async_stream::stream! {
            let mut sessions = std::collections::HashMap::<(SocketAddr, u16), mpsc::Sender<Vec<wire::Segment>>>::new();
            let mut tasks = JoinSet::new();
            let mut packet = [0; 2048];
            loop {
                tokio::select! {
                    received = socket.recv_from(&mut packet) => {
                        let (n, peer) = match received { Ok(p) => p, Err(e) => { yield Err(e); break; } };
                        let Some(segments) = wire::decode(&packet[..n]) else { continue };
                        let Some(first) = segments.first() else { continue };
                        let conv = first.conv();
                        if !segments.iter().all(|s| s.conv() == conv) { continue; }
                        let key = (peer, conv);
                        if let Some(tx) = sessions.get(&key) { let _ = tx.try_send(segments); continue; }
                        if sessions.len() >= MAX_SESSIONS || tasks.len() >= MAX_SESSIONS
                            || matches!(first, wire::Segment::Command { command: wire::TERMINATE, .. }) { continue; }
                        let (tx, rx) = mpsc::channel(128);
                        let _ = tx.try_send(segments);
                        let (stream, io) = tokio::io::duplex(BUFFER);
                        let socket = socket.clone();
                        let settings = settings.clone();
                        tasks.spawn(async move { session::run(io, socket, peer, conv, settings, rx).await; key });
                        sessions.insert(key, tx);
                        yield Ok((TrStream::Kcp(Box::new(stream)), Address::Inet(peer)));
                    }
                    Some(ended) = tasks.join_next(), if !tasks.is_empty() => {
                        if let Ok(key) = ended { sessions.remove(&key); }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests;
