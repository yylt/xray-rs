use serde::{Deserialize, Serialize};
use socket2::Socket;
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketOpt {
    #[serde(rename = "recvBufferSize")]
    recv_buffer_size: Option<usize>,

    #[serde(rename = "sendBufferSize")]
    send_buffer_size: Option<usize>,

    #[serde(rename = "tcpNoDelay")]
    tcp_nodelay: Option<bool>,

    #[serde(rename = "tcpCongestion")]
    tcp_congestion: Option<String>,
}

impl Default for SocketOpt {
    fn default() -> Self {
        SocketOpt {
            recv_buffer_size: Some(98304), // 96k
            send_buffer_size: Some(81920), // 80k
            tcp_nodelay: Some(true),
            tcp_congestion: None,
        }
    }
}

impl SocketOpt {
    pub fn bind_udp(&self, addr: std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        let socket = Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if let Some(size) = self.recv_buffer_size {
            socket.set_recv_buffer_size(size)?;
        }
        if let Some(size) = self.send_buffer_size {
            socket.set_send_buffer_size(size)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        Ok(socket.into())
    }

    pub fn apply_tcpstream(&self, stream: TcpStream) -> std::io::Result<TcpStream> {
        let socket: Socket = stream.into_std()?.into();

        if let Some(nodelay) = self.tcp_nodelay {
            socket.set_tcp_nodelay(nodelay)?;
        }
        if let Some(size) = self.recv_buffer_size {
            socket.set_recv_buffer_size(size)?;
        }
        if let Some(size) = self.send_buffer_size {
            socket.set_send_buffer_size(size)?;
        }

        #[cfg(target_os = "linux")]
        if let Some(congestion) = &self.tcp_congestion {
            socket.set_tcp_congestion(congestion.as_bytes())?;
        }

        let std_stream: std::net::TcpStream = socket.into();
        TcpStream::from_std(std_stream)
    }

    #[cfg(unix)]
    pub fn apply_unixstream(&self, stream: UnixStream) -> std::io::Result<UnixStream> {
        let socket: Socket = stream.into_std()?.into();

        if let Some(size) = self.recv_buffer_size {
            socket.set_recv_buffer_size(size)?;
        }
        if let Some(size) = self.send_buffer_size {
            socket.set_send_buffer_size(size)?;
        }

        let std_stream: std::os::unix::net::UnixStream = socket.into();
        UnixStream::from_std(std_stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_bind_applies_buffers_and_nonblocking_without_tcp_options() {
        let options = SocketOpt {
            recv_buffer_size: Some(32 * 1024),
            send_buffer_size: Some(32 * 1024),
            tcp_nodelay: Some(true),
            tcp_congestion: Some("not-a-congestion-control".into()),
        };
        let socket = options.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(socket.local_addr().unwrap().port() > 0);
        let sockref = socket2::SockRef::from(&socket);
        assert!(sockref.recv_buffer_size().unwrap() >= 32 * 1024);
        assert!(sockref.send_buffer_size().unwrap() >= 32 * 1024);
        assert_eq!(
            socket.recv_from(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(options.bind_udp(socket.local_addr().unwrap()).is_err());
    }
}
