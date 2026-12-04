use super::*;
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn transport() -> Kcp {
    Kcp::new(
        &serde_json::from_value(serde_json::json!({"network":"kcp", "kcpSettings":{"tti":10}})).unwrap(),
        None,
        Arc::new(crate::route::DnsResolver),
    )
    .unwrap()
}

type AcceptedStreams = mpsc::Receiver<Result<(TrStream, Address)>>;

fn listen(server: &Kcp) -> (Address, AcceptedStreams, JoinSet<()>) {
    let socket = Arc::new(UdpSocket::from_std(server.opt.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap()).unwrap());
    let addr = Address::Inet(socket.local_addr().unwrap());
    let mut incoming = server.incoming(socket);
    let (tx, rx) = mpsc::channel(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(item) = incoming.next().await {
            if tx.send(item).await.is_err() {
                break;
            }
        }
    });
    (addr, rx, tasks)
}

#[test]
fn validates_configuration() {
    let dns = Arc::new(crate::route::DnsResolver);
    for value in [
        serde_json::json!({"network":"kcp", "security":"tls"}),
        serde_json::json!({"network":"kcp", "kcpSettings":{"seed":""}}),
        serde_json::json!({"network":"kcp", "kcpSettings":{"mtu":575}}),
        serde_json::json!({"network":"kcp", "kcpSettings":{"tti":101}}),
    ] {
        let set = serde_json::from_value(value).unwrap();
        assert!(Transport::new(&set, None, dns.clone()).is_err());
    }
    for config in [r#"{"header":{"type":"srtp"}}"#, r#"{"uplinkCapacity":5}"#] {
        assert!(serde_json::from_str::<KcpSettings>(config).is_err());
    }
    let set: StreamSettings = serde_yaml::from_str("network: kcp\nkcpSettings:\n  header:\n    type: none\n").unwrap();
    assert_eq!(set.network_name(), "kcp");
    assert_eq!(serde_json::to_value(set).unwrap()["network"], "kcp");
}

#[tokio::test]
async fn concurrent_large_bidirectional_streams_and_cleanup() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server = transport();
        let (addr, mut incoming, mut tasks) = listen(&server);
        let client = transport();
        let mut a = client.connect(&addr, Protocol::Tcp).await.unwrap();
        let mut b = client.connect(&addr, Protocol::Tcp).await.unwrap();
        let (mut sa, _) = incoming.recv().await.unwrap().unwrap();
        let (mut sb, _) = incoming.recv().await.unwrap().unwrap();
        let payload = vec![42; 262281];
        let echo = |mut stream: TrStream| async move {
            let mut data = vec![0; 262281];
            stream.read_exact(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
            stream.flush().await.unwrap();
            data
        };
        // Send server-first data before starting two large independent sessions.
        sa.write_all(b"hello").await.unwrap();
        sb.write_all(b"hello").await.unwrap();
        a.read_exact(&mut [0; 5]).await.unwrap();
        b.read_exact(&mut [0; 5]).await.unwrap();
        let exchange = |mut stream: TrStream| {
            let payload = payload.clone();
            async move {
                stream.write_all(&payload).await.unwrap();
                let mut received = vec![0; payload.len()];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, payload);
                stream
            }
        };
        let (_, _, a, b) = tokio::join!(echo(sa), echo(sb), exchange(a), exchange(b));
        drop(a);
        drop(b);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_udp_unix_and_listener_drop_closes_stream() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = transport();
        assert!(server
            .connect(&Address::Inet("127.0.0.1:9".parse().unwrap()), Protocol::Udp)
            .await
            .is_err());
        assert!(server
            .connect(&Address::Unix("/tmp/no-kcp".into()), Protocol::Tcp)
            .await
            .is_err());
        let (addr, mut incoming, mut tasks) = listen(&server);
        let client = transport();
        let _client = client.connect(&addr, Protocol::Tcp).await.unwrap();
        let (mut accepted, _) = incoming.recv().await.unwrap().unwrap();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        assert_eq!(accepted.read(&mut [0; 1]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loss_reordering_duplicates_and_pre_data() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server = transport();
        let (Address::Inet(addr), mut incoming, mut tasks) = listen(&server) else {
            panic!("IP listener")
        };
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = Address::Inet(proxy.local_addr().unwrap());
        tasks.spawn(async move {
            let mut client = None;
            let mut count = 0;
            let mut held = None;
            let mut packet = [0; 2048];
            loop {
                let (n, from) = proxy.recv_from(&mut packet).await.unwrap();
                let dest = if from == addr {
                    client.unwrap()
                } else {
                    client = Some(from);
                    addr
                };
                count += 1;
                if count % 7 == 0 {
                    continue;
                }
                if count % 5 == 0 && held.is_none() {
                    held = Some((packet[..n].to_vec(), dest));
                    continue;
                }
                proxy.send_to(&packet[..n], dest).await.unwrap();
                if count % 3 == 0 {
                    proxy.send_to(&packet[..n], dest).await.unwrap();
                }
                if let Some((bytes, peer)) = held.take() {
                    proxy.send_to(&bytes, peer).await.unwrap();
                }
            }
        });
        let set = serde_json::from_value(serde_json::json!({"network":"kcp", "kcpSettings":{"tti":10}})).unwrap();
        let client = Transport::new(&set, None, Arc::new(crate::route::DnsResolver)).unwrap();
        let mut stream = client
            .connect(&proxy_addr, Protocol::Tcp, Some(Bytes::from_static(b"preface")))
            .await
            .unwrap();
        let (mut accepted, _) = incoming.recv().await.unwrap().unwrap();
        let payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        let echo = async {
            let mut pre = [0; 7];
            accepted.read_exact(&mut pre).await.unwrap();
            assert_eq!(&pre, b"preface");
            let mut data = vec![0; payload.len()];
            accepted.read_exact(&mut data).await.unwrap();
            assert_eq!(data, payload);
            accepted.write_all(&data).await.unwrap();
            // Keep stream alive until client confirms all echo bytes arrived.
            assert_eq!(accepted.read_u8().await.unwrap(), 42);
            accepted.shutdown().await.unwrap();
        };
        let exchange = async {
            stream.write_all(&payload).await.unwrap();
            let mut data = vec![0; payload.len()];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(data, payload);
            stream.write_all(&[42]).await.unwrap();
            // Allow the peer to receive the confirmation before dropping the stream.
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        };
        tokio::join!(echo, exchange);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn peer_close_terminates_and_releases_application_io() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut application, io) = tokio::io::duplex(64);
        let (tx, rx) = mpsc::channel(4);
        let task = tokio::spawn(session::run(
            io,
            socket,
            peer.local_addr().unwrap(),
            1,
            KcpSettings::default(),
            rx,
        ));
        tx.send(vec![wire::Segment::Command {
            conv: 1,
            option: wire::CLOSE,
            command: wire::PING,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 100,
        }])
        .await
        .unwrap();
        let mut packet = [0; 2048];
        loop {
            let n = peer.recv(&mut packet).await.unwrap();
            if wire::decode(&packet[..n]).unwrap().iter().any(|s| {
                matches!(
                    s,
                    wire::Segment::Command {
                        command: wire::TERMINATE,
                        ..
                    }
                )
            }) {
                break;
            }
        }
        tx.send(vec![wire::Segment::Command {
            conv: 1,
            option: 0,
            command: wire::TERMINATE,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 100,
        }])
        .await
        .unwrap();
        task.await.unwrap();
        assert_eq!(application.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(application.write_all(b"closed").await.is_err());
    })
    .await
    .unwrap();
}
