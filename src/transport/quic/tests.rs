use super::*;
use futures::StreamExt;

fn settings(insecure: bool) -> StreamSettings {
    crate::common::tls::install_crypto_provider();
    serde_json::from_value(serde_json::json!({
        "network": "quic", "security": "tls",
        "tlsSettings": { "serverName": "localhost", "allowInsecure": insecure }
    }))
    .unwrap()
}

fn transport(insecure: bool) -> Quic {
    Quic::new(&settings(insecure), None, Arc::new(crate::route::DnsResolver)).unwrap()
}

type AcceptedStreams = mpsc::Receiver<Result<(TrStream, Address)>>;

fn listen(server: &Quic) -> (Address, AcceptedStreams, JoinSet<()>) {
    let endpoint = server.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = Address::Inet(endpoint.local_addr().unwrap());
    let mut incoming = Quic::incoming(endpoint);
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
    assert!(Quic::new(&StreamSettings::default(), None, dns.clone()).is_err());
    for value in [
        serde_json::json!({"network":"quic", "security":"tls"}),
        serde_json::json!({"network":"quic", "security":"tls", "tlsSettings":{"alpn":["h3"]}}),
    ] {
        let set = serde_json::from_value(value).unwrap();
        assert!(Transport::new(&set, None, dns.clone()).is_err());
    }
    let set: StreamSettings = serde_yaml::from_str("network: quic\nsecurity: tls\ntlsSettings: {}\n").unwrap();
    assert_eq!(set.network_name(), "quic");
    assert_eq!(serde_json::to_value(&set).unwrap()["network"], "quic");
}

#[tokio::test]
async fn multiplexes_server_first_streams_and_preserves_half_close() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let server = transport(true);
        let (addr, mut incoming, _tasks) = listen(&server);
        let client = transport(true);
        let (first, second) = tokio::join!(client.connect(&addr, Protocol::Tcp), client.connect(&addr, Protocol::Tcp));
        let mut first = first.unwrap();
        let mut second = second.unwrap();
        let (mut a, _) = incoming.recv().await.unwrap().unwrap();
        let (mut b, _) = incoming.recv().await.unwrap().unwrap();
        let (TrStream::Quic(aq), TrStream::Quic(bq)) = (&a, &b) else {
            panic!("expected QUIC streams")
        };
        assert_eq!(aq._connection.stable_id(), bq._connection.stable_id());
        // The transport preface allows the server to speak before application data.
        a.write_all(b"hello").await.unwrap();
        b.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        first.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        second.read_exact(&mut buf).await.unwrap();
        first.shutdown().await.unwrap();
        second.shutdown().await.unwrap();
        assert_eq!(a.read(&mut buf).await.unwrap(), 0);
        assert_eq!(b.read(&mut buf).await.unwrap(), 0);
        a.write_all(b"after").await.unwrap();
        b.write_all(b"after").await.unwrap();
        first.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after");
        drop(first);
        second.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after");
        // Existing streams keep their endpoint alive even after the transport is dropped.
        drop(client);
        b.shutdown().await.unwrap();
        a.shutdown().await.unwrap();
        assert_eq!(second.read(&mut buf).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn large_transfer_pre_data_and_stream_cancellation() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let server = transport(true);
        let (addr, mut incoming, _tasks) = listen(&server);
        let client = Transport::new(&settings(true), Some(addr.clone()), Arc::new(crate::route::DnsResolver)).unwrap();
        let cancelled = client.connect(&addr, Protocol::Tcp, None).await.unwrap();
        let (accepted, _) = incoming.recv().await.unwrap().unwrap();
        drop(cancelled);
        drop(accepted);
        let mut stream = client
            .connect(&addr, Protocol::Tcp, Some(Bytes::from_static(b"prefix")))
            .await
            .unwrap();
        let (mut accepted, _) = incoming.recv().await.unwrap().unwrap();
        let mut prefix = [0; 6];
        accepted.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"prefix");
        let payload = vec![0x5a; 2 * 1024 * 1024];
        let (sent, received) = tokio::join!(
            async {
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                reply
            },
            async {
                let mut received = Vec::new();
                accepted.read_to_end(&mut received).await.unwrap();
                accepted.write_all(&received).await.unwrap();
                accepted.shutdown().await.unwrap();
                received
            }
        );
        assert_eq!(sent, payload);
        assert_eq!(received, payload);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reconnects_after_connection_close() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let server = transport(true);
        let (addr, mut incoming, _tasks) = listen(&server);
        let client = transport(true);
        let first = client.connect(&addr, Protocol::Tcp).await.unwrap();
        let (accepted, _) = incoming.recv().await.unwrap().unwrap();
        let TrStream::Quic(first) = first else {
            panic!("expected QUIC")
        };
        let old_id = first._connection.stable_id();
        let TrStream::Quic(accepted) = accepted else {
            panic!("expected QUIC")
        };
        accepted._connection.close(0u32.into(), b"test");
        first._connection.closed().await;
        let mut second = client.connect(&addr, Protocol::Tcp).await.unwrap();
        let (mut accepted, _) = incoming.recv().await.unwrap().unwrap();
        let TrStream::Quic(ref q) = second else {
            panic!("expected QUIC")
        };
        assert_ne!(old_id, q._connection.stable_id());
        accepted.write_all(b"ok").await.unwrap();
        let mut buf = [0; 2];
        second.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn domain_connection_rejects_bad_preface_without_poisoning_connection() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let server = transport(true);
        let (addr, mut incoming, _tasks) = listen(&server);
        let Address::Inet(addr) = addr else { unreachable!() };
        let client = transport(true);
        let domain = Address::Domain("localhost".into(), addr.port());
        let first = client.connect(&domain, Protocol::Tcp).await.unwrap();
        let _accepted = incoming.recv().await.unwrap().unwrap();
        let connection = client.client.lock().await.as_ref().unwrap().connection.clone();
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&[1]).await.unwrap();
        assert_eq!(incoming.recv().await.unwrap().err().unwrap().kind(), io::ErrorKind::InvalidData);
        let _second = client.connect(&domain, Protocol::Tcp).await.unwrap();
        assert!(incoming.recv().await.unwrap().is_ok());
        drop(first);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_untrusted_certificate_and_unsupported_addresses() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let server = transport(true);
        let (addr, mut incoming, _tasks) = listen(&server);
        let client = transport(false);
        let (connected, _) = tokio::join!(client.connect(&addr, Protocol::Tcp), incoming.recv());
        assert!(connected.is_err());
        assert!(client.connect(&addr, Protocol::Udp).await.is_err());
        let unix = Address::Unix("/tmp/not-a-quic-socket".into());
        assert!(client.connect(&unix, Protocol::Tcp).await.is_err());
        assert!(server.listen(&unix).await.is_err());
    })
    .await
    .unwrap();
}
