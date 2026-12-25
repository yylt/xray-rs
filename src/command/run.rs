use clap;
use std::{collections::HashMap, fs, io, sync::Arc};

use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt;

use crate::{
    app::{self, ConnectionSink},
    build_info,
    common::{forward::StreamForwarder, rslog, stats},
    proxy::{self},
    route::{DnsResolver, Router, RoutingSettings, SharedRouter},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ThreadMode {
    Single,
    Multi,
}

#[derive(Debug, clap::Args)]
pub struct Run {
    #[arg(short, long, value_name = "config filepath", default_value = "config.yaml")]
    config: String,

    /// 运行时线程模型，single 为单线程，multi 为多线程，默认 single
    #[arg(long, value_name = "single|multi", default_value = "single")]
    thread: ThreadMode,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(rename = "outbounds")]
    outbounds: Option<Vec<app::OutboundSettings>>,

    #[serde(rename = "inbounds")]
    inbounds: Option<Vec<app::InboundSettings>>,

    #[serde(rename = "routing")]
    routing: Option<RoutingSettings>,

    #[serde(rename = "log")]
    log: Option<rslog::LogSettings>,
}

impl Run {
    pub fn run(&self) -> io::Result<()> {
        let f = fs::File::open(&self.config)?;
        let config: Config = match &self.config {
            s if s.ends_with(".json") => serde_json::from_reader(f)?,
            s if s.ends_with(".yaml") || s.ends_with(".yml") => {
                serde_yaml::from_reader(f).map_err(|e| io::Error::other(e.to_string()))?
            }
            _ => return Err(io::Error::other("unsupported config format")),
        };

        let log_settings = config.log.clone().unwrap_or_default();
        let guard = rslog::init(&log_settings)?;
        build_info::log_startup_info(env!("CARGO_PKG_NAME"));

        let rt = match self.thread {
            ThreadMode::Single => tokio::runtime::Builder::new_current_thread().enable_all().build()?,
            ThreadMode::Multi => tokio::runtime::Builder::new_multi_thread().enable_all().build()?,
        };

        // `systemctl reload` → SIGHUP → 重开日志文件（logrotate 轮转后必需）
        rt.spawn(rslog::reload_on_sighup(guard));

        rt.block_on(run_proxy(config, self.config.clone()))
    }
}

/// 构建并启动代理服务的主入口函数
async fn run_proxy(config: Config, config_path: String) -> io::Result<()> {
    log::info!("Starting xray-rs proxy");

    let Config {
        outbounds,
        inbounds,
        routing,
        ..
    } = config;

    // Phase 1: 初始化 DNS resolver
    log::info!("Using system DNS resolver");
    let dns = Arc::new(DnsResolver);

    // Phase 2: 初始化 stats collector
    let stats = stats::create_shared_stats();

    // Register every business inbound before any API daemon can start.
    if let Some(inbounds) = &inbounds {
        let mut collector = stats.write().await;
        register_inbound_metadata(&mut collector, inbounds);
    }

    // Phase 3: 构建 outbound sinks
    if let Some(settings) = &routing {
        settings.validate_outbounds(outbounds.as_deref().unwrap_or_default())?;
    }
    let (sinks, _outbound_tags, mut handles, first_tag) =
        build_outbound_sinks(outbounds, dns.clone(), stats.clone()).await?;

    // Phase 4: 构建 router
    let mut router = match routing {
        Some(settings) => settings.build_router(dns.clone())?,
        None => Router::new(),
    };
    if let Some(tag) = first_tag {
        router.set_default(tag).await;
    }
    router.start_checks(&sinks);
    let router = Arc::new(tokio::sync::RwLock::new(Arc::new(router)));

    let initial_token = if inbounds.as_ref().is_some_and(|items| {
        items
            .iter()
            .any(|item| matches!(item.settings.as_ref(), Some(proxy::InboundSettings::Api(_))))
    }) {
        inbounds
            .as_ref()
            .and_then(|items| {
                items.iter().find_map(|item| match item.settings.as_ref() {
                    Some(proxy::InboundSettings::Api(settings)) => settings.token.clone(),
                    _ => None,
                })
            })
            .filter(|token| !token.is_empty())
    } else {
        None
    };
    let (restart_tx, mut restart_rx) = tokio::sync::watch::channel(false);
    // `restart_tx` 保持存活到进程结束：没有 api inbound 时 management 会被丢弃，
    // 若通道提前关闭，下面的 changed() 会立刻返回 Err 导致启动后立即退出。
    let management =
        proxy::api::ManagementState::new(config_path.into(), initial_token, restart_tx.clone(), dns.clone());

    // Phase 5: 构建并启动 inbounds
    if let Some(inbounds) = inbounds {
        start_inbounds(inbounds, sinks, router, stats, dns, management, &mut handles).await?;
    }

    // Dropping Run's runtime cancels listener/connection tasks; their last relay
    // references then release all unpinned BPF objects, including on SIGTERM.
    tokio::select! {
        _ = wait_for_completion(handles) => {}
        signal = shutdown_signal() => {
            signal?;
            log::info!("Stopping proxy and unloading BPF relay");
        }
        changed = restart_rx.changed() => {
            changed.map_err(io::Error::other)?;
            log::info!("Management restart requested; exiting for supervisor restart");
        }
    }
    Ok(())
}

fn traffic_metadata(
    direction: &str,
    tag: &str,
    proxy: &str,
    stream: Option<&crate::transport::StreamSettings>,
    supported: bool,
) -> stats::TrafficSnapshot {
    stats::TrafficSnapshot {
        direction: direction.into(),
        tag: tag.into(),
        proxy: proxy.into(),
        transport: stream.map_or("tcp", |s| s.network_name()).into(),
        security: stream.map_or("none", |s| s.security_name()).into(),
        supported,
        uplink: 0,
        downlink: 0,
    }
}

fn register_inbound_metadata(collector: &mut stats::StatsCollector, inbounds: &[app::InboundSettings]) {
    for inbound in inbounds {
        let (protocol, supported) = match inbound.settings.as_ref() {
            None | Some(proxy::InboundSettings::Api(_)) => continue,
            Some(proxy::InboundSettings::Http(_)) => ("http", true),
            Some(proxy::InboundSettings::Socks(_)) => ("socks", true),
            Some(proxy::InboundSettings::Trojan(_)) => ("trojan", true),
            Some(proxy::InboundSettings::Vless(_)) => ("vless", true),
            Some(proxy::InboundSettings::Reverse(_)) => ("reverse", false),
            #[cfg(feature = "tun")]
            Some(proxy::InboundSettings::Tun(_)) => ("tun", true),
        };
        collector.register_metadata(traffic_metadata(
            "inbound",
            inbound.tag.as_deref().unwrap_or("in"),
            protocol,
            inbound.stream_settings.as_ref(),
            supported,
        ));
    }
}

/// Phase 3: 构建 outbound sinks
/// 返回: (sinks, outbound_tags, daemon_handles, first_tag)
async fn build_outbound_sinks(
    outbounds: Option<Vec<app::OutboundSettings>>,
    dns: Arc<DnsResolver>,
    stats: stats::SharedStats,
) -> io::Result<(
    Arc<HashMap<String, Arc<ConnectionSink>>>,
    Vec<String>,
    Vec<tokio::task::JoinHandle<()>>,
    Option<String>,
)> {
    let mut sinks_builder: HashMap<String, Arc<ConnectionSink>> = HashMap::new();
    let mut handles = vec![];
    let mut first_tag = None;
    let mut proxy_counter = 0;
    let mut outbound_tags: Vec<String> = Vec::new();

    if let Some(outbounds) = outbounds {
        log::info!("Building {} outbound(s)", outbounds.len());
        for ob_set in outbounds {
            let tag = ob_set.resolved_tag(&mut proxy_counter);

            log::info!("[{}] Building outbound sink", tag);
            if first_tag.is_none() {
                first_tag = Some(tag.clone());
            }

            let (protocol, supported) = match ob_set.settings.as_ref() {
                None | Some(proxy::OutboundSettings::Freedom(_)) => ("freedom", true),
                Some(proxy::OutboundSettings::Black) => ("blackhole", true),
                Some(proxy::OutboundSettings::Socks(_)) => ("socks", true),
                Some(proxy::OutboundSettings::Trojan(_)) => ("trojan", true),
                Some(proxy::OutboundSettings::Vless(_)) => ("vless", true),
                Some(proxy::OutboundSettings::Reverse(_)) => ("reverse", false),
            };
            outbound_tags.push(tag.clone());
            stats.write().await.register_metadata(traffic_metadata(
                "outbound",
                &tag,
                protocol,
                ob_set.stream_settings.as_ref(),
                supported,
            ));

            let sink = ob_set.build_sink(dns.clone())?;

            if sink.is_daemon() {
                log::info!("[{}] Starting daemon outbound", tag);
                let handle = tokio::spawn(async move {
                    if let ConnectionSink::Daemon(ds) = sink {
                        if let Err(e) = ds.run().await {
                            log::error!("[{}] daemon sink exited: {}", tag, e);
                        }
                    }
                });
                handles.push(handle);
            } else {
                sinks_builder.insert(tag, Arc::new(sink));
            }
        }
    }

    let sinks: Arc<HashMap<String, Arc<ConnectionSink>>> = Arc::new(sinks_builder);
    Ok((sinks, outbound_tags, handles, first_tag))
}

/// Phase 5: 启动 inbound 服务
async fn start_inbounds(
    inbounds: Vec<app::InboundSettings>,
    sinks: Arc<HashMap<String, Arc<ConnectionSink>>>,
    router: SharedRouter,
    stats: stats::SharedStats,
    dns: Arc<DnsResolver>,
    management: proxy::api::ManagementState,
    handles: &mut Vec<tokio::task::JoinHandle<()>>,
) -> io::Result<()> {
    log::info!("Starting {} inbounds", inbounds.len());

    for ib_set in inbounds {
        let tag = ib_set.tag.clone().unwrap_or_else(|| "in".into());
        let is_api = matches!(ib_set.settings.as_ref(), Some(proxy::InboundSettings::Api(_)));

        let source = if is_api {
            ib_set.build_source_with_deps(
                dns.clone(),
                Some(stats.clone()),
                Some(router.clone()),
                Some(sinks.clone()),
                Some(management.clone()),
            )?
        } else {
            ib_set.build_source(dns.clone(), Some(sinks.clone()))?
        };

        if source.is_daemon() {
            log::debug!("[{}] Starting daemon inbound", tag);
            let handle = tokio::spawn(async move {
                if let Err(e) = source.run_daemon().await {
                    log::error!("[{}] daemon source exited: {}", tag, e);
                }
            });
            handles.push(handle);
        } else {
            let sinks = sinks.clone();
            let router = router.clone();
            let stats = stats.clone();
            let forwarder = Arc::new(StreamForwarder::new());

            let handle = tokio::spawn(async move {
                let mut stream = source.run_listen().await.unwrap();
                while let Some(result) = stream.next().await {
                    match result {
                        Err(e) => log::error!("listener error: {}", e),
                        Ok(proxy_stream) => {
                            let sinks = sinks.clone();
                            let router = router.clone();
                            let stats = stats.clone();
                            let forwarder = forwarder.clone();
                            tokio::spawn(handle_proxy_stream(proxy_stream, sinks, router, stats, forwarder));
                        }
                    }
                }
            });
            handles.push(handle);
        }
    }

    Ok(())
}

/// 处理单个代理连接流
async fn handle_proxy_stream(
    mut proxy_stream: crate::proxy::ProxyStream,
    sinks: Arc<HashMap<String, Arc<ConnectionSink>>>,
    router: SharedRouter,
    stats: stats::SharedStats,
    forwarder: Arc<StreamForwarder>,
) {
    // Keep routing and group selection on the same snapshot, without locking across DNS.
    let snapshot = router.read().await.clone();
    let routing_result = snapshot.route(&proxy_stream).await;

    if let Some(target) = routing_result {
        let group = snapshot.groups.get(&target).cloned();
        drop(snapshot);
        let dst = proxy_stream.metadata.dst.clone();
        let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no usable outbound");

        let mut tried = Vec::new();
        loop {
            let lease = group.as_ref().and_then(|g| g.select(&tried));
            let tag = match &lease {
                Some(lease) => lease.tag(),
                None if group.is_some() => break,
                None => target.as_str(),
            };
            log::info!(
                "{} to {} [{} -> {}]",
                proxy_stream.metadata.src,
                dst,
                proxy_stream.metadata.inbound_tag,
                tag
            );
            if let Some(sink) = sinks.get(tag) {
                match sink.as_ref() {
                    app::ConnectionSink::Proxy(proxy_sink) => {
                        match proxy_sink
                            .try_connect(&dst, proxy_stream.metadata.protocol.clone())
                            .await
                        {
                            Ok(connected) => {
                                if let Some(lease) = &lease {
                                    lease.success();
                                }
                                if let Err(error) = proxy_stream.confirm_connected().await {
                                    log::warn!("CONNECT response to {} failed: {error}", proxy_stream.metadata.src);
                                    return;
                                }
                                let counters = stats.read().await.counters(&proxy_stream.metadata.inbound_tag, tag);
                                if let Err(error) = forwarder
                                    .forward_with_counters(proxy_stream.inner, connected, counters)
                                    .await
                                {
                                    log::warn!("forward to {dst} via {tag} failed: {error}");
                                }
                                return;
                            }
                            Err(error) => {
                                log::warn!("connect to {dst} via {tag} failed: {error}");
                                last_error = error;
                                if let Some(lease) = &lease {
                                    lease.failure();
                                    tried.push(tag.to_owned());
                                    continue;
                                }
                            }
                        }
                    }
                    _ => {
                        let counters = stats.read().await.counters(&proxy_stream.metadata.inbound_tag, tag);
                        if let Err(error) = sink
                            .handle_with_counters(proxy_stream, forwarder.as_ref(), counters)
                            .await
                        {
                            log::warn!("outbound {tag} to {dst} failed: {error}");
                        }
                        return;
                    }
                }
            }
            break;
        }
        if let Err(error) = proxy_stream.reject_connection(&last_error).await {
            log::debug!("failed to send CONNECT rejection: {error}");
        }
    } else {
        log::error!("[Routing] No route found");
        let error = io::Error::new(io::ErrorKind::NotFound, "no route found");
        if let Err(error) = proxy_stream.reject_connection(&error).await {
            log::debug!("failed to send CONNECT rejection: {error}");
        }
    }
}

async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

/// Phase 6: 等待所有任务完成
async fn wait_for_completion(handles: Vec<tokio::task::JoinHandle<()>>) {
    for h in handles {
        let _ = h.await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn removed_dns_configuration_is_rejected() {
        for value in [
            serde_json::json!({"dns": {}}),
            serde_json::json!({"dns": {"hosts": ["example.com:127.0.0.1"], "servers": ["1.1.1.1:53"]}}),
        ] {
            let error = serde_json::from_value::<super::Config>(value).unwrap_err();
            assert!(error.to_string().contains("unknown field `dns`"));
        }
        assert!(serde_json::from_value::<super::Config>(serde_json::json!({})).is_ok());
        assert!(serde_yaml::from_str::<super::Config>("dns: {}\n").is_err());
    }

    use super::*;
    use crate::{
        common::{socks::Socks5Processor, Address, Protocol},
        proxy::ProxyStream,
        transport::TrStream,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{timeout, Duration},
    };

    fn socks_sink(listener: &TcpListener) -> Arc<ConnectionSink> {
        let address = listener.local_addr().unwrap();
        let settings: app::OutboundSettings = serde_json::from_value(serde_json::json!({
            "protocol": "socks",
            "settings": {"address": address.ip().to_string(), "port": address.port()}
        }))
        .unwrap();
        let sink = settings.build_sink(Arc::new(DnsResolver)).unwrap();
        assert!(matches!(sink, ConnectionSink::Proxy(_)));
        Arc::new(sink)
    }

    async fn socks_reply(listener: TcpListener, success: bool) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let processor = Socks5Processor::new(None);
        processor.handshake(&mut stream).await.unwrap();
        let (_, dst) = processor.get_request(&mut stream).await.unwrap();
        let reply = if success {
            crate::common::socks::Reply::Succeeded
        } else {
            crate::common::socks::Reply::ConnectionRefused
        };
        processor.send_reply(&mut stream, reply, &dst).await.unwrap();
        if success {
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.shutdown().await.unwrap();
        }
    }

    async fn pending_connect_response(
        router: Router,
        sinks: HashMap<String, Arc<ConnectionSink>>,
        payload: &[u8],
    ) -> Vec<u8> {
        connect_with_stats(router, sinks, payload, stats::create_shared_stats()).await
    }

    async fn connect_with_stats(
        router: Router,
        sinks: HashMap<String, Arc<ConnectionSink>>,
        payload: &[u8],
        stats: stats::SharedStats,
    ) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (inbound, peer) = listener.accept().await.unwrap();
        let stream = ProxyStream::new(
            Protocol::Tcp,
            Address::Inet(peer),
            Address::Inet("127.0.0.1:443".parse().unwrap()),
            TrStream::Tcp(inbound),
        )
        .with_connect_response();
        client.write_all(payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        let ((), read) = tokio::join!(
            handle_proxy_stream(
                stream,
                Arc::new(sinks),
                Arc::new(tokio::sync::RwLock::new(Arc::new(router))),
                stats,
                Arc::new(StreamForwarder::new()),
            ),
            client.read_to_end(&mut response),
        );
        read.unwrap();
        response
    }

    #[tokio::test]
    async fn group_only_retries_members_and_counts_the_real_outbound() {
        timeout(Duration::from_secs(5), async {
            for (all_open, success) in [(false, true), (false, false), (true, false)] {
                let settings: RoutingSettings = serde_json::from_value(serde_json::json!({
                    "domainStrategy":"AsIs", "rules":[{"ip":["127.0.0.1"],"balancerTag":"auto"}],
                    "balancers":[{"tag":"auto","outboundTags":["a","b"],"loadBalancer":"adaptive",
                        "healthCheck":{"failureThreshold":1}}]
                }))
                .unwrap();
                let router = settings.build_router(Arc::new(DnsResolver)).unwrap();
                router.set_default("outside").await;
                let group = router.groups["auto"].clone();
                let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let outside = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let sinks = HashMap::from([
                    ("a".into(), socks_sink(&a)),
                    ("b".into(), socks_sink(&b)),
                    ("outside".into(), socks_sink(&outside)),
                ]);
                let stats = stats::create_shared_stats();
                let counters = stats.write().await.register_outbound("b");
                if all_open {
                    group.probe("a", None);
                    group.probe("b", None);
                }
                let payload: &[u8] = if success { b"ping" } else { b"" };
                let (response, ()) = tokio::join!(connect_with_stats(router, sinks, payload, stats), async {
                    if !all_open {
                        socks_reply(a, false).await;
                        socks_reply(b, success).await;
                    }
                });
                assert!(group.select(&["b".into()]).is_none());
                if success {
                    assert_eq!(response, b"HTTP/1.1 200 Connection Established\r\n\r\npong");
                    assert_eq!((counters.uplink(), counters.downlink()), (4, 4));
                } else {
                    assert!(group.select(&[]).is_none());
                    assert!(response.starts_with(b"HTTP/1.1 502 Bad Gateway"));
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn adaptive_probe_is_immediate_and_cancelled_with_router() {
        timeout(Duration::from_secs(5), async {
            let config: RoutingSettings = serde_yaml::from_str("domainStrategy: AsIs\nbalancers:\n  - tag: auto\n    outboundTags: [a]\n    loadBalancer: adaptive\n    healthCheck: {url: 'http://example.org/path', timeout: 1m}").unwrap();
            let mut router = config.build_router(Arc::new(DnsResolver)).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            router.start_checks(&HashMap::from([("a".into(), socks_sink(&listener))]));
            let (mut stream, _) = listener.accept().await.unwrap();
            let processor = Socks5Processor::new(None);
            processor.handshake(&mut stream).await.unwrap();
            let (_, dst) = processor.get_request(&mut stream).await.unwrap();
            assert_eq!(dst.to_string(), "example.org:80");
            processor.send_reply(&mut stream, crate::common::socks::Reply::Succeeded, &dst).await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(stream.read_u8().await.unwrap());
            }
            assert!(req.starts_with(b"HEAD /path HTTP/1.1\r\n"));
            let _held = router.groups["auto"].select(&[]).unwrap();
            drop(router);
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn fixed_outbound_failure_sends_bad_gateway() {
        timeout(Duration::from_secs(5), async {
            let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let sinks = HashMap::from([("primary".into(), socks_sink(&primary))]);
            let router = Router::new();
            router.set_default("primary").await;
            let (response, ()) =
                tokio::join!(pending_connect_response(router, sinks, b""), socks_reply(primary, false));
            assert_eq!(
                response,
                b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn pending_connect_without_route_sends_bad_gateway() {
        let response = timeout(
            Duration::from_secs(5),
            pending_connect_response(Router::new(), HashMap::new(), b""),
        )
        .await
        .unwrap();
        assert_eq!(
            response,
            b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }

    #[test]
    fn metadata_registered_before_api_and_keeps_configured_transport() {
        let inbounds: Vec<app::InboundSettings> = serde_json::from_value(serde_json::json!([
            {"listen":"127.0.0.1", "protocol":"api", "tag":"api"},
            {"listen":"127.0.0.1", "protocol":"socks", "tag":"socks", "streamSettings":{"network":"ws","security":"tls"}}
        ])).unwrap();
        let mut collector = stats::StatsCollector::new();
        register_inbound_metadata(&mut collector, &inbounds);
        collector.register_metadata(traffic_metadata("outbound", "reverse", "reverse", None, false));
        let snapshot = collector.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].direction, "inbound");
        assert_eq!(snapshot[0].tag, "socks");
        assert_eq!(snapshot[0].proxy, "socks");
        assert_eq!(snapshot[0].transport, "ws");
        assert_eq!(snapshot[0].security, "tls");
        assert!(!snapshot[1].supported);
        let counters = collector.counters("socks", "reverse");
        counters.record_uplink(7);
        assert_eq!(collector.calculate_total(), (7, 0));
        assert_eq!(collector.snapshot()[0].uplink, 7);
    }
}
