use ahash::RandomState;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::common::{domain_trie, ip_trie, Address};
use crate::proxy::ProxyStream;
use crate::route::{DnsResolver, Strategy};

/// Router inner state that can be dynamically modified
#[derive(Debug)]
struct RouterState {
    default_tag: Option<String>,
}

impl RouterState {
    fn new() -> Self {
        Self { default_tag: None }
    }
}

#[derive(Debug)]
pub struct Router {
    domain_strategy: Strategy,
    domain_trie: domain_trie::DomainSuffixTrie,
    ip_trie: ip_trie::IpTrie,
    inbound_rules: HashMap<String, String, RandomState>,
    pub(super) port_rules: Vec<(Vec<std::ops::RangeInclusive<u16>>, String)>,
    state: RwLock<RouterState>,
    dns: Option<Arc<DnsResolver>>,
    pub(crate) groups: HashMap<String, Arc<super::balance::Group>>,
    pub(super) checks: Vec<super::health::Check>,
    pub(super) tasks: tokio::task::JoinSet<()>,
}

/// Thread-safe shared Router
pub type SharedRouter = Arc<RwLock<Arc<Router>>>;

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    pub fn new() -> Self {
        Self::new_with_strategy(Strategy::default())
    }

    pub fn new_with_strategy(strategy: Strategy) -> Self {
        Self::new_with_tries(strategy, domain_trie::DomainSuffixTrie::new(), ip_trie::IpTrie::new())
    }

    pub fn new_with_tries(
        strategy: Strategy,
        domain_trie: domain_trie::DomainSuffixTrie,
        ip_trie: ip_trie::IpTrie,
    ) -> Self {
        Self {
            domain_strategy: strategy,
            domain_trie,
            ip_trie,
            inbound_rules: HashMap::with_hasher(RandomState::new()),
            port_rules: Vec::new(),
            state: RwLock::new(RouterState::new()),
            dns: None,
            groups: HashMap::new(),
            checks: Vec::new(),
            tasks: tokio::task::JoinSet::new(),
        }
    }

    pub fn with_dns(mut self, dns: Arc<DnsResolver>) -> Self {
        self.dns = Some(dns);
        self
    }

    /// Dynamically update default tag (thread-safe, async context)
    pub async fn set_default(&self, tag: impl Into<String>) -> () {
        let mut state = self.state.write().await;
        state.default_tag = Some(tag.into());
    }

    /// Get current default tag
    pub async fn get_default(&self) -> Option<String> {
        let state = self.state.read().await;
        state.default_tag.clone()
    }

    pub fn add_inbound_rule(&mut self, inbound_tag: &str, outbound_tag: &str) {
        self.inbound_rules
            .insert(inbound_tag.to_string(), outbound_tag.to_string());
    }

    /// 核心路由：给定 ProxyStream，返回出站或均衡组 tag
    ///
    /// 优先级：inbound_tag > 目标端口 > domain_strategy rules > default
    pub async fn route(&self, stream: &ProxyStream) -> Option<String> {
        log::debug!(
            target: "route::router",
            "route start: strategy={:?}, inbound_tag={:?}, dst={:?}",
            self.domain_strategy,
            stream.metadata.inbound_tag,
            stream.metadata.dst,
        );

        if !stream.metadata.inbound_tag.is_empty() {
            if let Some(tag) = self.inbound_rules.get(&stream.metadata.inbound_tag) {
                log::debug!(
                    target: "route::router",
                    "route matched inbound rule: inbound_tag={:?}, outbound_tag={:?}",
                    stream.metadata.inbound_tag,
                    tag,
                );
                return Some(tag.to_owned());
            }
        }

        let port = stream.metadata.dst.port();
        for (ranges, tag) in &self.port_rules {
            if ranges.iter().any(|range| range.contains(&port)) {
                log::debug!(target: "route::router", "route matched port={port}, tag={tag}");
                return Some(tag.clone());
            }
        }

        match self.domain_strategy {
            Strategy::AsIs => {
                if let Address::Domain(domain, _) = &stream.metadata.dst {
                    if let Some(tag) = self.domain_trie.lookup(domain) {
                        log::debug!(
                            target: "route::router",
                            "route AsIs: domain trie matched domain={:?}, tag={:?}",
                            domain,
                            tag,
                        );
                        return Some(tag.to_owned());
                    }
                    log::debug!(
                        target: "route::router",
                        "route AsIs: domain trie no match for domain={:?}",
                        domain,
                    );
                }
                if let Address::Inet(s) = &stream.metadata.dst {
                    if let Some(tag) = self.ip_trie.lookup(s.ip()) {
                        log::debug!(
                            target: "route::router",
                            "route AsIs: ip trie matched ip={:?}, tag={:?}",
                            s.ip(),
                            tag,
                        );
                        return Some(tag.to_owned());
                    }
                }
            }
            Strategy::IPIfNonMatch => {
                if let Address::Domain(domain, _) = &stream.metadata.dst {
                    if let Some(tag) = self.domain_trie.lookup(domain) {
                        log::debug!(
                            target: "route::router",
                            "route IPIfNonMatch: domain trie matched domain={:?}, tag={:?}",
                            domain,
                            tag,
                        );
                        return Some(tag.to_owned());
                    }
                    log::debug!(
                        target: "route::router",
                        "route IPIfNonMatch: domain trie no match for domain={:?}",
                        domain,
                    );
                    if let Some(dns) = &self.dns {
                        if let Ok(ips) = dns.resolve(domain).await {
                            if let Some(ip) = ips.first() {
                                if let Some(tag) = self.ip_trie.lookup(*ip) {
                                    log::debug!(
                                        target: "route::router",
                                        "route IPIfNonMatch: ip trie matched resolved ip={:?}, tag={:?}",
                                        ip,
                                        tag,
                                    );
                                    return Some(tag.to_owned());
                                }
                            }
                        }
                    }
                }
                if let Address::Inet(s) = &stream.metadata.dst {
                    if let Some(tag) = self.ip_trie.lookup(s.ip()) {
                        log::debug!(
                            target: "route::router",
                            "route IPIfNonMatch: ip trie matched ip={:?}, tag={:?}",
                            s.ip(),
                            tag,
                        );
                        return Some(tag.to_owned());
                    }
                }
            }
            Strategy::IPOnDemand => {
                let ip_opt: Option<IpAddr> = match &stream.metadata.dst {
                    Address::Inet(s) => Some(s.ip()),
                    Address::Domain(domain, _) => {
                        if let Some(dns) = &self.dns {
                            dns.resolve(domain).await.ok().and_then(|ips| ips.first().copied())
                        } else {
                            None
                        }
                    }
                    Address::Unix(_) => None,
                };

                if let Address::Domain(domain, _) = &stream.metadata.dst {
                    if let Some(tag) = self.domain_trie.lookup(domain) {
                        log::debug!(
                            target: "route::router",
                            "route IPOnDemand: domain trie matched domain={:?}, tag={:?}",
                            domain,
                            tag,
                        );
                        return Some(tag.to_owned());
                    }
                }

                if let Some(ip) = ip_opt {
                    if let Some(tag) = self.ip_trie.lookup(ip) {
                        log::debug!(
                            target: "route::router",
                            "route IPOnDemand: ip trie matched ip={:?}, tag={:?}",
                            ip,
                            tag,
                        );
                        return Some(tag.to_owned());
                    }
                }
            }
        }

        if let Some(tag) = self.get_default().await {
            log::debug!(
                target: "route::router",
                "route fallback to default tag={:?}",
                tag,
            );
            return Some(tag);
        }
        log::debug!(target: "route::router", "route no match and no default");
        None
    }
}
