use ahash::RandomState;
use std::collections::HashMap;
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
    overrides: HashMap<String, String, RandomState>,
    pub(super) targets: Vec<String>,
    pub(super) first_ip: Option<u32>,
    pub(super) inbound_rules: HashMap<String, u32, RandomState>,
    pub(super) port_rules: Vec<(Vec<std::ops::RangeInclusive<u16>>, u32)>,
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
            overrides: HashMap::default(),
            targets: Vec::new(),
            first_ip: None,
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
        self.overrides.insert(inbound_tag.to_string(), outbound_tag.to_string());
    }

    /// 各索引返回最早命中的配置下标，最小下标决定出站或均衡组。
    pub async fn route(&self, stream: &ProxyStream) -> Option<String> {
        let inbound = &stream.metadata.inbound_tag;
        let dst = &stream.metadata.dst;
        let mut best = None;
        if !inbound.is_empty() {
            if let Some(tag) = self.overrides.get(inbound) {
                return Some(tag.clone());
            }
            best = self.inbound_rules.get(inbound).copied();
        }
        let port = dst.port();
        for (ranges, index) in &self.port_rules {
            let index = *index;
            if best.is_some_and(|id| id <= index) {
                break;
            }
            if ranges.iter().any(|range| range.contains(&port)) {
                best = Some(index);
                break;
            }
        }

        // Directly supplied tries contain tag IDs rather than configuration indices.
        let supplied = self.targets.is_empty();
        let ip = match dst {
            Address::Inet(addr) => Some(addr.ip()),
            Address::Domain(domain, _) => {
                if supplied {
                    if let Some(tag) = self.domain_trie.lookup(domain) {
                        return Some(tag.to_owned());
                    }
                }
                let matched = self.domain_trie.first_rule(domain);
                best = best.into_iter().chain(matched).min();
                let resolve = match self.domain_strategy {
                    Strategy::AsIs => false,
                    Strategy::IPIfNonMatch => matched.is_none(),
                    Strategy::IPOnDemand => true,
                };
                let can_win = if supplied {
                    !self.ip_trie.is_empty()
                } else {
                    self.first_ip.is_some_and(|first| best.is_none_or(|id| first < id))
                };
                if let Some(dns) = self.dns.as_ref().filter(|_| resolve && can_win) {
                    dns.resolve(domain).await.ok().and_then(|ips| ips.first().copied())
                } else {
                    None
                }
            }
            Address::Unix(_) => None,
        };
        if let Some(ip) = ip {
            if supplied {
                if let Some(tag) = self.ip_trie.lookup(ip) {
                    return Some(tag.to_owned());
                }
            } else {
                best = best.into_iter().chain(self.ip_trie.first_rule(ip)).min();
            }
        }
        if let Some(index) = best {
            let tag = &self.targets[index as usize];
            log::debug!(target: "route::router", "route dst={dst:?} inbound={inbound:?} rule={index} tag={tag}");
            return Some(tag.clone());
        }
        self.get_default().await
    }
}
