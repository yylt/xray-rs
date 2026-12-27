pub(crate) mod balance;
mod health;
pub mod resolver;
pub mod router;

use crate::common::{domain_trie, ip_trie};
pub use resolver::DnsResolver;
pub use router::{Router, SharedRouter};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io, net::IpAddr, sync::Arc};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSettings {
    #[serde(rename = "domainStrategy")]
    domain_strategy: Strategy,

    #[serde(rename = "rules")]
    rules: Option<Vec<Rule>>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    balancers: Vec<health::BalancerSettings>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub enum Strategy {
    #[default]
    #[serde(rename = "AsIs")]
    AsIs,
    #[serde(rename = "IPIfNonMatch")]
    IPIfNonMatch,
    #[serde(rename = "IPOnDemand")]
    IPOnDemand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Rule {
    #[serde(rename = "domain", alias = "domains")]
    domain: Option<Vec<String>>,

    #[serde(rename = "ip", alias = "ips")]
    ips: Option<Vec<String>>,

    #[serde(rename = "inboundTag")]
    inbound_tag: Option<String>,

    #[serde(
        default,
        deserialize_with = "deserialize_port",
        skip_serializing_if = "Option::is_none"
    )]
    port: Option<String>,

    #[serde(rename = "outboundTag", skip_serializing_if = "Option::is_none")]
    outbound_tag: Option<String>,
    #[serde(rename = "balancerTag", skip_serializing_if = "Option::is_none")]
    balancer_tag: Option<String>,
}

fn deserialize_port<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Port {
        Number(u16),
        List(String),
    }
    Ok(Some(match Port::deserialize(deserializer)? {
        Port::Number(port) => port.to_string(),
        Port::List(list) => list,
    }))
}

fn port_ranges(value: &str) -> io::Result<Vec<std::ops::RangeInclusive<u16>>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, format!("invalid routing port: {value:?}"));
    let parse = |s: &str| {
        let s = s.trim();
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        s.parse::<u16>().ok().filter(|&port| port != 0).ok_or_else(invalid)
    };
    value
        .split(',')
        .map(|item| {
            let (start, end) = match item.split_once('-') {
                Some((a, b)) => (parse(a)?, parse(b)?),
                None => {
                    let port = parse(item)?;
                    (port, port)
                }
            };
            if start > end {
                return Err(invalid());
            }
            Ok(start..=end)
        })
        .collect()
}

impl RoutingSettings {
    pub(crate) fn validate_live_groups(
        &self,
        sinks: &HashMap<String, Arc<crate::app::ConnectionSink>>,
    ) -> io::Result<()> {
        for group in &self.balancers {
            for tag in &group.outbound_tags {
                if !matches!(sinks.get(tag).map(Arc::as_ref), Some(crate::app::ConnectionSink::Proxy(_))) {
                    return Err(io::Error::other(format!(
                        "proxy outbound {tag} is not running; restart required"
                    )));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn validate_outbounds(&self, outbounds: &[crate::app::OutboundSettings]) -> io::Result<()> {
        use crate::proxy::OutboundSettings as Outbound;
        let mut counter = 0;
        let mut tags = HashMap::new();
        for ob in outbounds {
            tags.insert(ob.resolved_tag(&mut counter), ob.settings.as_ref());
        }
        for group in &self.balancers {
            if tags.contains_key(&group.tag) {
                return Err(io::Error::other(format!("balancer conflicts with outbound: {}", group.tag)));
            }
            for tag in &group.outbound_tags {
                if !matches!(
                    tags.get(tag),
                    Some(Some(Outbound::Socks(_) | Outbound::Trojan(_) | Outbound::Vless(_)))
                ) {
                    return Err(io::Error::other(format!(
                        "balancer {} requires proxy outbound: {tag}",
                        group.tag
                    )));
                }
            }
        }
        let fixed = self
            .rules
            .iter()
            .flatten()
            .filter_map(|rule| rule.outbound_tag.as_ref());
        for tag in fixed {
            if matches!(tags.get(tag), None | Some(Some(Outbound::Reverse(_)))) {
                return Err(io::Error::other(format!("unknown or unavailable outbound: {tag}")));
            }
        }
        Ok(())
    }

    pub fn build_router(&self, dns: Arc<DnsResolver>) -> io::Result<Router> {
        let mut domain_builder = domain_trie::DomainSuffixTrieBuilder::new();
        let mut ip_builder = ip_trie::IpTrieBuilder::new();
        let mut groups = HashMap::new();
        let mut checks = Vec::new();
        for config in &self.balancers {
            if config.tag.trim().is_empty() || groups.contains_key(&config.tag) {
                return Err(io::Error::other(format!("empty or duplicate balancer: {}", config.tag)));
            }
            let group = config.build(&mut checks)?;
            groups.insert(config.tag.clone(), group);
        }
        let mut targets = Vec::new();
        let mut first_ip = None;
        let mut inbound_rules = Vec::new();
        let mut port_rules = Vec::new();

        if let Some(rules) = &self.rules {
            for rule in rules {
                let target_tag = match (&rule.outbound_tag, &rule.balancer_tag) {
                    (Some(tag), None) if !tag.trim().is_empty() => tag,
                    (None, Some(tag)) if groups.contains_key(tag) => tag,
                    (None, Some(tag)) => return Err(io::Error::other(format!("unknown balancer: {tag}"))),
                    _ => return Err(io::Error::other("rule requires exactly one of outboundTag or balancerTag")),
                };
                let index = u32::try_from(targets.len()).map_err(|_| io::Error::other("too many routing rules"))?;
                targets.push(target_tag.clone());
                let has_conditions = rule.domain.is_some() || rule.ips.is_some() || rule.inbound_tag.is_some();
                if let Some(port) = &rule.port {
                    if has_conditions {
                        return Err(io::Error::other("port cannot be combined with domain, ip or inboundTag"));
                    }
                    port_rules.push((port_ranges(port)?, index));
                    continue;
                }

                log::debug!(
                    target: "route::config",
                    "processing routing rule: domains={:?}, ips={:?}, inbound_tag={:?}, outbound_tag={:?}",
                    rule.domain,
                    rule.ips,
                    rule.inbound_tag,
                    target_tag,
                );

                if !has_conditions {
                    log::warn!(
                        "routing rule with outbound_tag '{}' has no conditions (domain/ip/inboundTag/port), ignoring",
                        target_tag
                    );
                    continue;
                }

                if let Some(inbound) = &rule.inbound_tag {
                    inbound_rules.push((inbound, index));
                }
                if let Some(domains) = &rule.domain {
                    for domain in domains {
                        add_domain_rule(&mut domain_builder, domain, index)?;
                    }
                }

                if let Some(ips) = &rule.ips {
                    for ip in ips {
                        first_ip.get_or_insert(index);
                        add_ip_rule(&mut ip_builder, ip, index)?;
                    }
                }
            }
        }

        let mut router = Router::new_with_tries(
            self.domain_strategy.clone(),
            domain_builder.build().map_err(io::Error::other)?,
            ip_builder.build(),
        )
        .with_dns(dns);

        router.groups = groups;
        router.port_rules = port_rules;
        router.checks = checks;
        router.targets = targets;
        router.first_ip = first_ip;
        for (inbound, index) in inbound_rules {
            router.inbound_rules.entry(inbound.clone()).or_insert(index);
        }

        Ok(router)
    }
}

fn add_domain_rule(builder: &mut domain_trie::DomainSuffixTrieBuilder, domain: &str, index: u32) -> io::Result<()> {
    let domain = domain.trim();

    if let Some(file_path) = domain.strip_prefix("file:") {
        add_domain_rules_from_file(builder, file_path, index)?;
    } else {
        add_domain_rule_entry(builder, domain, index);
    }

    Ok(())
}

fn add_domain_rule_entry(builder: &mut domain_trie::DomainSuffixTrieBuilder, domain: &str, index: u32) {
    let domain = domain.trim();
    builder.insert_rule(domain, index);
}

fn add_ip_rule(builder: &mut ip_trie::IpTrieBuilder, ip_rule: &str, index: u32) -> io::Result<()> {
    let ip_rule = ip_rule.trim();

    if let Some(file_path) = ip_rule.strip_prefix("file:") {
        add_ip_rules_from_file(builder, file_path, index)?;
    } else if let Some(cidr) = parse_ip_rule(ip_rule) {
        builder.insert_rule(cidr, index);
    }

    Ok(())
}

fn parse_ip_rule(ip_rule: &str) -> Option<IpNet> {
    if let Ok(cidr) = ip_rule.parse::<IpNet>() {
        return Some(cidr);
    }

    let ip = ip_rule.parse::<IpAddr>().ok()?;
    Some(IpNet::from(ip))
}

fn add_ip_rules_from_file(builder: &mut ip_trie::IpTrieBuilder, file_path: &str, index: u32) -> io::Result<()> {
    for (line_no, line) in read_rule_lines(file_path)?.into_iter().enumerate() {
        let cidr = parse_ip_rule(&line).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid ip rule in file '{}', line {}: {}", file_path, line_no + 1, line),
            )
        })?;
        builder.insert_rule(cidr, index);
    }

    Ok(())
}

fn add_domain_rules_from_file(
    builder: &mut domain_trie::DomainSuffixTrieBuilder,
    file_path: &str,
    index: u32,
) -> io::Result<()> {
    for line in read_rule_lines(file_path)? {
        add_domain_rule_entry(builder, &line, index);
    }

    Ok(())
}

fn read_rule_lines(file_path: &str) -> io::Result<Vec<String>> {
    use std::fs::File;
    use std::io::{BufRead, BufReader};

    let reader = BufReader::new(File::open(file_path)?);
    let mut lines = Vec::new();

    for line in reader.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        lines.push(line.to_owned());
    }

    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::{Address, Protocol},
        proxy::ProxyStream,
        transport::TrStream,
    };
    use serde_json::json;

    #[test]
    fn invalid_or_combined_port_rules_are_rejected() {
        let build = |rule| -> io::Result<Router> {
            let settings: RoutingSettings = serde_json::from_value(json!({"domainStrategy":"AsIs", "rules":[rule]}))?;
            settings.build_router(Arc::new(DnsResolver))
        };
        for port in json!([
            0,
            65536,
            -1,
            null,
            [],
            true,
            "",
            "0",
            "65536",
            "22,",
            "80,,443",
            "80-",
            "9-1",
            "1-2-3",
            "+22",
            "http"
        ])
        .as_array()
        .unwrap()
        {
            assert!(build(json!({"port":port, "outboundTag":"x"})).is_err(), "{port}");
        }
        for mut rule in [
            json!({"domain":["example.org"]}),
            json!({"ip":["10.0.0.1"]}),
            json!({"inboundTag":"in"}),
        ] {
            rule["port"] = json!(443);
            rule["outboundTag"] = json!("x");
            assert!(build(rule).is_err());
        }
    }

    #[tokio::test]
    async fn destination_port_precedence_ranges_and_group_selection() {
        let settings: RoutingSettings = serde_yaml::from_str(
            r#"
domainStrategy: AsIs
balancers:
  - {tag: auto, outboundTags: [a, b]}
rules:
  - {inboundTag: first, outboundTag: first}
  - {port: 22, outboundTag: ssh}
  - {port: "1, 443, 8000-9000, 65535", balancerTag: auto}
  - {port: "8500-9100", outboundTag: second}
  - {port: "80", outboundTag: web}
  - {domain: [example.org], outboundTag: domain}
  - {ip: [10.0.0.0/8], outboundTag: ip}
  - {inboundTag: in, outboundTag: inbound}
  - {inboundTag: in, outboundTag: later}
"#,
        )
        .unwrap();
        let router = settings.build_router(Arc::new(DnsResolver)).unwrap();
        router.set_default("default").await;
        let src = Address::Inet("127.0.0.1:1234".parse().unwrap());
        let domain = |port| Address::Domain("example.org".into(), port);
        let ip = |port| Address::Inet(([10, 0, 0, 1], port).into());
        for (inbound, dst, expected) in [
            ("first", domain(443), "first"),
            ("in", domain(443), "auto"),
            ("in", domain(1234), "domain"),
            ("in", src.clone(), "inbound"),
            ("", domain(22), "ssh"),
            ("", ip(80), "web"),
            ("", domain(1), "auto"),
            ("", ip(443), "auto"),
            ("", domain(65535), "auto"),
            ("", domain(7999), "domain"),
            ("", ip(8000), "auto"),
            ("", ip(8500), "auto"),
            ("", domain(9000), "auto"),
            ("", ip(9001), "second"),
            ("", ip(9101), "ip"),
            ("", src.clone(), "default"),
        ] {
            let stream =
                ProxyStream::new(Protocol::Tcp, src.clone(), dst, TrStream::Tun(Box::new(tokio::io::duplex(1).0)))
                    .with_tag(inbound);
            assert_eq!(router.route(&stream).await.as_deref(), Some(expected));
        }
    }

    async fn routed(router: &Router, dst: Address) -> String {
        let stream = ProxyStream::new(
            Protocol::Tcp,
            Address::Inet("127.0.0.1:1234".parse().unwrap()),
            dst,
            TrStream::Tun(Box::new(tokio::io::duplex(1).0)),
        );
        router.route(&stream).await.unwrap()
    }

    #[tokio::test]
    async fn file_rules_before_port_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, contents: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, contents).unwrap();
            format!("file:{}", path.display())
        };
        let mut config: RoutingSettings = serde_json::from_value(json!({"domainStrategy":"AsIs",
        "balancers":[{"tag":"proxy-auto","outboundTags":["xh","tj"]}],
        "rules":[
            {"domains":[file("ads", "ads.test\nshared.test\n")],"outboundTag":"block"},
            {"domains":[file("direct", "direct.test\nsub.ads.test\nshared.test\n")],"outboundTag":"free"},
            {"ips":[file("ips", "10.0.0.0/8\n2001:db8::/32\n")],"outboundTag":"free"},
            {"port":"1-65535","balancerTag":"proxy-auto"}
        ]}))
        .unwrap();
        let router = config.build_router(Arc::new(DnsResolver)).unwrap();
        let domain = |name: &str| Address::Domain(name.into(), 443);
        for (name, tag) in [
            ("shared.test", "block"),
            ("sub.ads.test", "block"),
            ("direct.test", "free"),
            ("other.test", "proxy-auto"),
        ] {
            assert_eq!(routed(&router, domain(name)).await, tag);
        }
        let ip = Address::Inet("10.1.2.3:443".parse().unwrap());
        assert_eq!(routed(&router, ip.clone()).await, "free");
        config.rules.as_mut().unwrap().reverse();
        let router = config.build_router(Arc::new(DnsResolver)).unwrap();
        assert_eq!(routed(&router, domain("shared.test")).await, "proxy-auto");
        assert_eq!(routed(&router, ip).await, "proxy-auto");
    }

    #[tokio::test]
    async fn overlapping_networks_and_dns_strategies() {
        for (strategy, matched, unmatched) in [
            ("AsIs", "domain", "port"),
            ("IPIfNonMatch", "domain", "first"),
            ("IPOnDemand", "first", "first"),
        ] {
            let config: RoutingSettings = serde_json::from_value(json!({"domainStrategy":strategy, "rules":[
                {"ip":["127.0.0.0/8", "2001:db8::/32"], "outboundTag":"first"},
                {"ip":["127.0.0.0/8", "127.0.0.1", "2001:db8::1"], "outboundTag":"later"},
                {"domain":["127.0.0.1"], "outboundTag":"domain"},
                {"port":443, "outboundTag":"port"}
            ]}))
            .unwrap();
            let router = config.build_router(Arc::new(DnsResolver)).unwrap();
            for addr in ["127.0.0.1:443", "[2001:db8::1]:443"] {
                assert_eq!(routed(&router, Address::Inet(addr.parse().unwrap())).await, "first");
            }
            for (name, tag) in [
                ("127.0.0.1", matched),
                ("127.0.0.2", unmatched),
                ("invalid\0name", "port"),
            ] {
                assert_eq!(routed(&router, Address::Domain(name.into(), 443)).await, tag);
            }
        }
    }

    #[test]
    fn removed_fallback_is_rejected_and_adaptive_defaults_require_five_failures_three_successes() {
        let error = serde_yaml::from_str::<RoutingSettings>("domainStrategy: AsIs\nfallbackTags: []").unwrap_err();
        assert!(error.to_string().contains("fallbackTags"));
        let settings: RoutingSettings = serde_json::from_value(json!({"domainStrategy":"AsIs",
            "balancers":[{"tag":"g","outboundTags":["a"],"loadBalancer":"adaptive"}]}))
        .unwrap();
        let router = settings.build_router(Arc::new(DnsResolver)).unwrap();
        let group = &router.groups["g"];
        for n in 1..=5 {
            group.probe("a", None);
            assert_eq!(group.select(&[]).is_none(), n == 5);
        }
        for n in 1..=3 {
            group.probe("a", Some(std::time::Duration::from_millis(30)));
            assert_eq!(group.select(&[]).is_none(), n < 3);
        }
    }

    #[test]
    fn reject_invalid_group_configuration_and_references() {
        let outbounds: Vec<crate::app::OutboundSettings> = serde_json::from_value(json!([
            {"tag":"a","protocol":"socks","settings":{"address":"127.0.0.1","port":1080}},
            {"tag":"direct","protocol":"freedom"}
        ]))
        .unwrap();
        let valid = json!({"domainStrategy":"AsIs", "balancers":[{"tag":"g", "outboundTags":["a"], "loadBalancer":"adaptive"}],
            "rules":[{"inboundTag":"in","balancerTag":"g"}]});
        let build = |value| -> io::Result<Router> {
            let settings: RoutingSettings = serde_json::from_value(value)?;
            settings.validate_outbounds(&outbounds)?;
            settings.build_router(Arc::new(DnsResolver))
        };
        assert!(build(valid.clone()).is_ok());
        assert!(build(json!({"domainStrategy":"AsIs","rules":[{"ip":["127.0.0.1"],"outboundTag":"direct"}]})).is_ok());
        for (path, invalid) in [
            ("/balancers/0/tag", json!("a")),
            ("/balancers/0/loadBalancer", json!("typo")),
            ("/balancers/0/outboundTags", json!([])),
            ("/balancers/0/outboundTags", json!(["a", "a"])),
            ("/balancers/0/outboundTags", json!(["direct"])),
            ("/balancers/0/outboundTags", json!(["missing"])),
            ("/rules/0", json!({"inboundTag":"in"})),
            ("/rules/0/balancerTag", json!("missing")),
            ("/rules/0", json!({"outboundTag":"a", "balancerTag":"g"})),
        ] {
            let mut value = valid.clone();
            *value.pointer_mut(path).unwrap() = invalid;
            assert!(build(value.clone()).is_err(), "{value}");
        }
        for invalid in [
            json!({"url":"ftp://bad"}),
            json!({"interval":"0s"}),
            json!({"timeout":"5"}),
            json!({"failureThreshold":0}),
            json!({"recoveryThreshold":0}),
            json!({"tolerance":"-1ms"}),
        ] {
            let mut value = valid.clone();
            value["balancers"][0]["healthCheck"] = invalid;
            assert!(build(value.clone()).is_err(), "{value}");
        }
    }

    #[tokio::test]
    async fn inbound_domain_and_ip_share_one_group() {
        let config: RoutingSettings = serde_json::from_value(json!({"domainStrategy":"AsIs",
            "balancers":[{"tag":"g", "outboundTags":["a","b"], "loadBalancer":"round_robin"}],
            "rules":[{"inboundTag":"in","balancerTag":"g"}, {"domain":["example.org"],"balancerTag":"g"},
            {"ip":["10.0.0.0/8"],"balancerTag":"g"}]}))
        .unwrap();
        let router = config.build_router(Arc::new(DnsResolver)).unwrap();
        let src = Address::Inet("127.0.0.1:1234".parse().unwrap());
        for (inbound, dst, expected) in [
            ("in", src.clone(), "a"),
            ("", Address::Domain("example.org".into(), 80), "b"),
            ("", Address::Inet("10.0.0.1:80".parse().unwrap()), "a"),
        ] {
            let stream =
                ProxyStream::new(Protocol::Tcp, src.clone(), dst, TrStream::Tun(Box::new(tokio::io::duplex(1).0)))
                    .with_tag(inbound);
            let result = router.route(&stream).await.unwrap();
            assert_eq!(router.groups[&result].select(&[]).unwrap().tag(), expected);
        }
    }
}
