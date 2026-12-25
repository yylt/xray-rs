use super::{balance::Group, Router};
use crate::app::{
    probe::{probe_outbound_latency, ProbeTarget},
    ConnectionSink,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::Arc,
    time::Duration,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BalancerSettings {
    pub tag: String,
    pub outbound_tags: Vec<String>,
    load_balancer: Option<String>,
    health_check: Option<HealthCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct HealthCheck {
    url: String,
    interval: String,
    timeout: String,
    tolerance: String,
    failure_threshold: usize,
    recovery_threshold: usize,
}

impl Default for HealthCheck {
    fn default() -> Self {
        Self {
            url: "https://www.gstatic.com/generate_204".into(),
            interval: "60s".into(),
            timeout: "5s".into(),
            tolerance: "50ms".into(),
            failure_threshold: 5,
            recovery_threshold: 3,
        }
    }
}

fn duration(value: &str) -> io::Result<Duration> {
    let invalid = || io::Error::other(format!("invalid healthCheck duration: {value} (expected ms, s or m)"));
    let (digits, unit) = value.split_at(value.find(|c: char| !c.is_ascii_digit()).ok_or_else(invalid)?);
    let scale = match unit {
        "ms" => 1,
        "s" => 1000,
        "m" => 60000,
        _ => return Err(invalid()),
    };
    let millis = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .ok_or_else(invalid)?;
    Ok(Duration::from_millis(millis))
}

#[derive(Debug)]
pub(super) struct Check {
    group: Arc<Group>,
    tags: Vec<String>,
    target: ProbeTarget,
    interval: Duration,
    timeout: Duration,
}

impl BalancerSettings {
    pub(super) fn build(&self, checks: &mut Vec<Check>) -> io::Result<Arc<Group>> {
        let mut seen = HashSet::new();
        if self.outbound_tags.is_empty()
            || self
                .outbound_tags
                .iter()
                .any(|t| t.trim().is_empty() || !seen.insert(t))
        {
            return Err(io::Error::other(format!(
                "{}: outboundTags must be nonempty and unique",
                self.tag
            )));
        }
        let strategy = self.load_balancer.as_deref().unwrap_or("least_connection");
        if strategy != "adaptive" && self.health_check.is_some() {
            return Err(io::Error::other("healthCheck requires adaptive loadBalancer"));
        }
        let health = self.health_check.clone().unwrap_or_default();
        let group = Arc::new(Group::new(
            self.outbound_tags.clone(),
            strategy,
            duration(&health.tolerance)?,
            health.failure_threshold,
            health.recovery_threshold,
        )?);
        if strategy == "adaptive" {
            let interval = duration(&health.interval)?;
            let timeout = duration(&health.timeout)?;
            if interval.is_zero() || timeout.is_zero() {
                return Err(io::Error::other("healthCheck interval and timeout must be positive"));
            }
            checks.push(Check {
                group: group.clone(),
                tags: self.outbound_tags.clone(),
                target: ProbeTarget::http(&health.url)?,
                interval,
                timeout,
            });
        }
        Ok(group)
    }
}

impl Router {
    // The router owns the JoinSet, not the leases. Replacing it cancels even pending probes.
    pub(crate) fn start_checks(&mut self, sinks: &HashMap<String, Arc<ConnectionSink>>) {
        for Check {
            group,
            tags,
            target,
            interval,
            timeout,
        } in self.checks.drain(..)
        {
            for tag in tags {
                let Some(sink) = sinks.get(&tag).cloned() else {
                    log::error!("health check missing outbound {tag}");
                    continue;
                };
                let group = group.clone();
                let target = target.clone();
                self.tasks.spawn(async move {
                    let mut timer = tokio::time::interval(interval);
                    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        timer.tick().await;
                        let result = probe_outbound_latency(&sink, &target, timeout).await;
                        if let Err(error) = &result {
                            log::debug!("health check via {tag} failed: {error}");
                        }
                        group.probe(&tag, result.ok().map(Duration::from_millis));
                    }
                });
            }
        }
    }
}
