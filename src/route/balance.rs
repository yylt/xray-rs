use crate::transport::balancer::{Strategy, TargetLease, TargetState};
use parking_lot::Mutex;
use std::io;
use std::sync::{atomic::AtomicUsize, Arc};
use std::time::Duration;

#[derive(Debug)]
pub struct Group {
    members: Arc<Mutex<Vec<Member>>>,
    strategy: Strategy,
    counter: AtomicUsize,
    tolerance: Duration,
    failure_threshold: Option<usize>,
    recovery_threshold: usize,
}

#[derive(Debug)]
struct Member {
    tag: Arc<str>,
    load: Arc<TargetState>,
    latency: Option<Duration>,
    probe_failures: usize,
    connect_failures: usize,
    recoveries: usize,
    open: bool,
}

pub struct Lease {
    tag: Arc<str>,
    members: Arc<Mutex<Vec<Member>>>,
    index: usize,
    failure_threshold: Option<usize>,
    _reservation: TargetLease,
}

impl Group {
    pub fn new(
        tags: Vec<String>,
        strategy: &str,
        tolerance: Duration,
        failure_threshold: usize,
        recovery_threshold: usize,
    ) -> io::Result<Self> {
        let adaptive = strategy == "adaptive";
        let strategy = if adaptive {
            if failure_threshold == 0 || recovery_threshold == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "adaptive thresholds must be positive",
                ));
            }
            Strategy::LeastConnections
        } else {
            Strategy::parse(strategy).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("unknown loadBalancer: {strategy}"))
            })?
        };
        let members = tags
            .into_iter()
            .map(|tag| Member {
                tag: tag.into(),
                load: Arc::new(TargetState::new()),
                latency: None,
                probe_failures: 0,
                connect_failures: 0,
                recoveries: 0,
                open: false,
            })
            .collect();
        Ok(Self {
            members: Arc::new(Mutex::new(members)),
            strategy,
            counter: AtomicUsize::new(0),
            tolerance,
            failure_threshold: adaptive.then_some(failure_threshold),
            recovery_threshold,
        })
    }

    pub fn select(&self, excluded: &[String]) -> Option<Lease> {
        // Keep the same snapshot through eligibility, selection and reservation.
        let members = self.members.lock();
        let available = |m: &Member| !m.open && !excluded.iter().any(|tag| tag == m.tag.as_ref());
        let limit = self.failure_threshold.and_then(|_| {
            members
                .iter()
                .filter(|m| available(m))
                .filter_map(|m| m.latency)
                .min()
                .map(|best| best.saturating_add(self.tolerance))
        });
        let index = self.strategy.select(&self.counter, members.len(), |i| {
            let m = &members[i];
            let eligible = limit.is_none_or(|max| m.latency.is_some_and(|sample| sample <= max));
            (eligible && available(m)).then_some(m.load.as_ref())
        })?;
        let m = &members[index];
        Some(Lease {
            tag: m.tag.clone(),
            members: self.members.clone(),
            index,
            failure_threshold: self.failure_threshold,
            _reservation: m.load.reserve(),
        })
    }

    pub fn probe(&self, tag: &str, latency: Option<Duration>) {
        let Some(threshold) = self.failure_threshold else {
            return;
        };
        let mut members = self.members.lock();
        let Some(m) = members.iter_mut().find(|m| m.tag.as_ref() == tag) else {
            return;
        };
        let Some(sample) = latency else {
            m.recoveries = 0;
            m.probe_failures = m.probe_failures.saturating_add(1);
            m.open |= m.probe_failures >= threshold;
            return;
        };
        m.probe_failures = 0;
        if m.open {
            m.recoveries += 1;
            if m.recoveries < self.recovery_threshold {
                return;
            }
            m.open = false;
            m.recoveries = 0;
            m.connect_failures = 0;
            m.load.clear_penalty();
            m.latency = Some(sample);
        } else {
            m.latency = Some(m.latency.map_or(sample, |old| old.mul_f64(0.8) + sample.mul_f64(0.2)));
        }
    }
}

impl Lease {
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn success(&self) {
        let m = &mut self.members.lock()[self.index];
        m.load.record_open_success();
        m.connect_failures = 0;
    }

    pub fn failure(&self) {
        let m = &mut self.members.lock()[self.index];
        m.load.record_open_failure();
        if let Some(threshold) = self.failure_threshold {
            m.connect_failures = m.connect_failures.saturating_add(1);
            m.open |= m.connect_failures >= threshold;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(strategy: &str) -> io::Result<Group> {
        Group::new(vec!["a".into(), "b".into()], strategy, Duration::from_millis(50), 2, 2)
    }

    #[test]
    fn static_strategies_skip_excluded_and_never_trip() {
        assert!(group("unknown").is_err());
        for strategy in ["round_robin", "least_connection", "least_loaded"] {
            let g = group(strategy).unwrap();
            for _ in 0..3 {
                let lease = g.select(&["b".into()]).unwrap();
                assert_eq!(lease.tag(), "a");
                lease.failure();
                g.probe("a", None);
            }
            assert!(g.select(&["b".into()]).is_some());
            assert!(g.select(&["a".into(), "b".into()]).is_none());
        }
        let g = group("round_robin").unwrap();
        for expected in ["a", "b", "a"] {
            assert_eq!(g.select(&[]).unwrap().tag(), expected);
        }
    }

    #[test]
    fn cold_start_reserves_until_drop_and_ewma_tracks_slowdown() {
        let g = group("adaptive").unwrap();
        let first = g.select(&[]).unwrap();
        assert_eq!(first.tag(), "a");
        assert_eq!(g.select(&[]).unwrap().tag(), "b");
        drop(first);
        g.probe("a", Some(Duration::from_millis(50)));
        let held = g.select(&[]).unwrap();
        assert_eq!(held.tag(), "a");
        assert_eq!(g.select(&[]).unwrap().tag(), "a");
        g.probe("b", Some(Duration::from_millis(100)));
        assert_eq!(g.select(&[]).unwrap().tag(), "b");
        drop(held);
        g.probe("a", Some(Duration::from_millis(550))); // EWMA 150, still within tolerance
        assert_eq!(g.select(&[]).unwrap().tag(), "a");
        g.probe("a", Some(Duration::from_millis(550)));
        assert_eq!(g.select(&[]).unwrap().tag(), "b");
        assert_eq!(g.select(&["b".into()]).unwrap().tag(), "a");
    }

    #[test]
    fn recovery_requires_consecutive_probes_and_retains_live_load() {
        let g = group("adaptive").unwrap();
        let held = g.select(&[]).unwrap();
        held.success();
        let fast = Some(Duration::from_millis(10));
        g.probe("a", Some(Duration::from_secs(1)));
        g.probe("b", fast);
        for _ in 0..2 {
            g.select(&["b".into()]).unwrap().failure();
            g.probe("b", None);
        }
        assert!(g.select(&[]).is_none());
        g.probe("a", fast);
        g.probe("a", None);
        g.probe("a", fast);
        assert!(g.select(&[]).is_none());
        g.probe("a", fast);
        assert_eq!(g.select(&[]).unwrap().tag(), "a");
        g.probe("b", fast);
        g.probe("b", fast);
        assert_eq!(g.select(&[]).unwrap().tag(), "b");
        drop(held);
        assert_eq!(g.select(&[]).unwrap().tag(), "a");
    }

    #[test]
    fn probe_and_connect_failures_are_independent() {
        let g = group("adaptive").unwrap();
        g.select(&[]).unwrap().failure();
        assert_eq!(g.select(&[]).unwrap().tag(), "b");
        g.probe("a", None);
        g.select(&["b".into()]).unwrap().success();
        g.probe("a", None);
        assert!(g.select(&["b".into()]).is_none());
        g.select(&[]).unwrap().failure();
        g.probe("b", Some(Duration::from_millis(100)));
        g.select(&[]).unwrap().failure();
        assert!(g.select(&[]).is_none());
    }
}
