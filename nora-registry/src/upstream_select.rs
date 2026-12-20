// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Upstream ranking shared by every proxy format.
//!
//! `order` keeps the configured precedence and never asks an extra upstream. `highest_version`
//! probes every candidate's version list concurrently, ranks them, and caches the ranking under
//! (registry, coordinate) with single-flight so concurrent requests share one round of probes.

use crate::metrics::UPSTREAM_SELECTION_TOTAL;
use crate::proxy_coalesce::{follower_budget, InflightMap};
use crate::registry_type::RegistryType;
use crate::upstream_client::UpstreamError;
use crate::AppState;
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

/// Which upstream answers a coordinate when several are configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UpstreamSelection {
    /// Configured order (the default): behavior is unchanged and no extra upstream is asked.
    #[default]
    Order,
    /// The upstream whose version list has the highest version wins; ties and unparseable
    /// versions fall back to the configured order.
    HighestVersion,
}

impl UpstreamSelection {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Order => "order",
            Self::HighestVersion => "highest_version",
        }
    }

    /// Parse the setting (TOML value or environment override).
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "order" => Some(Self::Order),
            "highest_version" => Some(Self::HighestVersion),
            _ => None,
        }
    }
}

/// What one candidate's metadata probe said about its version list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    /// The candidate listed these versions.
    Versions(Vec<String>),
    /// The candidate answered but the format cannot derive a version from it.
    Unknown,
    /// The candidate does not have the coordinate (404).
    Missing,
    /// The candidate failed (5xx, timeout, open breaker, credentials refused, ...).
    Failed,
}

/// A refusal of the egress guard, as the final error of [`rank_upstreams`].
pub(crate) fn refused_error(upstream_url: &str) -> UpstreamError {
    let host = crate::url_userinfo::written_host(upstream_url).unwrap_or_default();
    UpstreamError::Refused(crate::upstream_client::Refusal {
        host,
        reason: "egress guard refused the upstream request",
    })
}

/// Turn a failed probe fetch into a [`ProbeOutcome`], keeping a guard refusal final.
pub(crate) fn probe_from_proxy_error(
    error: &crate::registry::ProxyError,
    upstream_url: &str,
) -> Result<ProbeOutcome, UpstreamError> {
    use crate::registry::ProxyError;
    match error {
        ProxyError::NotFound => Ok(ProbeOutcome::Missing),
        ProxyError::Upstream(code) if (400..500).contains(code) => Ok(ProbeOutcome::Missing),
        ProxyError::Refused => Err(refused_error(upstream_url)),
        _ => Ok(ProbeOutcome::Failed),
    }
}

/// Rank candidate upstreams from their highest version (or `None` when unknown).
///
/// Known versions sort before unknown ones; known versions sort highest first, with equal or
/// mutually incomparable versions (and unknown ones) in configured order.
/// What the ranking compares for `registry`: a package version for every format that has one,
/// and the repository's index generation for rpm and deb, whose requests name an exact file.
fn ranking_compare(registry: RegistryType, a: &str, b: &str) -> Option<Ordering> {
    match registry {
        RegistryType::Rpm | RegistryType::Deb => {
            crate::version_order::compare_repo_generation(registry, a, b)
        }
        other => crate::version_order::compare(other, a, b),
    }
}

/// The highest of `versions` under [`ranking_compare`]; `None` when none of them parses.
fn ranking_max(registry: RegistryType, versions: &[String]) -> Option<String> {
    if !matches!(registry, RegistryType::Rpm | RegistryType::Deb) {
        return crate::version_order::max(registry, versions);
    }
    let mut best: Option<&str> = None;
    for version in versions {
        if ranking_compare(registry, version, version).is_none() {
            continue;
        }
        let replace = match best {
            None => true,
            Some(current) => ranking_compare(registry, version, current)
                .is_some_and(|ordering| ordering == Ordering::Greater),
        };
        if replace {
            best = Some(version);
        }
    }
    best.map(str::to_string)
}

pub(crate) fn rank(registry: RegistryType, candidates: &[(usize, Option<String>)]) -> Vec<usize> {
    let mut sorted: Vec<(usize, Option<String>)> = candidates.to_vec();
    sorted.sort_unstable_by(|(a_index, a_version), (b_index, b_version)| {
        match (a_version, b_version) {
            (Some(a), Some(b)) => ranking_compare(registry, a, b)
                .map(|ord| ord.reverse())
                .unwrap_or(Ordering::Equal)
                .then_with(|| a_index.cmp(b_index)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => a_index.cmp(b_index),
        }
    });
    sorted.into_iter().map(|(index, _)| index).collect()
}

const MAX_RANK_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RankKey {
    registry: RegistryType,
    coordinate: String,
}

struct RankEntry {
    ranked: Vec<usize>,
    expires_at: tokio::time::Instant,
    fingerprint: u64,
}

#[derive(Clone)]
enum RankOutcome {
    Ranked(Vec<usize>),
    Refused(crate::upstream_client::Refusal),
}

/// Bounded TTL cache of ranked upstream indices plus single-flight coordination.
pub(crate) struct RankCache {
    entries: Mutex<HashMap<RankKey, RankEntry>>,
    inflight: InflightMap<RankOutcome>,
}

impl RankCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            inflight: InflightMap::new(),
        }
    }

    fn lookup(&self, key: &RankKey, fingerprint: u64, candidates: usize) -> Option<Vec<usize>> {
        let now = tokio::time::Instant::now();
        let mut entries = self.entries.lock();
        let valid = entries.get(key).is_some_and(|entry| {
            entry.fingerprint == fingerprint
                && entry.expires_at > now
                && entry.ranked.iter().all(|&index| index < candidates)
        });
        if valid {
            return entries.get(key).map(|entry| entry.ranked.clone());
        }
        entries.remove(key);
        None
    }

    fn store(&self, key: RankKey, ranked: &[usize], fingerprint: u64, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let now = tokio::time::Instant::now();
        let Some(expires_at) = now.checked_add(ttl) else {
            return;
        };
        let mut entries = self.entries.lock();
        entries.retain(|_, entry| entry.expires_at > now);
        if !entries.contains_key(&key) && entries.len() >= MAX_RANK_CACHE_ENTRIES {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| key.clone())
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(
            key,
            RankEntry {
                ranked: ranked.to_vec(),
                expires_at,
                fingerprint,
            },
        );
    }
}

impl Default for RankCache {
    fn default() -> Self {
        Self::new()
    }
}

fn fingerprint(registry: RegistryType, upstreams: &[&str]) -> u64 {
    let mut hasher = DefaultHasher::new();
    registry.hash(&mut hasher);
    upstreams.len().hash(&mut hasher);
    for url in upstreams {
        url.hash(&mut hasher);
    }
    hasher.finish()
}

fn proxy_timeout_secs(config: &crate::config::Config, registry: RegistryType) -> u64 {
    match registry {
        RegistryType::Docker => config.docker.proxy_timeout,
        RegistryType::Maven => config.maven.proxy_timeout,
        RegistryType::Npm => config.npm.proxy_timeout,
        RegistryType::Cargo => config.cargo.proxy_timeout,
        RegistryType::PyPI => config.pypi.proxy_timeout,
        RegistryType::Go => config.go.proxy_timeout,
        RegistryType::Raw => 30,
        RegistryType::Gems => config.gems.proxy_timeout,
        RegistryType::Terraform => config.terraform.proxy_timeout,
        RegistryType::Ansible => config.ansible.proxy_timeout,
        RegistryType::Nuget => config.nuget.proxy_timeout,
        RegistryType::PubDart => config.pub_dart.proxy_timeout,
        RegistryType::Conan => config.conan.proxy_timeout,
        RegistryType::Rpm => config.rpm.proxy_timeout,
        RegistryType::Deb => config.deb.proxy_timeout,
        RegistryType::Cpan => config.cpan.proxy_timeout,
        RegistryType::Composer => config.composer.proxy_timeout,
        RegistryType::HuggingFace => config.hf.proxy_timeout,
    }
}

fn record_selection(registry: RegistryType, mode: UpstreamSelection, ranked: &[usize]) {
    let outcome = match ranked.first() {
        None => "none",
        Some(0) => "winner",
        Some(_) => "fallback",
    };
    UPSTREAM_SELECTION_TOTAL
        .with_label_values(&[registry.as_str(), mode.as_str(), outcome])
        .inc();
}

async fn compute_rank<F, Fut>(
    registry: RegistryType,
    upstreams: &[&str],
    probe: &F,
) -> Result<Vec<usize>, crate::upstream_client::Refusal>
where
    F: Fn(usize, String) -> Fut,
    Fut: Future<Output = Result<ProbeOutcome, UpstreamError>>,
{
    let mut pending = FuturesUnordered::new();
    for (index, url) in upstreams.iter().enumerate() {
        let future = probe(index, (*url).to_string());
        pending.push(async move { (index, future.await) });
    }
    let mut candidates: Vec<(usize, Option<String>)> = Vec::new();
    while let Some((index, result)) = pending.next().await {
        match result {
            Err(UpstreamError::Refused(refusal)) => return Err(refusal),
            Err(_) => {}
            Ok(ProbeOutcome::Missing | ProbeOutcome::Failed) => {}
            Ok(ProbeOutcome::Unknown) => candidates.push((index, None)),
            Ok(ProbeOutcome::Versions(versions)) => {
                let best = ranking_max(registry, &versions);
                candidates.push((index, best));
            }
        }
    }
    candidates.sort_unstable_by_key(|(index, _)| *index);
    Ok(rank(registry, &candidates))
}

/// Rank the configured upstreams of `registry` for `coordinate`.
///
/// In `order` mode, or with at most one candidate, this returns `(0..n)` without touching the
/// cache or calling `probe` — zero extra upstream requests. In `highest_version` mode, a cached
/// ranking is reused until its TTL; a miss probes every candidate concurrently under single-flight.
/// A guard refusal (`Err(UpstreamError::Refused)`) is final and never cached. `probe` receives the
/// candidate's index in `upstreams` and its URL (owned, so the returned future need not borrow).
/// The probe's own fetch owns its timeout and circuit breaker, keyed with
/// `BreakerScope::upstream(registry, url)`; the shared ranker never calls an upstream itself.
pub(crate) async fn rank_upstreams<F, Fut>(
    state: &AppState,
    registry: RegistryType,
    coordinate: &str,
    upstreams: &[&str],
    ttl: Duration,
    negative_ttl: Duration,
    probe: F,
) -> Result<Vec<usize>, UpstreamError>
where
    F: Fn(usize, String) -> Fut,
    Fut: Future<Output = Result<ProbeOutcome, UpstreamError>>,
{
    let mode = state.config.upstream_selection_of(registry);
    let count = upstreams.len();
    if mode == UpstreamSelection::Order || count <= 1 {
        let ranked: Vec<usize> = (0..count).collect();
        record_selection(registry, mode, &ranked);
        return Ok(ranked);
    }
    let fingerprint = fingerprint(registry, upstreams);
    let key = RankKey {
        registry,
        coordinate: coordinate.to_string(),
    };
    if let Some(ranked) = state.upstream_ranks.lookup(&key, fingerprint, count) {
        record_selection(registry, mode, &ranked);
        return Ok(ranked);
    }
    let flight_key = format!("{}:{fingerprint:016x}:{coordinate}", registry.as_str());
    let budget = follower_budget(proxy_timeout_secs(&state.config, registry));
    let coalesced = state
        .upstream_ranks
        .inflight
        .coalesced(&flight_key, registry.as_str(), budget, || {
            let cache = Arc::clone(&state.upstream_ranks);
            let key = key.clone();
            let probe = &probe;
            async move {
                match compute_rank(registry, upstreams, probe).await {
                    Ok(ranked) => {
                        let write_ttl = if ranked.is_empty() { negative_ttl } else { ttl };
                        cache.store(key, &ranked, fingerprint, write_ttl);
                        Some(RankOutcome::Ranked(ranked))
                    }
                    Err(refusal) => Some(RankOutcome::Refused(refusal)),
                }
            }
        })
        .await;
    let outcome = match coalesced {
        Some(outcome) => outcome,
        None => match compute_rank(registry, upstreams, &probe).await {
            Ok(ranked) => {
                let write_ttl = if ranked.is_empty() { negative_ttl } else { ttl };
                state
                    .upstream_ranks
                    .store(key, &ranked, fingerprint, write_ttl);
                RankOutcome::Ranked(ranked)
            }
            Err(refusal) => RankOutcome::Refused(refusal),
        },
    };
    match outcome {
        RankOutcome::Ranked(ranked) => {
            record_selection(registry, mode, &ranked);
            Ok(ranked)
        }
        RankOutcome::Refused(refusal) => {
            record_selection(registry, mode, &[]);
            Err(UpstreamError::Refused(refusal))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    #[test]
    fn rank_prefers_higher_version_then_written_order() {
        let candidates = vec![
            (0, Some("1.0.0".to_string())),
            (1, Some("2.0.0".to_string())),
            (2, Some("2.0.0".to_string())),
            (3, None),
            (4, Some("1.5.0".to_string())),
            (5, None),
        ];
        assert_eq!(rank(RegistryType::Npm, &candidates), vec![1, 2, 4, 0, 3, 5]);
    }

    #[test]
    fn rank_orders_known_before_unknown_and_ties_by_index() {
        let candidates = vec![
            (7, None),
            (2, Some("1.0.0".to_string())),
            (5, None),
            (4, Some("1.0.0".to_string())),
        ];
        // Known versions sort before unknown versions; equal versions keep the written order.
        assert_eq!(rank(RegistryType::Docker, &candidates), vec![2, 4, 5, 7]);
    }

    #[tokio::test]
    async fn order_mode_never_calls_probe() {
        let context = crate::test_helpers::create_test_context_with_config(|_| {});
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let ranked = rank_upstreams(
            &context.state,
            RegistryType::Npm,
            "lodash",
            &["https://a.example", "https://b.example"],
            Duration::from_secs(30),
            Duration::from_secs(5),
            move |_index, _url| {
                let seen = Arc::clone(&seen);
                async move {
                    seen.fetch_add(1, AtomicOrdering::SeqCst);
                    Ok(ProbeOutcome::Unknown)
                }
            },
        )
        .await
        .expect("order mode never fails");
        assert_eq!(ranked, vec![0, 1]);
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);
    }

    #[tokio::test]
    async fn highest_version_probes_once_then_serves_the_cache() {
        let context = crate::test_helpers::create_test_context_with_config(|cfg| {
            cfg.cargo.upstream_selection = UpstreamSelection::HighestVersion;
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let probe_calls = Arc::clone(&calls);
        let probe = move |index: usize, _url: String| {
            let probe_calls = Arc::clone(&probe_calls);
            async move {
                probe_calls.fetch_add(1, AtomicOrdering::SeqCst);
                if index == 0 {
                    Ok(ProbeOutcome::Versions(vec!["1.0.0".to_string()]))
                } else {
                    Ok(ProbeOutcome::Versions(vec!["2.0.0".to_string()]))
                }
            }
        };
        let first = rank_upstreams(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &["https://a.example", "https://b.example"],
            Duration::from_secs(30),
            Duration::from_secs(5),
            probe,
        )
        .await
        .expect("ranked");
        assert_eq!(first, vec![1, 0]);
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
        let probe_calls = Arc::clone(&calls);
        let second = rank_upstreams(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &["https://a.example", "https://b.example"],
            Duration::from_secs(30),
            Duration::from_secs(5),
            move |_index, _url| {
                let probe_calls = Arc::clone(&probe_calls);
                async move {
                    probe_calls.fetch_add(1, AtomicOrdering::SeqCst);
                    Ok(ProbeOutcome::Failed)
                }
            },
        )
        .await
        .expect("cached");
        assert_eq!(second, vec![1, 0]);
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            2,
            "cache hit must not probe"
        );
    }

    #[tokio::test]
    async fn missing_and_failed_candidates_are_excluded_and_unknown_is_kept() {
        let context = crate::test_helpers::create_test_context_with_config(|cfg| {
            cfg.npm.upstream_selection = UpstreamSelection::HighestVersion;
        });
        let ranked = rank_upstreams(
            &context.state,
            RegistryType::Npm,
            "pkg",
            &[
                "https://missing.example",
                "https://failed.example",
                "https://unknown.example",
                "https://known.example",
            ],
            Duration::from_secs(30),
            Duration::from_secs(5),
            |index, _url| async move {
                Ok(match index {
                    0 => ProbeOutcome::Missing,
                    1 => ProbeOutcome::Failed,
                    2 => ProbeOutcome::Unknown,
                    _ => ProbeOutcome::Versions(vec!["3.0.0".to_string()]),
                })
            },
        )
        .await
        .expect("ranked");
        assert_eq!(ranked, vec![3, 2]);
    }

    #[tokio::test]
    async fn refused_probe_is_final_and_not_cached() {
        let context = crate::test_helpers::create_test_context_with_config(|cfg| {
            cfg.cargo.upstream_selection = UpstreamSelection::HighestVersion;
        });
        let calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let probe_calls = Arc::clone(&calls);
            let error = rank_upstreams(
                &context.state,
                RegistryType::Cargo,
                "serde",
                &["https://a.example", "https://b.example"],
                Duration::from_secs(30),
                Duration::from_secs(5),
                move |index, url| {
                    let probe_calls = Arc::clone(&probe_calls);
                    async move {
                        probe_calls.fetch_add(1, AtomicOrdering::SeqCst);
                        if index == 0 {
                            Err(refused_error(&url))
                        } else {
                            Ok(ProbeOutcome::Unknown)
                        }
                    }
                },
            )
            .await
            .expect_err("refusal is final");
            assert!(matches!(error, UpstreamError::Refused(_)));
        }
        assert!(
            calls.load(AtomicOrdering::SeqCst) >= 2,
            "refusal must not be cached"
        );
    }

    #[test]
    fn rank_cache_is_bounded() {
        let cache = RankCache::new();
        for index in 0..(MAX_RANK_CACHE_ENTRIES + 100) {
            cache.store(
                RankKey {
                    registry: RegistryType::Npm,
                    coordinate: format!("pkg-{index}"),
                },
                &[0],
                index as u64,
                Duration::from_secs(60),
            );
        }
        let len = cache.entries.lock().len();
        assert!(
            len <= MAX_RANK_CACHE_ENTRIES,
            "cache grew past its cap: {len}"
        );
    }

    #[test]
    fn selection_modes_parse_and_serialize() {
        let config: Config =
            toml::from_str("[cargo]\nupstream_selection = \"highest_version\"\n").unwrap();
        assert_eq!(
            config.cargo.upstream_selection,
            UpstreamSelection::HighestVersion
        );
        assert_eq!(UpstreamSelection::default(), UpstreamSelection::Order);
        assert_eq!(
            UpstreamSelection::parse("order"),
            Some(UpstreamSelection::Order)
        );
        assert_eq!(
            UpstreamSelection::parse("highest_version"),
            Some(UpstreamSelection::HighestVersion)
        );
        assert_eq!(UpstreamSelection::parse("newest"), None);
    }
}
