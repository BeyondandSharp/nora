// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Upstream ranking shared by every proxy format.
//!
//! Every candidate with a URL is probed concurrently for the highest version it lists, and the
//! ranking is cached under (registry, coordinate) with single-flight so concurrent requests share
//! one round of probes. Anchor sources (the built-in `local` source and upstreams with
//! `ignore_version`) keep their source-order position; the non-anchor sources between anchors are
//! ranked by version.

use crate::metrics::UPSTREAM_SELECTION_TOTAL;
use crate::proxy_coalesce::{follower_budget, InflightMap};
use crate::registry_type::RegistryType;
use crate::upstream_client::UpstreamError;
use crate::AppState;
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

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

/// One candidate source for the anchored ranker.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RankCandidate<'a> {
    pub name: &'a str,
    /// "None" = the locally hosted "local" source (its availability comes from
    /// "local_present"; it is never probed).
    pub url: Option<&'a str>,
    /// Anchor sources ("local" or an upstream with "ignore_version = true") do not take part
    /// in version comparison and stay at their source-order position.
    pub anchor: bool,
}

/// A refusal of the egress guard, as the final error of [`rank_candidates`].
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
/// APK and OpenWrt are grouped with them as repository-routed exact-file formats, but have no
/// index generation (their comparison returns `None`), so upstreams keep their configured order.
fn ranking_compare(registry: RegistryType, a: &str, b: &str) -> Option<Ordering> {
    match registry {
        RegistryType::Rpm | RegistryType::Deb | RegistryType::Apk | RegistryType::Openwrt => {
            crate::version_order::compare_repo_generation(registry, a, b)
        }
        other => crate::version_order::compare(other, a, b),
    }
}

/// The highest of `versions` under [`ranking_compare`]; `None` when none of them parses.
fn ranking_max(registry: RegistryType, versions: &[String]) -> Option<String> {
    if !matches!(
        registry,
        RegistryType::Rpm | RegistryType::Deb | RegistryType::Apk | RegistryType::Openwrt
    ) {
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

fn compare_ranked(
    registry: RegistryType,
    (a_index, a_version): &(usize, Option<String>),
    (b_index, b_version): &(usize, Option<String>),
) -> Ordering {
    match (a_version, b_version) {
        (Some(a), Some(b)) => ranking_compare(registry, a, b)
            .map(|ord| ord.reverse())
            .unwrap_or(Ordering::Equal)
            .then_with(|| a_index.cmp(b_index)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a_index.cmp(b_index),
    }
}

/// Rank candidates in segment order: anchor entries stay fixed at their written positions,
/// and each run of non-anchor entries between anchors is ranked by version (highest first,
/// known before unknown, equal/incomparable and unknown by their original index). Anchor
/// entries are never compared by version.
pub(crate) fn rank_anchored(
    registry: RegistryType,
    entries: &[(usize, Option<String>, bool)],
) -> Vec<usize> {
    let mut ranked = Vec::with_capacity(entries.len());
    let mut segment: Vec<(usize, Option<String>)> = Vec::new();
    for (index, version, anchor) in entries {
        if *anchor {
            segment.sort_unstable_by(|a, b| compare_ranked(registry, a, b));
            ranked.extend(segment.drain(..).map(|(index, _)| index));
            ranked.push(*index);
        } else {
            segment.push((*index, version.clone()));
        }
    }
    segment.sort_unstable_by(|a, b| compare_ranked(registry, a, b));
    ranked.extend(segment.into_iter().map(|(index, _)| index));
    ranked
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

fn candidates_fingerprint(
    registry: RegistryType,
    candidates: &[RankCandidate<'_>],
    local_present: bool,
) -> u64 {
    let mut hasher = DefaultHasher::new();
    // Domain separator so a future fingerprint change cannot collide with this one.
    "rank_candidates".hash(&mut hasher);
    registry.hash(&mut hasher);
    candidates.len().hash(&mut hasher);
    for candidate in candidates {
        candidate.name.hash(&mut hasher);
        candidate.url.hash(&mut hasher);
        candidate.anchor.hash(&mut hasher);
    }
    local_present.hash(&mut hasher);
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
        RegistryType::Apk => config.apk.proxy_timeout,
        RegistryType::Openwrt => config.openwrt.proxy_timeout,
        RegistryType::Cpan => config.cpan.proxy_timeout,
        RegistryType::Composer => config.composer.proxy_timeout,
        RegistryType::HuggingFace => config.hf.proxy_timeout,
    }
}

fn record_selection(registry: RegistryType, ranked: &[usize]) {
    let outcome = match ranked.first() {
        None => "none",
        Some(0) => "winner",
        Some(_) => "fallback",
    };
    UPSTREAM_SELECTION_TOTAL
        .with_label_values(&[registry.as_str(), outcome])
        .inc();
}

async fn compute_rank_candidates<F, Fut>(
    registry: RegistryType,
    candidates: &[RankCandidate<'_>],
    local_present: bool,
    probe: &F,
) -> Result<Vec<usize>, crate::upstream_client::Refusal>
where
    F: Fn(usize, String) -> Fut,
    Fut: Future<Output = Result<ProbeOutcome, UpstreamError>>,
{
    let mut pending = FuturesUnordered::new();
    for (index, candidate) in candidates.iter().enumerate() {
        if let Some(url) = candidate.url {
            let future = probe(index, url.to_string());
            let anchor = candidate.anchor;
            pending.push(async move { (index, anchor, future.await) });
        }
    }
    let mut entries: Vec<(usize, Option<String>, bool)> = Vec::new();
    if local_present {
        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.url.is_none() {
                // The local source is always an anchor: its position is its source-order slot.
                entries.push((index, None, true));
            }
        }
    }
    while let Some((index, anchor, result)) = pending.next().await {
        match result {
            Err(UpstreamError::Refused(refusal)) => return Err(refusal),
            Err(_) => {}
            Ok(ProbeOutcome::Missing | ProbeOutcome::Failed) => {}
            Ok(ProbeOutcome::Unknown) => entries.push((index, None, anchor)),
            Ok(ProbeOutcome::Versions(versions)) => {
                let best = if anchor {
                    None
                } else {
                    ranking_max(registry, &versions)
                };
                entries.push((index, best, anchor));
            }
        }
    }
    entries.sort_unstable_by_key(|(index, _, _)| *index);
    Ok(rank_anchored(registry, &entries))
}

/// Rank candidate sources of "registry" for "coordinate" under the anchored model.
///
/// Every candidate with a URL is probed concurrently (local candidates with no URL are never
/// probed); "Missing"/"Failed" candidates are excluded, "Unknown" is kept as an unknown
/// version, and a guard refusal ("Err(UpstreamError::Refused)") is final and never cached.
/// Anchor candidates stay fixed at their source-order position; between anchors, non-anchor
/// candidates sort by highest version (known before unknown, ties by candidate index).
/// The local candidate is included at its anchor position only when "local_present" is true.
/// The returned indices are positions in "candidates", in ranked order. Empty input returns
/// empty. Rankings are cached under TTL + capacity + single-flight in "state.upstream_ranks";
/// the fingerprint covers registry, the candidate names/URLs/anchor flags and "local_present".
#[allow(clippy::too_many_arguments)]
pub(crate) async fn rank_candidates<F, Fut>(
    state: &AppState,
    registry: RegistryType,
    coordinate: &str,
    candidates: &[RankCandidate<'_>],
    local_present: bool,
    ttl: Duration,
    negative_ttl: Duration,
    probe: F,
) -> Result<Vec<usize>, UpstreamError>
where
    F: Fn(usize, String) -> Fut,
    Fut: Future<Output = Result<ProbeOutcome, UpstreamError>>,
{
    let count = candidates.len();
    if count == 0 {
        record_selection(registry, &[]);
        return Ok(Vec::new());
    }
    let fingerprint = candidates_fingerprint(registry, candidates, local_present);
    let key = RankKey {
        registry,
        coordinate: coordinate.to_string(),
    };
    if let Some(ranked) = state.upstream_ranks.lookup(&key, fingerprint, count) {
        record_selection(registry, &ranked);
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
                match compute_rank_candidates(registry, candidates, local_present, probe).await {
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
        None => match compute_rank_candidates(registry, candidates, local_present, &probe).await {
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
            record_selection(registry, &ranked);
            Ok(ranked)
        }
        RankOutcome::Refused(refusal) => {
            record_selection(registry, &[]);
            Err(UpstreamError::Refused(refusal))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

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

    fn rank_candidate<'a>(name: &'a str, url: Option<&'a str>, anchor: bool) -> RankCandidate<'a> {
        RankCandidate { name, url, anchor }
    }

    #[test]
    fn rank_anchored_sorts_within_segments_and_fixes_anchors() {
        let entries = vec![
            (0, Some("1.0.0".to_string()), false),
            (1, Some("2.0.0".to_string()), false),
            (2, None, true),
            (3, Some("3.0.0".to_string()), false),
            (4, Some("1.5.0".to_string()), false),
            (5, Some("9.0.0".to_string()), true),
            (6, None, false),
            (7, Some("2.0.0".to_string()), false),
        ];
        assert_eq!(
            rank_anchored(RegistryType::Npm, &entries),
            vec![1, 0, 2, 3, 4, 5, 7, 6]
        );
    }

    #[test]
    fn rank_anchored_ties_by_index_unknown_last_and_empty_input() {
        let entries = vec![
            (5, Some("1.0.0".to_string()), false),
            (2, Some("1.0.0".to_string()), false),
            (3, Some("1.0.0".to_string()), true),
            (7, None, false),
            (1, Some("2.0.0".to_string()), false),
        ];
        assert_eq!(
            rank_anchored(RegistryType::Docker, &entries),
            vec![2, 5, 3, 1, 7]
        );
        assert!(rank_anchored(RegistryType::Npm, &[]).is_empty());
    }

    #[test]
    fn rank_anchored_does_not_compare_across_anchors() {
        let entries = vec![
            (0, Some("1.0.0".to_string()), false),
            (1, Some("2.0.0".to_string()), false),
            (2, None, true),
            (3, Some("9.0.0".to_string()), false),
            (4, Some("3.0.0".to_string()), false),
        ];
        assert_eq!(
            rank_anchored(RegistryType::Npm, &entries),
            vec![1, 0, 2, 3, 4]
        );
    }

    #[tokio::test]
    async fn rank_candidates_ranks_segments_and_skips_probing_local() {
        let context = crate::test_helpers::create_test_context_with_config(|_| {});
        let candidates = [
            rank_candidate("a", Some("https://a.example"), false),
            rank_candidate("b", Some("https://b.example"), false),
            rank_candidate("local", None, true),
            rank_candidate("c", Some("https://c.example"), false),
            rank_candidate("d", Some("https://d.example"), false),
        ];
        let seen: Arc<std::sync::Mutex<Vec<(usize, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let probed = Arc::clone(&seen);
        let ranked = rank_candidates(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &candidates,
            true,
            Duration::from_secs(30),
            Duration::from_secs(5),
            move |index, url| {
                let probed = Arc::clone(&probed);
                async move {
                    probed.lock().unwrap().push((index, url));
                    Ok(match index {
                        0 => ProbeOutcome::Versions(vec!["1.0.0".to_string()]),
                        1 => ProbeOutcome::Versions(vec!["2.0.0".to_string()]),
                        3 => ProbeOutcome::Versions(vec!["3.0.0".to_string()]),
                        _ => ProbeOutcome::Versions(vec!["1.5.0".to_string()]),
                    })
                }
            },
        )
        .await
        .expect("ranked");
        assert_eq!(ranked, vec![1, 0, 2, 3, 4]);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "local must not be probed");
        assert!(seen.iter().all(|(index, _)| *index != 2));
        assert!(seen
            .iter()
            .any(|(index, url)| *index == 0 && url == "https://a.example"));
    }

    #[tokio::test]
    async fn rank_candidates_excludes_unavailable_and_honors_local_present() {
        let context = crate::test_helpers::create_test_context_with_config(|_| {});
        let candidates = [
            rank_candidate("a", Some("https://a.example"), false),
            rank_candidate("b", Some("https://b.example"), false),
            rank_candidate("local", None, true),
            rank_candidate("c", Some("https://c.example"), false),
        ];
        let ranked = rank_candidates(
            &context.state,
            RegistryType::Npm,
            "pkg",
            &candidates,
            true,
            Duration::from_secs(30),
            Duration::from_secs(5),
            |index: usize, _url: String| async move {
                Ok(match index {
                    0 => ProbeOutcome::Missing,
                    1 => ProbeOutcome::Failed,
                    3 => ProbeOutcome::Unknown,
                    _ => ProbeOutcome::Failed,
                })
            },
        )
        .await
        .expect("ranked");
        assert_eq!(ranked, vec![2, 3]);

        let ranked = rank_candidates(
            &context.state,
            RegistryType::Npm,
            "pkg2",
            &candidates,
            false,
            Duration::from_secs(30),
            Duration::from_secs(5),
            |index: usize, _url: String| async move {
                Ok(match index {
                    3 => ProbeOutcome::Unknown,
                    _ => ProbeOutcome::Missing,
                })
            },
        )
        .await
        .expect("ranked");
        assert_eq!(ranked, vec![3]);
    }

    #[tokio::test]
    async fn rank_candidates_keeps_ignore_version_upstream_at_its_anchor() {
        let context = crate::test_helpers::create_test_context_with_config(|_| {});
        let candidates = [
            rank_candidate("a", Some("https://a.example"), false),
            rank_candidate("mirror", Some("https://mirror.example"), true),
            rank_candidate("b", Some("https://b.example"), false),
            rank_candidate("c", Some("https://c.example"), false),
        ];
        let ranked = rank_candidates(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &candidates,
            false,
            Duration::from_secs(30),
            Duration::from_secs(5),
            |index: usize, _url: String| async move {
                Ok(match index {
                    0 => ProbeOutcome::Versions(vec!["1.0.0".to_string()]),
                    1 => ProbeOutcome::Versions(vec!["99.0.0".to_string()]),
                    2 => ProbeOutcome::Versions(vec!["2.0.0".to_string()]),
                    _ => ProbeOutcome::Versions(vec!["3.0.0".to_string()]),
                })
            },
        )
        .await
        .expect("ranked");
        assert_eq!(ranked, vec![0, 1, 3, 2]);
    }

    #[tokio::test]
    async fn rank_candidates_cache_is_keyed_by_candidate_identity() {
        let context = crate::test_helpers::create_test_context_with_config(|_| {});
        let calls = Arc::new(AtomicUsize::new(0));
        let candidates = [
            rank_candidate("a", Some("https://a.example"), false),
            rank_candidate("b", Some("https://b.example"), false),
        ];
        let make_probe = || {
            let calls = Arc::clone(&calls);
            move |index: usize, _url: String| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, AtomicOrdering::SeqCst);
                    Ok(if index == 0 {
                        ProbeOutcome::Versions(vec!["1.0.0".to_string()])
                    } else {
                        ProbeOutcome::Versions(vec!["2.0.0".to_string()])
                    })
                }
            }
        };
        let first = rank_candidates(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &candidates,
            false,
            Duration::from_secs(30),
            Duration::from_secs(5),
            make_probe(),
        )
        .await
        .expect("ranked");
        assert_eq!(first, vec![1, 0]);
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
        let second = rank_candidates(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &candidates,
            false,
            Duration::from_secs(30),
            Duration::from_secs(5),
            make_probe(),
        )
        .await
        .expect("cached");
        assert_eq!(second, vec![1, 0]);
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            2,
            "cache hit must not probe"
        );

        let anchor_variant = [
            rank_candidate("a", Some("https://a.example"), true),
            rank_candidate("b", Some("https://b.example"), false),
        ];
        let third = rank_candidates(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &anchor_variant,
            false,
            Duration::from_secs(30),
            Duration::from_secs(5),
            make_probe(),
        )
        .await
        .expect("ranked");
        assert_eq!(third, vec![0, 1]);
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            4,
            "changed candidate anchor must re-probe"
        );

        let fourth = rank_candidates(
            &context.state,
            RegistryType::Cargo,
            "serde",
            &candidates,
            true,
            Duration::from_secs(30),
            Duration::from_secs(5),
            make_probe(),
        )
        .await
        .expect("ranked");
        assert_eq!(fourth, vec![1, 0]);
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            6,
            "changed local_present must re-probe"
        );
    }

    #[tokio::test]
    async fn rank_candidates_refusal_is_final_and_not_cached() {
        let context = crate::test_helpers::create_test_context_with_config(|_| {});
        let candidates = [
            rank_candidate("a", Some("https://a.example"), false),
            rank_candidate("b", Some("https://b.example"), false),
        ];
        let calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let probe_calls = Arc::clone(&calls);
            let error = rank_candidates(
                &context.state,
                RegistryType::Cargo,
                "serde",
                &candidates,
                false,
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

    #[tokio::test]
    async fn rank_candidates_empty_input_and_zero_ttl() {
        let context = crate::test_helpers::create_test_context_with_config(|_| {});
        let empty = rank_candidates(
            &context.state,
            RegistryType::Cargo,
            "none",
            &[],
            true,
            Duration::from_secs(30),
            Duration::from_secs(5),
            |_index: usize, _url: String| async move { Ok(ProbeOutcome::Unknown) },
        )
        .await
        .expect("empty input");
        assert!(empty.is_empty());

        let candidates = [rank_candidate("a", Some("https://a.example"), false)];
        let calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let probe_calls = Arc::clone(&calls);
            let ranked = rank_candidates(
                &context.state,
                RegistryType::Cargo,
                "serde",
                &candidates,
                false,
                Duration::ZERO,
                Duration::ZERO,
                move |_index, _url| {
                    let probe_calls = Arc::clone(&probe_calls);
                    async move {
                        probe_calls.fetch_add(1, AtomicOrdering::SeqCst);
                        Ok(ProbeOutcome::Unknown)
                    }
                },
            )
            .await
            .expect("ranked");
            assert_eq!(ranked, vec![0]);
        }
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            2,
            "ttl 0 must not cache"
        );
    }
}
