use crate::circuit_breaker::BreakerScope;
use crate::config::registry::RepoProxyEntry;
use crate::config::UpstreamAuth;
use crate::registry::{head_response, ServedMetadata};
use crate::registry_type::RegistryType;
use crate::storage::{Storage, StorageError};
use crate::upstream_client::UpstreamError;
use crate::upstream_select::{rank_candidates, ProbeOutcome, RankCandidate};
use crate::AppState;
use axum::body::Bytes;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::Digest;
use std::future::Future;
use std::time::Duration;

#[derive(Clone, PartialEq)]
pub(crate) struct Sha256Hex(String);

impl Sha256Hex {
    pub(crate) fn of(body: &[u8]) -> Self {
        Self(hex::encode(sha2::Sha256::digest(body)))
    }

    pub(crate) fn parse(hex: &str) -> Option<Self> {
        (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| Self(hex.to_string()))
    }
}

impl std::fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) enum RepoPath<'a> {
    Live(&'a str),
    Pinned(Sha256Hex, &'a str),
}

impl<'a> RepoPath<'a> {
    pub(crate) fn parse(path: &'a str) -> Option<Self> {
        let Some(pinned) = path.strip_prefix("@sha256:") else {
            return Some(Self::Live(path));
        };
        let (hex, rest) = pinned.split_once('/')?;
        let digest = Sha256Hex::parse(hex)?;
        (!rest.is_empty()).then_some(Self::Pinned(digest, rest))
    }
}

pub(crate) trait KeptIndex {
    fn key(&self, digest: &Sha256Hex) -> String;
    fn location(&self, digest: &Sha256Hex) -> String;
}

pub(crate) async fn keep(
    storage: &Storage,
    registry: &'static str,
    index: &impl KeptIndex,
    served: ServedMetadata,
    content_type: &'static str,
    origin: Option<&str>,
) -> Response {
    let digest = Sha256Hex::of(served.bytes());
    let key = index.key(&digest);
    // A copy is kept once; one that no longer matches its sha256 is written again, so the pin
    // this answer names serves.
    let kept = match storage.get(&key).await {
        Ok(body) if Sha256Hex::of(&body) == digest => Ok(()),
        _ => storage.put(&key, served.bytes()).await,
    };
    if kept.is_ok() {
        if let Some(origin) = origin {
            record_origin_if_changed(storage, &key, origin).await;
        }
    }
    let mut response = served.response(content_type);
    match kept {
        Ok(()) => {
            if let Ok(location) = header::HeaderValue::try_from(index.location(&digest)) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_LOCATION, location);
            }
        }
        Err(e) => {
            tracing::error!(registry, key = %key, error = %e, "failed to keep a served index by its sha256");
        }
    }
    response
}

pub(crate) async fn read_kept(
    storage: &Storage,
    registry: &'static str,
    index: &impl KeptIndex,
    digest: &Sha256Hex,
) -> Result<Option<Bytes>, Response> {
    let key = index.key(digest);
    let body = match storage.get(&key).await {
        Ok(body) => body,
        Err(StorageError::NotFound) => return Ok(None),
        Err(e) => {
            tracing::error!(registry, error = %e, key = %key, "failed to read a kept index");
            return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    };
    if Sha256Hex::of(&body) != *digest {
        tracing::error!(registry, key = %key, "kept index does not match its sha256");
        return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    Ok(Some(body))
}

/// `HEAD` of a kept index: what its `GET` answers, with no body. The copy is read and checked
/// as `GET` checks it; an index is small.
pub(crate) async fn head_kept(
    storage: &Storage,
    registry: &'static str,
    index: &impl KeptIndex,
    digest: &Sha256Hex,
    content_type: &'static str,
) -> Response {
    match read_kept(storage, registry, index, digest).await {
        Ok(kept) => head_response(kept.map(|body| body.len() as u64), content_type),
        Err(response) => response,
    }
}

pub(crate) fn immutable_response(content_type: &'static str, body: Bytes) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "max-age=31536000, immutable"),
        ],
        body,
    )
        .into_response()
}

// ============================================================================
// Multi-upstream repo proxying (highest_version path)
// ============================================================================

/// One upstream of a proxied rpm/deb repository, owned for the ranked path.
#[derive(Debug, Clone)]
pub(crate) struct RepoUpstream {
    pub(crate) url: String,
    pub(crate) auth: Option<String>,
    /// Effective source name (configured name or derived from the URL host), used as the
    /// ranked candidate identity.
    pub(crate) name: String,
    /// Anchor source (`ignore_version = true`): fixed at its written position and never
    /// compared by version.
    pub(crate) anchor: bool,
}

/// Every upstream of `entry`, in configured order.
pub(crate) fn repo_upstreams(entry: &RepoProxyEntry) -> Vec<RepoUpstream> {
    entry
        .entries()
        .into_iter()
        .map(|upstream| RepoUpstream {
            url: upstream.url().to_string(),
            auth: upstream.auth().map(str::to_string),
            name: upstream
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| crate::sources::default_source_name(upstream.url())),
            anchor: upstream.ignore_version(),
        })
        .collect()
}

/// The ranking lifetimes of a repo format's `metadata_ttl`: a non-positive TTL rejects every
/// ranking (no cache), and the negative window is capped at 30 seconds.
pub(crate) fn rank_ttls(metadata_ttl: i64) -> (Duration, Duration) {
    let ttl = if metadata_ttl > 0 {
        Duration::from_secs(metadata_ttl as u64)
    } else {
        Duration::ZERO
    };
    (ttl, ttl.min(Duration::from_secs(30)))
}

/// Rank `upstreams` for `coordinate`. A guard refusal is final (502); an empty ranking (every
/// candidate missing or failed its probe) falls back to the configured order so the request
/// itself can report the upstream answers or serve a stale copy.
pub(crate) async fn rank_repo_upstreams<F, Fut>(
    state: &AppState,
    rt: RegistryType,
    coordinate: &str,
    upstreams: &[RepoUpstream],
    ttl: Duration,
    negative_ttl: Duration,
    probe: F,
) -> Result<Vec<usize>, Response>
where
    F: Fn(usize, String) -> Fut,
    Fut: Future<Output = Result<ProbeOutcome, UpstreamError>>,
{
    // One upstream has no version to rank against: keep it without probing.
    if upstreams.len() <= 1 {
        return Ok((0..upstreams.len()).collect());
    }
    let candidates: Vec<RankCandidate<'_>> = upstreams
        .iter()
        .map(|u| RankCandidate {
            name: u.name.as_str(),
            url: Some(u.url.as_str()),
            anchor: u.anchor,
        })
        .collect();
    match rank_candidates(
        state,
        rt,
        coordinate,
        &candidates,
        false,
        ttl,
        negative_ttl,
        probe,
    )
    .await
    {
        Ok(ranked) if ranked.is_empty() => Ok((0..upstreams.len()).collect()),
        Ok(ranked) => Ok(ranked),
        Err(_) => Err(crate::upstream_client::refused_response()),
    }
}

/// Put the upstream named by a recorded origin identity first, keeping the rest of the ranking.
pub(crate) fn prefer_recorded_origin(
    order: &mut Vec<usize>,
    upstreams: &[RepoUpstream],
    rt: RegistryType,
    recorded: Option<&str>,
) {
    let Some(recorded) = recorded else {
        return;
    };
    if let Some(index) = upstreams
        .iter()
        .position(|u| crate::registry::origin_identity(rt, &u.url) == recorded)
    {
        order.retain(|&candidate| candidate != index);
        order.insert(0, index);
    }
}

/// Why a ranked fetch produced no body.
pub(crate) enum RankedFetchFailure {
    /// The egress guard refused a destination: final for the request, no fallback.
    Refused,
    /// The upstream answered with bytes that do not match the digest the index lists.
    DigestMismatch,
    /// Every candidate was asked; the aggregated miss says how to answer.
    Miss(crate::registry::UpstreamMiss),
}

/// Fetch `path` from `upstreams` in `order`, each candidate reporting to its own breaker and
/// 429 window. Returns the winning index and bytes, or why none was served.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_ranked_bytes(
    state: &AppState,
    rt: RegistryType,
    upstreams: &[RepoUpstream],
    order: &[usize],
    path: &str,
    expected: Option<&Sha256Hex>,
    on_429_retryable: bool,
    timeout_secs: u64,
) -> Result<(Bytes, usize), RankedFetchFailure> {
    let mut miss = crate::registry::UpstreamMiss::default();
    let on_429 = if on_429_retryable {
        crate::registry::On429::RateLimited
    } else {
        crate::registry::On429::NotFound
    };
    for &index in order {
        let Some(upstream) = upstreams.get(index) else {
            continue;
        };
        let url = format!("{}/{}", upstream.url.trim_end_matches('/'), path);
        let scope = BreakerScope::upstream(rt, &upstream.url);
        let result = crate::registry::proxy_fetch_on_429(
            &state.http_client,
            &url,
            Duration::from_secs(timeout_secs),
            upstream.auth.as_deref().map(UpstreamAuth::Basic),
            &state.circuit_breaker,
            scope,
            on_429,
        )
        .await;
        match result {
            Ok(data) => {
                let data = Bytes::from(data);
                if expected.is_some_and(|sha256| Sha256Hex::of(&data) != *sha256) {
                    tracing::debug!(registry = rt.as_str(), url = %url, "upstream bytes do not match the expected sha256");
                    return Err(RankedFetchFailure::DigestMismatch);
                }
                return Ok((data, index));
            }
            Err(crate::registry::ProxyError::Refused) => return Err(RankedFetchFailure::Refused),
            Err(error) => miss.record(&error),
        }
    }
    Err(RankedFetchFailure::Miss(miss))
}

/// Store a freshly fetched object and record the upstream that supplied it. Best effort: a
/// storage failure leaves the served answer intact, as the existing cache writes do.
pub(crate) async fn cache_served(
    state: &AppState,
    registry: &'static str,
    key: &str,
    data: &Bytes,
    origin: Option<&str>,
    immutable: bool,
) {
    if crate::storage::answer::unanswered_in_this_request() {
        return;
    }
    if immutable && state.storage.stat(key).await.is_some() {
        return;
    }
    match state.storage.put(key, data).await {
        Ok(()) => {
            if let Some(origin) = origin {
                record_origin_if_changed(&state.storage, key, origin).await;
            }
            state.repo_index.invalidate(registry);
        }
        Err(e) => {
            tracing::warn!(registry, key, error = %e, "failed to store upstream file");
        }
    }
}

/// Record the origin sidecar for `key`, rewriting it only when it does not already name the
/// bytes stored now as coming from `origin`.
pub(crate) async fn record_origin_if_changed(storage: &Storage, key: &str, origin: &str) {
    let registry = key.split('/').next().and_then(RegistryType::from_str_opt);
    let expected = match registry {
        Some(registry) => crate::registry::origin_identity(registry, origin),
        None => origin.to_string(),
    };
    if crate::registry::recorded_origin(storage, key)
        .await
        .as_deref()
        == Some(expected.as_str())
    {
        return;
    }
    if let Err(e) = crate::registry::record_origin(storage, key, origin).await {
        tracing::debug!(key = %key, error = %e, "failed to record cache provenance");
    }
}

/// Record a cached or freshly fetched repo file in the same metrics, activity and audit streams
/// the single-upstream `RepoProxyFile` writes.
pub(crate) fn record_repo_pull(
    state: &AppState,
    registry: &'static str,
    rt: RegistryType,
    display: &str,
    cache_hit: bool,
    source_name: &str,
) {
    use crate::activity_log::{ActionType, ActivityEntry};
    let (action, source, audit) = if cache_hit {
        state.metrics.record_cache_hit(registry);
        (ActionType::CacheHit, "CACHE", "cache_hit")
    } else {
        state.metrics.record_cache_miss(registry);
        (ActionType::ProxyFetch, "PROXY", "proxy_fetch")
    };
    state.metrics.record_download(registry);
    state.activity.push(ActivityEntry::new(
        action,
        display.to_string(),
        rt,
        source,
        source_name,
    ));
    state.audit.log(crate::audit::AuditEntry::new(
        audit, "proxy", "", registry, "",
    ));
}

/// The index cache key an origin sidecar names, when the object is a served repo index.
pub(crate) struct ServedIndex {
    pub(crate) key: String,
    /// The upstream identity recorded for it (`"<registry>:<normalized url>"`).
    pub(crate) origin: String,
}

/// The most recently recorded served index of `repo`: its cache key and recorded upstream.
pub(crate) async fn latest_served_index(
    storage: &Storage,
    registry: RegistryType,
    repo: &str,
) -> Option<ServedIndex> {
    let prefix = format!(
        "{}{}/{}/",
        crate::registry::ORIGINS_PREFIX,
        registry.as_str(),
        repo
    );
    let mut keys = storage.list_internal(&prefix).await.ok()?;
    keys.sort_unstable();
    let mut best: Option<(u64, String, String)> = None;
    for sidecar_key in keys {
        let Some(object_key) = sidecar_key.strip_prefix(crate::registry::ORIGINS_PREFIX) else {
            continue;
        };
        if !is_repo_index_key(registry, repo, object_key) {
            continue;
        }
        let Some(origin) = crate::registry::recorded_origin(storage, object_key).await else {
            continue;
        };
        let modified = storage
            .stat(&sidecar_key)
            .await
            .map(|meta| meta.modified)
            .unwrap_or(0);
        if best
            .as_ref()
            .is_none_or(|(best_modified, _, _)| modified >= *best_modified)
        {
            best = Some((modified, origin, object_key.to_string()));
        }
    }
    best.map(|(_, origin, key)| ServedIndex { key, origin })
}

fn is_repo_index_key(registry: RegistryType, repo: &str, key: &str) -> bool {
    let repo_prefix = format!("{}/{repo}/", registry.as_str());
    let Some(rest) = key.strip_prefix(&repo_prefix) else {
        return false;
    };
    match registry {
        RegistryType::Rpm => {
            rest.starts_with("repodata/") || rest.starts_with(".nora-meta/repomd/")
        }
        RegistryType::Deb => {
            rest.starts_with(".nora-meta/inrelease/")
                || matches!(rest, "InRelease" | "Release" | "Packages" | "Packages.gz")
                || ["/InRelease", "/Release", "/Packages", "/Packages.gz"]
                    .iter()
                    .any(|suffix| rest.ends_with(suffix))
                || rest.contains("/by-hash/")
        }
        RegistryType::Apk => crate::registry::apk::is_repo_index_key(rest),
        RegistryType::Openwrt => crate::registry::openwrt::is_repo_index_key(rest),
        _ => false,
    }
}
