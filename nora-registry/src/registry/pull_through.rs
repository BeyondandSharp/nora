// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Shared read-only pull-through proxy for repository-routed formats (Alpine APK, OpenWrt opkg).
//!
//! Each format supplies a [`PullThroughSpec`] (route, package suffix, index file names,
//! Content-Type suffixes, registry identity) and its [`PullThroughSettings`]; this module owns
//! the common behavior:
//!
//! - `GET`/`HEAD /{registry}/{repo}/{*path}` mapped to `{upstream}/{path}`, writes refused `405`;
//! - immutable packages cached forever, metadata fresh within `metadata_ttl` and revalidated
//!   with the upstream's validators (`304` keeps the cached body, `If-None-Match` /
//!   `If-Modified-Since`);
//! - bytes passed through unchanged, with `.apk`/`.ipk` size limits (`413`, not stored),
//!   upstream `429` handling, digest quarantine on packages, and configured-order multi-upstream
//!   fallback with recorded-origin affinity (no version ranking: these indexes have no
//!   repository generation).

use crate::config::registry::RepoProxyEntry;
use crate::config::{Config, UpstreamAuth};
use crate::registry::repo_pin;
use crate::registry::{
    head_response, method_not_allowed, Revalidation, ServedMetadata, UpstreamMiss, Validators,
};
use crate::registry_type::RegistryType;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::collections::BTreeMap;
use std::time::Duration;

/// Static description of one repository-routed pull-through format.
#[derive(Clone, Copy)]
pub(crate) struct PullThroughSpec {
    /// Registry label used in storage keys, metrics, `.nora-origins` and quarantine policy.
    pub registry: &'static str,
    /// The registry type for activity, audit, source recording and cache indexes.
    pub rt: RegistryType,
    /// Axum route pattern, e.g. `/apk/{repo}/{*path}`.
    pub route: &'static str,
    /// Package extension (`.apk`, `.ipk`): immutable, cached forever, size-limited, quarantined.
    pub package_suffix: &'static str,
    /// Metadata suffixes served as `application/gzip`; all other objects are opaque bytes.
    pub gzip_suffixes: &'static [&'static str],
    /// Index file base names; a served repository index for `latest_served_index` and GC.
    pub index_files: &'static [&'static str],
}

/// The effective settings of one pull-through format for a request.
pub(crate) struct PullThroughSettings<'a> {
    pub enabled: bool,
    pub max_file_size: u64,
    pub proxy_timeout: u64,
    pub metadata_ttl: i64,
    pub upstream_429_retryable: bool,
    pub proxies: &'a BTreeMap<String, RepoProxyEntry>,
}

/// A pull-through registry format: only its static spec and config accessor differ.
pub(crate) trait PullThroughFormat: Send + Sync + 'static {
    const SPEC: PullThroughSpec;
    fn settings(config: &Config) -> PullThroughSettings<'_>;
}

/// The router for a pull-through format: read-only GET/HEAD, writes `405 Allow: GET, HEAD`.
pub(crate) fn routes<F: PullThroughFormat>() -> Router<AppState> {
    Router::new().route(
        F::SPEC.route,
        get(download::<F>)
            .head(check_exists::<F>)
            .fallback(|| async { method_not_allowed("GET, HEAD") }),
    )
}

fn package_key(spec: &PullThroughSpec, repo: &str, path: &str) -> String {
    format!("{}/{repo}/{path}", spec.registry)
}

pub(crate) fn join_upstream(upstream: &str, path: &str) -> String {
    format!("{}/{}", upstream.trim_end_matches('/'), path)
}

/// The content type of a repository object: packages and everything else are opaque bytes,
/// index archives are gzip. The body is passed through unchanged.
pub(crate) fn content_type(spec: &PullThroughSpec, path: &str) -> &'static str {
    if is_package(spec, path) {
        return "application/octet-stream";
    }
    let lower = path.to_ascii_lowercase();
    if spec
        .gzip_suffixes
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        "application/gzip"
    } else {
        "application/octet-stream"
    }
}

/// Whether `path` names an immutable package (everything else is metadata).
pub(crate) fn is_package(spec: &PullThroughSpec, path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(spec.package_suffix)
}

/// Whether a repository-relative path is one of the format's served index files.
pub(crate) fn is_repo_index_key(spec: &PullThroughSpec, rest: &str) -> bool {
    spec.index_files
        .iter()
        .any(|name| rest == *name || rest.ends_with(&format!("/{name}")))
}

/// Whether a storage key's file name is one of the format's index files.
pub(crate) fn is_index_key(spec: &PullThroughSpec, key: &str) -> bool {
    let filename = key.rsplit('/').next().unwrap_or(key);
    spec.index_files.contains(&filename)
}

/// Validate the repository name and the requested path.
///
/// Repository paths contain only ASCII letters, digits and `-._+~/`. Percent-encoded traversal
/// is decoded by the router before this check, so `%2e%2e` arrives as `..` and is refused here.
/// Empty segments, `.`/`..`, absolute paths, hidden segments, control characters and backslashes
/// are refused, and the storage key is validated centrally.
pub(crate) fn validate_path(
    spec: &PullThroughSpec,
    repo: &str,
    path: &str,
) -> Result<(), &'static str> {
    let repo_ok = !repo.is_empty()
        && repo.is_ascii()
        && !repo.starts_with('.')
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'~'));
    if !repo_ok {
        return Err("Invalid repository name");
    }
    if path.is_empty()
        || !path.is_ascii()
        || path.starts_with('/')
        || path.contains("..")
        || path.contains('\\')
        || path.bytes().any(|b| b.is_ascii_control())
    {
        return Err("Invalid path");
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'+' | b'~' | b'/'))
    {
        return Err("Invalid path");
    }
    if path.split('/').any(|segment| {
        segment.is_empty() || segment == "." || segment == ".." || segment.starts_with('.')
    }) {
        return Err("Invalid path");
    }
    let key = package_key(spec, repo, path);
    if crate::validation::validate_storage_key(&key).is_err() {
        return Err("Invalid path");
    }
    Ok(())
}

/// Whether the cached metadata at `key` is still fresh under `metadata_ttl`.
///
/// The body's write time dates the copy; a 304 confirmation records `checked` in the
/// validators sidecar without rewriting the (potentially large) index body, and that timestamp
/// keeps the copy fresh for the next window.
async fn metadata_fresh(state: &AppState, metadata_ttl: i64, key: &str) -> bool {
    if metadata_ttl <= 0 {
        return false;
    }
    let modified = state
        .storage
        .stat(key)
        .await
        .map(|meta| meta.modified)
        .unwrap_or(0);
    if crate::cache_ttl::mutable_ref_fresh(true, metadata_ttl, Some(modified)) {
        return true;
    }
    match crate::registry::read_validators(&state.storage, key)
        .await
        .and_then(|validators| validators.checked)
    {
        Some(checked) => crate::cache_ttl::is_within_ttl(checked, metadata_ttl),
        None => false,
    }
}

/// Record a repo proxy pull in the same metrics, activity and audit streams the other
/// read-only proxies write.
fn record_repo_pull(
    state: &AppState,
    spec: &PullThroughSpec,
    display: &str,
    cache_hit: bool,
    source_name: &str,
) {
    repo_pin::record_repo_pull(
        state,
        spec.registry,
        spec.rt,
        display,
        cache_hit,
        source_name,
    );
}

fn ranked_repo_file<'a>(
    state: &'a AppState,
    spec: &PullThroughSpec,
    settings: &PullThroughSettings<'_>,
    repo: &str,
    path: &str,
    upstream: &'a repo_pin::RepoUpstream,
) -> crate::registry::RepoProxyFile<'a> {
    crate::registry::RepoProxyFile {
        state,
        registry: spec.registry,
        rt: spec.rt,
        display: format!("{repo}/{path}"),
        key: package_key(spec, repo, path),
        url: join_upstream(&upstream.url, path),
        auth: upstream.auth.as_deref().map(UpstreamAuth::Basic),
        timeout_secs: settings.proxy_timeout,
        content_type: content_type(spec, path),
        rate_limited_upstream: settings
            .upstream_429_retryable
            .then_some(upstream.url.as_str()),
        breaker_upstream: Some(upstream.url.as_str()),
        source_name: crate::sources::source_name_for_upstream(
            &state.config,
            spec.rt,
            &upstream.url,
        ),
    }
}

/// Upstream order for one requested object: configured order, with the upstream recorded as
/// the source of this object (or of the repository's latest served index) moved to the front.
/// These indexes carry no repository generation to rank mirrors by, so everything else keeps
/// the written order and falls back one upstream at a time.
async fn upstream_order(
    state: &AppState,
    spec: &PullThroughSpec,
    repo: &str,
    key: &str,
    upstreams: &[repo_pin::RepoUpstream],
) -> (Vec<usize>, Option<String>) {
    let recorded = crate::registry::recorded_origin(&state.storage, key).await;
    let latest = repo_pin::latest_served_index(&state.storage, spec.rt, repo)
        .await
        .map(|index| index.origin);
    let preferred = recorded.clone().or(latest);
    let mut order: Vec<usize> = (0..upstreams.len()).collect();
    repo_pin::prefer_recorded_origin(&mut order, upstreams, spec.rt, preferred.as_deref());
    (order, recorded)
}

/// Pull-through path for an immutable package: cached forever, never re-fetched once stored,
/// with the digest quarantine of this format's curation section on every serve (cache hit and
/// miss).
async fn proxy_package(
    state: &AppState,
    spec: &PullThroughSpec,
    settings: &PullThroughSettings<'_>,
    repo: &str,
    entry: &RepoProxyEntry,
    path: &str,
) -> Response {
    let key = package_key(spec, repo, path);
    let label = format!("{repo}/{path}");
    let upstreams = repo_pin::repo_upstreams(entry);
    let Some(first) = upstreams.first() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // A cached package is served without computing an upstream order: it is immutable and
    // may sit behind an active quarantine gate.
    if state.storage.get_reader(&key).await.is_ok() {
        let file = ranked_repo_file(state, spec, settings, repo, path, first);
        return match file.package_outcome(settings.max_file_size).await {
            Ok(response) => response,
            Err(error) => UpstreamMiss::of(&error).response(spec.registry, &label),
        };
    }
    let (order, _) = upstream_order(state, spec, repo, &key, &upstreams).await;
    let mut miss = UpstreamMiss::default();
    for index in order {
        let Some(upstream) = upstreams.get(index) else {
            continue;
        };
        let file = ranked_repo_file(state, spec, settings, repo, path, upstream);
        match file.package_outcome(settings.max_file_size).await {
            Ok(response) => {
                if response.status() == StatusCode::NOT_FOUND {
                    // The upstream's body broke off before it could be stored; try the next.
                    miss.record(&crate::registry::ProxyError::Network(
                        "upstream package download broke off".to_string(),
                    ));
                    continue;
                }
                return response;
            }
            Err(crate::registry::ProxyError::Refused) => {
                return crate::upstream_client::refused_response()
            }
            Err(error) => miss.record(&error),
        }
    }
    miss.response(spec.registry, &label)
}

/// Pull-through path for metadata (every object that is not a package): fresh within
/// `metadata_ttl`, then revalidated conditionally against the upstream that wrote the
/// validators.
async fn proxy_metadata(
    state: &AppState,
    spec: &PullThroughSpec,
    settings: &PullThroughSettings<'_>,
    repo: &str,
    entry: &RepoProxyEntry,
    path: &str,
) -> Response {
    let key = package_key(spec, repo, path);
    let label = format!("{repo}/{path}");
    let ctype = content_type(spec, path);
    let cached = state.storage.get(&key).await.ok();
    if let Some(data) = &cached {
        if metadata_fresh(state, settings.metadata_ttl, &key).await {
            let source =
                crate::sources::source_name_for_cache(&state.storage, &state.config, spec.rt, &key)
                    .await
                    .unwrap_or_else(|| "local".to_string());
            record_repo_pull(state, spec, &label, true, &source);
            return ServedMetadata::Current(data.clone()).response(ctype);
        }
    }
    let upstreams = repo_pin::repo_upstreams(entry);
    if upstreams.is_empty() {
        return match cached {
            Some(data) => ServedMetadata::Stale(data).response(ctype),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let (order, recorded) = upstream_order(state, spec, repo, &key, &upstreams).await;
    let retryable = settings.upstream_429_retryable;
    let timeout = Duration::from_secs(settings.proxy_timeout);
    let mut miss = UpstreamMiss::default();
    for index in order {
        let Some(upstream) = upstreams.get(index) else {
            continue;
        };
        let url = join_upstream(&upstream.url, path);
        let identity = crate::registry::origin_identity(spec.rt, &upstream.url);
        let same_origin = recorded.as_deref() == Some(identity.as_str());
        // Validators only go to the source that wrote them (or when no source was recorded).
        let mut validators = if recorded.is_none() || same_origin {
            crate::registry::read_validators(&state.storage, &key)
                .await
                .unwrap_or_default()
        } else {
            Validators::default()
        };
        let had_validators = validators.is_some();
        let auth = upstream.auth.as_deref().map(UpstreamAuth::Basic);
        let scope = crate::circuit_breaker::BreakerScope::upstream(spec.rt, &upstream.url);
        let result = if retryable {
            crate::registry::proxy_fetch_conditional_refusals(
                &state.http_client,
                &url,
                timeout,
                auth,
                &validators,
                &state.circuit_breaker,
                scope,
            )
            .await
        } else {
            crate::registry::proxy_fetch_conditional(
                &state.http_client,
                &url,
                timeout,
                auth,
                &validators,
                &state.circuit_breaker,
                scope,
            )
            .await
        };
        match result {
            Ok(Revalidation::NotModified) => {
                let data = match state.storage.get(&key).await {
                    Ok(data) => data,
                    Err(_) => match &cached {
                        Some(data) => data.clone(),
                        None => return StatusCode::BAD_GATEWAY.into_response(),
                    },
                };
                crate::metrics::PROXY_UPSTREAM_304_TOTAL
                    .with_label_values(&[spec.registry])
                    .inc();
                crate::metrics::PROXY_REVALIDATION_BYTES_SAVED_TOTAL
                    .with_label_values(&[spec.registry])
                    .inc_by(data.len() as u64);
                validators.checked = Some(crate::cache_ttl::now_unix());
                if !crate::skip_cache_write(&key) {
                    crate::registry::write_validators(&state.storage, &key, &validators).await;
                    repo_pin::record_origin_if_changed(&state.storage, &key, &upstream.url).await;
                }
                let source =
                    crate::sources::source_name_for_upstream(&state.config, spec.rt, &upstream.url);
                record_repo_pull(state, spec, &label, true, &source);
                return ServedMetadata::Current(data).response(ctype);
            }
            Ok(Revalidation::Modified { body, validators }) => {
                let data = Bytes::from(body);
                if !crate::skip_cache_write(&key) {
                    match state.storage.put(&key, &data).await {
                        Ok(()) => {
                            let mut validators = validators;
                            validators.checked = Some(crate::cache_ttl::now_unix());
                            crate::registry::write_validators(&state.storage, &key, &validators)
                                .await;
                            repo_pin::record_origin_if_changed(&state.storage, &key, &upstream.url)
                                .await;
                            state.repo_index.invalidate(spec.registry);
                        }
                        Err(e) => {
                            tracing::warn!(
                                registry = spec.registry,
                                key = %key,
                                error = %e,
                                "failed to store upstream metadata"
                            );
                        }
                    }
                }
                let source =
                    crate::sources::source_name_for_upstream(&state.config, spec.rt, &upstream.url);
                record_repo_pull(state, spec, &label, false, &source);
                return ServedMetadata::Current(data).response(ctype);
            }
            Err(crate::registry::ProxyError::Refused) => {
                if had_validators {
                    crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                        .with_label_values(&[spec.registry])
                        .inc();
                }
                return crate::upstream_client::refused_response();
            }
            Err(e) => {
                if had_validators {
                    crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                        .with_label_values(&[spec.registry])
                        .inc();
                }
                tracing::debug!(registry = spec.registry, url = %url, error = ?e, "pull-through metadata fetch failed");
                miss.record(&e);
            }
        }
    }
    if miss.open_key().is_some() {
        return miss.response(spec.registry, &label);
    }
    match cached {
        Some(data) => {
            tracing::warn!(
                registry = spec.registry,
                path = label.as_str(),
                "all upstreams failed, serving stale cached metadata"
            );
            ServedMetadata::Stale(data).response(ctype)
        }
        None => miss.response(spec.registry, &label),
    }
}

async fn download<F: PullThroughFormat>(
    State(state): State<AppState>,
    Path((repo, path)): Path<(String, String)>,
) -> Response {
    let spec = F::SPEC;
    let settings = F::settings(&state.config);
    if !settings.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if validate_path(&spec, &repo, &path).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(entry) = settings.proxies.get(&repo) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if is_package(&spec, &path) {
        proxy_package(&state, &spec, &settings, &repo, entry, &path).await
    } else {
        proxy_metadata(&state, &spec, &settings, &repo, entry, &path).await
    }
}

async fn check_exists<F: PullThroughFormat>(
    State(state): State<AppState>,
    Path((repo, path)): Path<(String, String)>,
) -> Response {
    let spec = F::SPEC;
    let settings = F::settings(&state.config);
    if !settings.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if validate_path(&spec, &repo, &path).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !settings.proxies.contains_key(&repo) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let key = package_key(&spec, &repo, &path);
    if is_package(&spec, &path) {
        let policy = crate::registry::repo_quarantine_policy(&state, spec.registry);
        if policy.0 != crate::digest_quarantine::QuarantineMode::Off {
            return crate::registry::repo_proxy_head(
                &state,
                spec.registry,
                &key,
                &policy,
                content_type(&spec, &path),
            )
            .await;
        }
    }
    let stored = state.storage.stat(&key).await;
    head_response(stored.map(|meta| meta.size), content_type(&spec, &path))
}
