// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Alpine APK registry — read-only pull-through proxy.
//!
//! Implements:
//!   GET  /apk/{repo}/{*path} — download a package or index from the configured upstream
//!   HEAD /apk/{repo}/{*path} — existence/size check of a cached object
//!
//! `[apk.proxies]` maps a local repository name to one or more upstream repository root URLs
//! (e.g. `https://dl-cdn.alpinelinux.org/alpine`). Branch, component and architecture are part
//! of the client path, not the repository name. There is no hosted publishing: writes are
//! refused, and every object is served from upstream, byte for byte.
//!
//! Caching: `.apk` packages are immutable and cached forever; metadata (such as
//! `APKINDEX.tar.gz`) is fresh for `apk.metadata_ttl` seconds and revalidated with the
//! validators the upstream sent (`If-None-Match` / `If-Modified-Since`, 304). Bytes are never
//! rewritten, recompressed or re-signed — the apk client verifies the `.SIGN.RSA.*` signature
//! inside `APKINDEX.tar.gz` itself.

use crate::config::registry::RepoProxyEntry;
use crate::config::UpstreamAuth;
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
use std::time::Duration;

/// Dashboard index: group stored `.apk` files by repository name.
pub const INDEX_PATTERN: (&str, &str) = ("apk/", ".apk");

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/apk/{repo}/{*path}",
        get(download)
            .head(check_exists)
            .fallback(|| async { method_not_allowed("GET, HEAD") }),
    )
}

fn package_key(repo: &str, path: &str) -> String {
    format!("apk/{repo}/{path}")
}

fn join_upstream(upstream: &str, path: &str) -> String {
    format!("{}/{}", upstream.trim_end_matches('/'), path)
}

/// The content type of an APK repository object: indexes are gzip archives, packages and
/// everything else are opaque bytes. The body is passed through unchanged.
fn content_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".apk") {
        "application/octet-stream"
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        "application/gzip"
    } else {
        "application/octet-stream"
    }
}

/// Whether `path` names an immutable `.apk` package (everything else is metadata).
fn is_package(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".apk")
}

/// Validate the repository name and the requested path.
///
/// Alpine repository paths contain only ASCII letters, digits and `-._+~/`. Percent-encoded
/// traversal is decoded by the router before this check, so `%2e%2e` arrives as `..` and is
/// refused here. Empty segments, `.`/`..`, absolute paths, hidden segments, control characters
/// and backslashes are refused, and the storage key is validated centrally.
fn validate_apk_path(repo: &str, path: &str) -> Result<(), &'static str> {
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
    let key = package_key(repo, path);
    if crate::validation::validate_storage_key(&key).is_err() {
        return Err("Invalid path");
    }
    Ok(())
}

/// Whether the cached metadata at `key` is still fresh under `apk.metadata_ttl`.
///
/// The body's write time dates the copy; a 304 confirmation records `checked` in the
/// validators sidecar without rewriting the (potentially large) index body, and that timestamp
/// keeps the copy fresh for the next window.
async fn metadata_fresh(state: &AppState, key: &str) -> bool {
    let ttl = state.config.apk.metadata_ttl;
    if ttl <= 0 {
        return false;
    }
    let modified = state
        .storage
        .stat(key)
        .await
        .map(|meta| meta.modified)
        .unwrap_or(0);
    if crate::cache_ttl::mutable_ref_fresh(true, ttl, Some(modified)) {
        return true;
    }
    match crate::registry::read_validators(&state.storage, key)
        .await
        .and_then(|validators| validators.checked)
    {
        Some(checked) => crate::cache_ttl::is_within_ttl(checked, ttl),
        None => false,
    }
}

/// Record a repo proxy pull in the same metrics, activity and audit streams the other
/// read-only proxies write.
fn record_package_pull(state: &AppState, display: &str, cache_hit: bool) {
    repo_pin::record_repo_pull(state, "apk", RegistryType::Apk, display, cache_hit);
}

fn ranked_repo_file<'a>(
    state: &'a AppState,
    repo: &str,
    path: &str,
    upstream: &'a repo_pin::RepoUpstream,
) -> crate::registry::RepoProxyFile<'a> {
    crate::registry::RepoProxyFile {
        state,
        registry: "apk",
        rt: RegistryType::Apk,
        display: format!("{repo}/{path}"),
        key: package_key(repo, path),
        url: join_upstream(&upstream.url, path),
        auth: upstream.auth.as_deref().map(UpstreamAuth::Basic),
        timeout_secs: state.config.apk.proxy_timeout,
        content_type: content_type(path),
        rate_limited_upstream: state
            .config
            .apk
            .upstream_429_retryable
            .then_some(upstream.url.as_str()),
        breaker_upstream: Some(upstream.url.as_str()),
    }
}

/// Upstream order for one requested object: configured order, with the upstream recorded as
/// the source of this object (or of the repository's latest served `APKINDEX.tar.gz`) moved to
/// the front. APK has no index generation to rank mirrors by, so everything else keeps the
/// written order and falls back one upstream at a time.
async fn upstream_order(
    state: &AppState,
    repo: &str,
    key: &str,
    upstreams: &[repo_pin::RepoUpstream],
) -> (Vec<usize>, Option<String>) {
    let recorded = crate::registry::recorded_origin(&state.storage, key).await;
    let latest = repo_pin::latest_served_index(&state.storage, RegistryType::Apk, repo)
        .await
        .map(|index| index.origin);
    let preferred = recorded.clone().or(latest);
    let mut order: Vec<usize> = (0..upstreams.len()).collect();
    repo_pin::prefer_recorded_origin(
        &mut order,
        upstreams,
        RegistryType::Apk,
        preferred.as_deref(),
    );
    (order, recorded)
}

/// Pull-through path for an immutable `.apk` package: cached forever, never re-fetched once
/// stored, with the digest quarantine of `[curation.apk]` on every serve (cache hit and miss).
async fn proxy_package(
    state: &AppState,
    repo: &str,
    entry: &RepoProxyEntry,
    path: &str,
) -> Response {
    let key = package_key(repo, path);
    let label = format!("{repo}/{path}");
    let upstreams = repo_pin::repo_upstreams(entry);
    let Some(first) = upstreams.first() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // A cached package is served without computing an upstream order: it is immutable and
    // may sit behind an active quarantine gate.
    if state.storage.get_reader(&key).await.is_ok() {
        let file = ranked_repo_file(state, repo, path, first);
        return match file.package_outcome(state.config.apk.max_file_size).await {
            Ok(response) => response,
            Err(error) => UpstreamMiss::of(&error).response("apk", &label),
        };
    }
    let (order, _) = upstream_order(state, repo, &key, &upstreams).await;
    let mut miss = UpstreamMiss::default();
    for index in order {
        let Some(upstream) = upstreams.get(index) else {
            continue;
        };
        let file = ranked_repo_file(state, repo, path, upstream);
        match file.package_outcome(state.config.apk.max_file_size).await {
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
    miss.response("apk", &label)
}

/// Pull-through path for metadata (`APKINDEX.tar.gz` and anything that is not an `.apk`):
/// fresh within `apk.metadata_ttl`, then revalidated conditionally against the upstream that
/// wrote the validators.
async fn proxy_metadata(
    state: &AppState,
    repo: &str,
    entry: &RepoProxyEntry,
    path: &str,
) -> Response {
    let key = package_key(repo, path);
    let label = format!("{repo}/{path}");
    let ctype = content_type(path);
    let cached = state.storage.get(&key).await.ok();
    if let Some(data) = &cached {
        if metadata_fresh(state, &key).await {
            record_package_pull(state, &label, true);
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
    let (order, recorded) = upstream_order(state, repo, &key, &upstreams).await;
    let retryable = state.config.apk.upstream_429_retryable;
    let timeout = Duration::from_secs(state.config.apk.proxy_timeout);
    let mut miss = UpstreamMiss::default();
    for index in order {
        let Some(upstream) = upstreams.get(index) else {
            continue;
        };
        let url = join_upstream(&upstream.url, path);
        let identity = crate::registry::origin_identity(RegistryType::Apk, &upstream.url);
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
        let scope =
            crate::circuit_breaker::BreakerScope::upstream(RegistryType::Apk, &upstream.url);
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
                    .with_label_values(&["apk"])
                    .inc();
                crate::metrics::PROXY_REVALIDATION_BYTES_SAVED_TOTAL
                    .with_label_values(&["apk"])
                    .inc_by(data.len() as u64);
                validators.checked = Some(crate::cache_ttl::now_unix());
                if !crate::skip_cache_write(&key) {
                    crate::registry::write_validators(&state.storage, &key, &validators).await;
                    repo_pin::record_origin_if_changed(&state.storage, &key, &upstream.url).await;
                }
                record_package_pull(state, &label, true);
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
                            state.repo_index.invalidate("apk");
                        }
                        Err(e) => {
                            tracing::warn!(
                                registry = "apk",
                                key = %key,
                                error = %e,
                                "failed to store upstream metadata"
                            );
                        }
                    }
                }
                record_package_pull(state, &label, false);
                return ServedMetadata::Current(data).response(ctype);
            }
            Err(crate::registry::ProxyError::Refused) => {
                if had_validators {
                    crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                        .with_label_values(&["apk"])
                        .inc();
                }
                return crate::upstream_client::refused_response();
            }
            Err(e) => {
                if had_validators {
                    crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                        .with_label_values(&["apk"])
                        .inc();
                }
                tracing::debug!(registry = "apk", url = %url, error = ?e, "apk metadata fetch failed");
                miss.record(&e);
            }
        }
    }
    if miss.open_key().is_some() {
        return miss.response("apk", &label);
    }
    match cached {
        Some(data) => {
            tracing::warn!(
                registry = "apk",
                path = label.as_str(),
                "all upstreams failed, serving stale cached metadata"
            );
            ServedMetadata::Stale(data).response(ctype)
        }
        None => miss.response("apk", &label),
    }
}

async fn download(
    State(state): State<AppState>,
    Path((repo, path)): Path<(String, String)>,
) -> Response {
    if !state.config.apk.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if validate_apk_path(&repo, &path).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(entry) = state.config.apk.proxies.get(&repo) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if is_package(&path) {
        proxy_package(&state, &repo, entry, &path).await
    } else {
        proxy_metadata(&state, &repo, entry, &path).await
    }
}

async fn check_exists(
    State(state): State<AppState>,
    Path((repo, path)): Path<(String, String)>,
) -> Response {
    if !state.config.apk.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if validate_apk_path(&repo, &path).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !state.config.apk.proxies.contains_key(&repo) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let key = package_key(&repo, &path);
    if is_package(&path) {
        let policy = crate::registry::repo_quarantine_policy(&state, "apk");
        if policy.0 != crate::digest_quarantine::QuarantineMode::Off {
            return crate::registry::repo_proxy_head(
                &state,
                "apk",
                &key,
                &policy,
                content_type(&path),
            )
            .await;
        }
    }
    let stored = state.storage.stat(&key).await;
    head_response(stored.map(|meta| meta.size), content_type(&path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::registry::RepoProxyEntry;
    use crate::test_helpers::{
        create_test_context_with_config, put_written_days_ago, send, TestContext,
    };
    use axum::http::Method;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const INDEX_PATH: &str = "v3.22/main/x86_64/APKINDEX.tar.gz";
    const PACKAGE_PATH: &str = "v3.22/main/x86_64/busybox-1.36.1-r29.apk";
    const INDEX_URL: &str = "/apk/alpine/v3.22/main/x86_64/APKINDEX.tar.gz";
    const PACKAGE_URL: &str = "/apk/alpine/v3.22/main/x86_64/busybox-1.36.1-r29.apk";

    async fn body_bytes(response: Response) -> Bytes {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
    }

    async fn asked(up: &MockServer, path: &str) -> usize {
        up.received_requests().await.map_or(0, |requests| {
            requests
                .into_iter()
                .filter(|request| request.url.path() == path)
                .count()
        })
    }

    fn context(uri: String, customize: impl FnOnce(&mut crate::config::Config)) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.apk.enabled = true;
            cfg.apk
                .proxies
                .insert("alpine".to_string(), RepoProxyEntry::Simple(uri));
            customize(cfg);
        })
    }

    #[test]
    fn validate_apk_path_accepts_alpine_paths_and_refuses_escapes() {
        for (repo, path) in [
            ("alpine", INDEX_PATH),
            ("alpine", PACKAGE_PATH),
            (
                "r",
                "edge/community/aarch64/libstdc++-12.2.1_git20220924-r4.apk",
            ),
            ("my_repo", "core/x86/foo_1.0+~rc1.apk"),
        ] {
            assert!(validate_apk_path(repo, path).is_ok(), "{repo}/{path}");
        }
        for (repo, path) in [
            ("", PACKAGE_PATH),
            ("a/b", PACKAGE_PATH),
            (".hidden", PACKAGE_PATH),
            ("alpine", ""),
            ("alpine", "/abs.apk"),
            ("alpine", "../x.apk"),
            ("alpine", "a/../b.apk"),
            ("alpine", "a//b.apk"),
            ("alpine", "a/"),
            ("alpine", "a\\b.apk"),
            ("alpine", "a%2e%2e/b.apk"),
            ("alpine", "a b.apk"),
            ("alpine", "a\nb.apk"),
            ("alpine", ".nora-meta/x.apk"),
            ("alpine", "a/./b.apk"),
            ("alpine", "v3.22/main/x86_64/busybox\u{7f}.apk"),
        ] {
            assert!(
                validate_apk_path(repo, path).is_err(),
                "{repo:?} {path:?} must be refused"
            );
        }
    }

    #[test]
    fn upstream_urls_and_content_types() {
        assert_eq!(
            join_upstream(
                "https://dl-cdn.alpinelinux.org/alpine/",
                "v3.22/main/x86_64/APKINDEX.tar.gz"
            ),
            "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64/APKINDEX.tar.gz"
        );
        assert_eq!(
            join_upstream("https://mirror.example/alpine", PACKAGE_PATH),
            format!("https://mirror.example/alpine/{PACKAGE_PATH}")
        );
        assert_eq!(
            content_type("v3.22/main/x86_64/APKINDEX.tar.gz"),
            "application/gzip"
        );
        assert_eq!(content_type(PACKAGE_PATH), "application/octet-stream");
        assert!(is_package(PACKAGE_PATH));
        assert!(!is_package("v3.22/main/x86_64/APKINDEX.tar.gz"));
    }

    #[test]
    fn apk_versions_compare_by_alpine_rules() {
        use crate::version_order::compare;
        use std::cmp::Ordering::{Equal, Greater, Less};
        let cases = [
            ("1.36.1-r0", "1.36.1-r29", Some(Less)),
            ("1.36.1-r29", "1.36.2-r0", Some(Less)),
            ("1.0_alpha1", "1.0_beta1", Some(Less)),
            ("1.0_beta1", "1.0_pre1", Some(Less)),
            ("1.0_pre1", "1.0_rc1", Some(Less)),
            ("1.0_rc1", "1.0", Some(Less)),
            ("1.0", "1.0_cvs1", Some(Less)),
            ("1.0_cvs1", "1.0_svn1", Some(Less)),
            ("1.0_svn1", "1.0_git1", Some(Less)),
            ("1.0_git1", "1.0_hg1", Some(Less)),
            ("1.0_hg1", "1.0_p1", Some(Less)),
            ("1.0_p1", "1.0_p2", Some(Less)),
            ("1.0", "1.0-r0", Some(Equal)),
            ("1:1.0", "2.0", Some(Greater)),
            ("abc", "1.0", None),
        ];
        for (a, b, expected) in cases {
            assert_eq!(compare(RegistryType::Apk, a, b), expected, "{a} vs {b}");
        }
    }

    #[tokio::test]
    async fn metadata_is_fresh_within_ttl_and_revalidates_after() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"new-index-bytes".to_vec()))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.metadata_ttl = 300);
        let key = format!("apk/alpine/{INDEX_PATH}");
        ctx.state.storage.put(&key, b"cached-index").await.unwrap();

        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/gzip"
        );
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            "no-cache",
            "verbatim metadata is revalidated, not served immutable"
        );
        assert_eq!(&body_bytes(resp).await[..], b"cached-index");
        assert_eq!(
            asked(&up, &format!("/{INDEX_PATH}")).await,
            0,
            "fresh metadata must not ask the upstream"
        );

        put_written_days_ago(&ctx, &key, b"stale-index", 1).await;
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"new-index-bytes");
        assert_eq!(asked(&up, &format!("/{INDEX_PATH}")).await, 1);
        assert_eq!(
            &ctx.state.storage.get(&key).await.unwrap()[..],
            b"new-index-bytes"
        );
        let head = send(&ctx.app, Method::HEAD, INDEX_URL, "").await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers().get("content-length").unwrap(), "15");
    }

    #[tokio::test]
    async fn metadata_304_serves_cached_copy_without_a_body() {
        use crate::registry::{write_validators, Validators};
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .and(header_exists("if-none-match"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.metadata_ttl = 0);
        let key = format!("apk/alpine/{INDEX_PATH}");
        ctx.state.storage.put(&key, b"cached-index").await.unwrap();
        write_validators(
            &ctx.state.storage,
            &key,
            &Validators {
                etag: Some("\"v1\"".to_string()),
                last_modified: None,
                checked: None,
            },
        )
        .await;
        let before = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["apk"])
            .get();
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"cached-index");
        let after = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["apk"])
            .get();
        assert!(after > before, "a 304 revalidation must be recorded");
        assert_eq!(asked(&up, &format!("/{INDEX_PATH}")).await, 1);
        let validators = crate::registry::read_validators(&ctx.state.storage, &key)
            .await
            .unwrap();
        assert!(validators.checked.is_some(), "304 must confirm the copy");
    }

    #[tokio::test]
    async fn apk_packages_cache_forever_without_rewriting_bytes() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"\x1f\x8b-pkg".to_vec()))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.metadata_ttl = 0);
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/octet-stream"
        );
        assert_eq!(&body_bytes(resp).await[..], b"\x1f\x8b-pkg");
        let key = format!("apk/alpine/{PACKAGE_PATH}");
        assert_eq!(
            &ctx.state.storage.get(&key).await.unwrap()[..],
            b"\x1f\x8b-pkg"
        );

        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"\x1f\x8b-pkg");
        assert_eq!(
            asked(&up, &format!("/{PACKAGE_PATH}")).await,
            1,
            ".apk is immutable and cached forever regardless of metadata_ttl"
        );
        let head = send(&ctx.app, Method::HEAD, PACKAGE_URL, "").await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers().get("content-length").unwrap(), "6");
    }

    #[tokio::test]
    async fn a_package_above_max_file_size_is_413_and_not_stored() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 16]))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.max_file_size = 4);
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("apk.max_file_size"), "{body}");
        let key = format!("apk/alpine/{PACKAGE_PATH}");
        assert!(
            ctx.state.storage.get(&key).await.is_err(),
            "an oversized package must not be stored"
        );
    }

    #[tokio::test]
    async fn writes_are_refused_and_unknown_repos_or_disabled_are_404() {
        let ctx = context("http://upstream.invalid".to_string(), |_| {});
        for request_method in [Method::PUT, Method::DELETE, Method::POST] {
            let resp = send(&ctx.app, request_method, PACKAGE_URL, "x").await;
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        }
        let resp = send(
            &ctx.app,
            Method::GET,
            "/apk/unknown/v3.22/main/x86_64/x.apk",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let disabled = create_test_context_with_config(|cfg| {
            cfg.apk.proxies.insert(
                "alpine".to_string(),
                RepoProxyEntry::Simple("http://upstream.invalid".to_string()),
            );
        });
        let resp = send(&disabled.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn encoded_traversal_is_refused_on_the_route() {
        let ctx = context("http://upstream.invalid".to_string(), |_| {});
        for uri in [
            "/apk/alpine/v3.22/%2e%2e/secret.apk",
            "/apk/alpine/%2e%2e/alpine/v3.22/x.apk",
            "/apk/alpine/v3.22/main/x86_64/..%2fx.apk",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    #[tokio::test]
    async fn upstream_429_follows_the_retryable_switch() {
        for (retryable, expected) in [
            (true, StatusCode::TOO_MANY_REQUESTS),
            (false, StatusCode::NOT_FOUND),
        ] {
            let up = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "7"))
                .mount(&up)
                .await;
            let ctx = context(up.uri(), move |cfg| {
                cfg.apk.upstream_429_retryable = retryable;
            });
            let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
            assert_eq!(resp.status(), expected, "retryable={retryable}");
            if retryable {
                assert_eq!(resp.headers().get("retry-after").unwrap(), "7");
            }
        }
    }

    #[tokio::test]
    async fn quarantine_holds_a_new_package_under_curation_apk() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"index".to_vec()))
            .mount(&up)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pkgbytes".to_vec()))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| {
            cfg.curation.apk.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
        });
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a new package must meet the apk quarantine, not deb's"
        );
        let head = send(&ctx.app, Method::HEAD, PACKAGE_URL, "").await;
        assert_eq!(head.status(), StatusCode::FORBIDDEN);

        // Metadata is never quarantined: the index must still flow.
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"index");
    }

    #[tokio::test]
    async fn multi_upstream_falls_back_in_order_and_keeps_index_and_package_on_one_source() {
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"index-from-second".to_vec()))
            .mount(&second)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pkg-from-second".to_vec()))
            .mount(&second)
            .await;
        let entry = RepoProxyEntry::Multiple(vec![
            RepoProxyEntry::Simple(first.uri()),
            RepoProxyEntry::Simple(second.uri()),
        ]);
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.apk.enabled = true;
            cfg.apk.metadata_ttl = 3600;
            cfg.apk.proxies.insert("alpine".to_string(), entry);
        });

        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"index-from-second");
        assert_eq!(asked(&first, &format!("/{INDEX_PATH}")).await, 1);
        assert_eq!(asked(&second, &format!("/{INDEX_PATH}")).await, 1);

        let index_key = format!("apk/alpine/{INDEX_PATH}");
        let origin = crate::registry::recorded_origin(&ctx.state.storage, &index_key)
            .await
            .expect("index origin recorded");
        assert_eq!(
            origin,
            crate::registry::origin_identity(RegistryType::Apk, &second.uri())
        );
        let latest = repo_pin::latest_served_index(&ctx.state.storage, RegistryType::Apk, "alpine")
            .await
            .expect("APKINDEX is a served repo index");
        assert_eq!(latest.key, index_key);
        assert_eq!(latest.origin, origin);

        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"pkg-from-second");
        assert_eq!(
            asked(&first, &format!("/{PACKAGE_PATH}")).await,
            0,
            "the package follows the upstream that served the index"
        );
        assert_eq!(asked(&second, &format!("/{PACKAGE_PATH}")).await, 1);
    }
}
