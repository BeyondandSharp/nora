// Copyright (c) 2026 The Nora Authors
// SPDX-License-Identifier: MIT

//! Dart/Flutter pub registry proxy.
//!
//! Implements hosted pub repository endpoints from repository spec v2:
//!   GET /pub/api/packages?q={term}&page={page}         — package search
//!   GET /pub/api/packages/{package}                    — package metadata with versions
//!   GET /pub/api/packages/{package}/versions/{version} — version metadata
//!   GET /pub/api/packages/{package}/advisories         — security advisories
//!   GET /pub/packages/{package}/versions/{version}.tar.gz — package archive
//!
//! Client config:
//!   export PUB_HOSTED_URL=http://nora:4000/pub
//!   dart pub get

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::cache_ttl::is_within_ttl;
use crate::circuit_breaker::BreakerScope;
use crate::config::UpstreamAuth;
use crate::registry::{
    circuit_open_response, nora_base_url as nora_base_url_shared, proxy_fetch,
    proxy_fetch_conditional, read_validators, write_validators, ProxyError, Revalidation,
    Validators,
};
use crate::registry_type::RegistryType;
use crate::sources::{candidates_for_config, sources_for_config};
use crate::upstream_select::{
    probe_from_proxy_error, rank_candidates, ProbeOutcome, RankCandidate,
};
use crate::validation::validate_storage_key;
use crate::AppState;
use axum::{
    extract::{Path, RawQuery, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use percent_encoding::{utf8_percent_encode, AsciiSet, CONTROLS};
use serde_json::{Map, Value};
use sha2::Digest;
use std::time::Duration;

/// Storage prefix and file suffix for repo index scanning.
pub const INDEX_PATTERN: (&str, &str) = ("pub/", ".tar.gz");

const PUB_CONTENT_TYPE: &str = "application/vnd.pub.v2+json";
const PUB_ARCHIVE_CONTENT_TYPE: &str = "application/octet-stream";
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/pub/api/packages", get(search_packages))
        .route(
            "/pub/api/packages/{package}/advisories",
            get(package_advisories),
        )
        .route(
            "/pub/api/packages/{package}/versions/{version}",
            get(version_metadata),
        )
        .route("/pub/api/packages/{package}", get(package_listing))
        .route(
            "/pub/packages/{package}/versions/{archive}",
            get(download_archive),
        )
}

/// The package names a pub search query could name: every run of name characters in every key and
/// value of the query string, decoded as a form (`+` is a space, keys too) and lowercased, as pub
/// package names are. Whichever parameter the upstream reads its term from, and however the term is
/// qualified (`package:`, `dependency:`) or spelled, an internal name in it is seen.
fn search_names(raw_query: &str) -> Vec<String> {
    let decoded = match reqwest::Url::parse(&format!("http://query/?{raw_query}")) {
        Ok(url) => url
            .query_pairs()
            .map(|(key, value)| format!("{key} {value}"))
            .collect::<Vec<_>>()
            .join(" "),
        // Not parseable as a form: read it percent-decoded as a whole rather than not at all.
        Err(_) => percent_encoding::percent_decode_str(&raw_query.replace('+', " "))
            .decode_utf8_lossy()
            .into_owned(),
    };
    decoded
        .to_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

async fn search_packages(State(state): State<AppState>, RawQuery(raw_query): RawQuery) -> Response {
    let raw_query = raw_query.unwrap_or_default();
    // #68 namespace isolation: a search naming an internal namespace is never sent upstream (it
    // would disclose the name), nor answered from a stored upstream answer; the result is empty.
    if search_names(&raw_query).iter().any(|name| {
        crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::PubDart,
            name,
        )
    }) {
        return pub_json_response(br#"{"packages":[]}"#.to_vec());
    }
    let key = format!(
        "pub/search/{}.json",
        hex::encode(sha2::Sha256::digest(raw_query.as_bytes()))
    );

    let cached_data = state.storage.get(&key).await.ok();
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&key).await {
            if is_within_ttl(meta.modified, state.config.pub_dart.metadata_ttl) {
                return pub_json_response(data.to_vec());
            }
        }
    }

    let ups = pub_index_upstreams(&state);
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut attempts = PubAttempts::default();
    for up in &ups {
        let url = if raw_query.is_empty() {
            format!("{}/api/packages", up.base.trim_end_matches('/'))
        } else {
            format!(
                "{}/api/packages?{}",
                up.base.trim_end_matches('/'),
                raw_query
            )
        };
        match fetch_pub_api_at(
            &state,
            &url,
            up.auth.as_deref(),
            BreakerScope::upstream(RegistryType::PubDart, &up.base),
        )
        .await
        {
            Ok(data) => {
                let nora_base = pub_base_url(&state);
                let rewritten =
                    rewrite_search_response(&data, &nora_base, &up.base).unwrap_or(data);
                cache_bytes_with_origin(&state, key, rewritten.clone(), Some(up.base.as_str()))
                    .await;
                return pub_json_response(rewritten);
            }
            Err(e) => {
                tracing::debug!(error = ?e, upstream = %up.base, query = raw_query, "pub search upstream error");
                attempts.record(e);
            }
        }
    }
    if attempts.not_found {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(reg) = attempts.circuit_open {
        return circuit_open_response(&reg);
    }
    if let Some(ref data) = cached_data {
        if state.config.pub_dart.serve_stale {
            tracing::warn!(
                registry = "pub",
                query = raw_query,
                "Pub upstream error, serving stale search results"
            );
            return pub_stale_json_response(data.to_vec());
        }
    }
    StatusCode::BAD_GATEWAY.into_response()
}

async fn package_listing(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(package): Path<String>,
) -> Response {
    if !is_valid_pub_package_name(&package) {
        return pub_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_package",
            "Invalid pub package name",
        );
    }

    // Curation check. #733 serve-local: an internal-namespace package is operator-owned — skip
    // curation and serve any local copy below; block the upstream branch separately.
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::PubDart,
        &package,
    );
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            &headers,
            crate::curation::RegistryType::PubDart,
            &package,
            crate::curation::RequestVersion::Unspecified,
            None,
        ) {
            return response;
        }
    }

    let key = format!("pub/api/packages/{}.json", package);
    let cached_data = state.storage.get(&key).await.ok();
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&key).await {
            if is_within_ttl(meta.modified, state.config.pub_dart.metadata_ttl) {
                return pub_json_response(data.to_vec());
            }
        }
    }

    // #733: an internal-namespace package — serve any (stale) local copy, else block; never proxy.
    if internal {
        if let Some(ref data) = cached_data {
            return pub_json_response(data.to_vec());
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::PubDart,
            &package,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    let ups = pub_upstreams(&state);
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let recorded = crate::registry::recorded_origin(&state.storage, &key).await;
    let order = match pub_rank(&state, &package, &ups).await {
        Ok(order) => order,
        Err(_) => return crate::upstream_client::refused_response(),
    };
    if order.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut attempts = PubAttempts::default();
    for up in &order {
        let identity = crate::registry::origin_identity(RegistryType::PubDart, &up.base);
        let same_origin = recorded.as_deref() == Some(identity.as_str());
        let url = format!(
            "{}/api/packages/{}",
            up.base.trim_end_matches('/'),
            encode_segment(&package)
        );
        // Revalidate stale metadata with a conditional request when enabled (a cheap
        // 304 — pub.dev returns validators) and fall back to a full fetch otherwise.
        // Empty validators ⇒ no conditional headers ⇒ always a 200, which is also how
        // the first fetch captures validators for next time. Validators only go to the
        // source that wrote them.
        let validators = if state.config.pub_dart.revalidate && (recorded.is_none() || same_origin)
        {
            read_validators(&state.storage, &key)
                .await
                .unwrap_or_default()
        } else {
            Validators::default()
        };
        let had_validators = validators.is_some();
        let result = proxy_fetch_conditional(
            &state.http_client,
            &url,
            Duration::from_secs(state.config.pub_dart.proxy_timeout),
            up.auth.as_deref().map(UpstreamAuth::Basic),
            &validators,
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::PubDart, &up.base),
        )
        .await;
        match result {
            // Upstream unchanged — serve the cached (already-rewritten) body and bump
            // its freshness. No body downloaded.
            Ok(Revalidation::NotModified) => {
                let body = match state.storage.get(&key).await {
                    Ok(b) => b,
                    Err(_) => match &cached_data {
                        Some(b) => b.clone(),
                        None => return StatusCode::BAD_GATEWAY.into_response(),
                    },
                };
                crate::metrics::PROXY_UPSTREAM_304_TOTAL
                    .with_label_values(&["pub"])
                    .inc();
                crate::metrics::PROXY_REVALIDATION_BYTES_SAVED_TOTAL
                    .with_label_values(&["pub"])
                    .inc_by(body.len() as u64);
                let storage = state.storage.clone();
                let key_clone = key.clone();
                let bump = body.clone();
                let origin = Some(up.base.clone());
                state.cache_writes.spawn("pub", async move {
                    if storage.put(&key_clone, &bump).await.is_ok() {
                        if let Some(origin) = origin {
                            let _ =
                                crate::registry::record_origin(&storage, &key_clone, &origin).await;
                        }
                    }
                });
                return pub_json_response(body.to_vec());
            }
            // New body — rewrite, cache the rewritten body first, then persist the
            // fresh validators (body-before-sidecar ordering).
            Ok(Revalidation::Modified { body, validators }) => {
                let nora_base = pub_base_url(&state);
                let rewritten =
                    rewrite_package_response(&body, &nora_base, &package).unwrap_or(body);
                cache_bytes_with_origin(
                    &state,
                    key.clone(),
                    rewritten.clone(),
                    Some(up.base.as_str()),
                )
                .await;
                write_validators(&state.storage, &key, &validators).await;
                state.repo_index.invalidate("pub");
                return pub_json_response(rewritten);
            }
            Err(e) => {
                if had_validators {
                    crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                        .with_label_values(&["pub"])
                        .inc();
                }
                tracing::debug!(error = ?e, upstream = %up.base, package, "pub package upstream error");
                attempts.record(e);
            }
        }
    }
    if attempts.not_found {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(reg) = attempts.circuit_open {
        return circuit_open_response(&reg);
    }
    if let Some(ref data) = cached_data {
        if state.config.pub_dart.serve_stale {
            tracing::warn!(registry = "pub", package = %package, "Pub upstream error, serving stale package listing");
            return pub_stale_json_response(data.to_vec());
        }
    }
    StatusCode::BAD_GATEWAY.into_response()
}

async fn version_metadata(
    State(state): State<AppState>,
    Path((package, version)): Path<(String, String)>,
) -> Response {
    if !is_valid_pub_package_name(&package) || !is_valid_pub_version(&version) {
        return pub_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_version",
            "Invalid package name or version",
        );
    }

    let key = format!("pub/api/packages/{}/versions/{}.json", package, version);
    let cached_data = state.storage.get(&key).await.ok();
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&key).await {
            if is_within_ttl(meta.modified, state.config.pub_dart.metadata_ttl) {
                return pub_json_response(data.to_vec());
            }
        }
    }

    // #68 namespace isolation: an internal-namespace package's version metadata must
    // never be fetched upstream (dependency confusion). Serve any local copy (fresh
    // path returned above), else block — never proxy.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::PubDart,
        &package,
    ) {
        if let Some(ref data) = cached_data {
            return pub_json_response(data.to_vec());
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::PubDart,
            &package,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    let ups = pub_upstreams(&state);
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let order = match pub_rank(&state, &package, &ups).await {
        Ok(order) => order,
        Err(_) => return crate::upstream_client::refused_response(),
    };
    if order.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut attempts = PubAttempts::default();
    for up in &order {
        let url = format!(
            "{}/api/packages/{}/versions/{}",
            up.base.trim_end_matches('/'),
            encode_segment(&package),
            encode_segment(&version)
        );
        match fetch_pub_api_at(
            &state,
            &url,
            up.auth.as_deref(),
            BreakerScope::upstream(RegistryType::PubDart, &up.base),
        )
        .await
        {
            Ok(data) => {
                let nora_base = pub_base_url(&state);
                let rewritten =
                    rewrite_version_response(&data, &nora_base, &package).unwrap_or(data);
                cache_bytes_with_origin(&state, key, rewritten.clone(), Some(up.base.as_str()))
                    .await;
                return pub_json_response(rewritten);
            }
            Err(e) => {
                tracing::debug!(error = ?e, upstream = %up.base, package, version, "pub version upstream error");
                attempts.record(e);
            }
        }
    }
    if attempts.not_found {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(reg) = attempts.circuit_open {
        return circuit_open_response(&reg);
    }
    if let Some(ref data) = cached_data {
        if state.config.pub_dart.serve_stale {
            tracing::warn!(registry = "pub", package = %package, version = %version, "Pub upstream error, serving stale version metadata");
            return pub_stale_json_response(data.to_vec());
        }
    }
    StatusCode::BAD_GATEWAY.into_response()
}

async fn package_advisories(
    State(state): State<AppState>,
    Path(package): Path<String>,
) -> Response {
    if !is_valid_pub_package_name(&package) {
        return pub_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_package",
            "Invalid pub package name",
        );
    }

    let key = format!("pub/api/packages/{}/advisories.json", package);
    let cached_data = state.storage.get(&key).await.ok();
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&key).await {
            if is_within_ttl(meta.modified, state.config.pub_dart.metadata_ttl) {
                return pub_json_response(data.to_vec());
            }
        }
    }

    // #68 namespace isolation: an internal-namespace package's advisories must never
    // be fetched upstream (dependency confusion). Serve any local copy (fresh path
    // returned above), else block — never proxy.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::PubDart,
        &package,
    ) {
        if let Some(ref data) = cached_data {
            return pub_json_response(data.to_vec());
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::PubDart,
            &package,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    let ups = pub_upstreams(&state);
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let order = match pub_rank(&state, &package, &ups).await {
        Ok(order) => order,
        Err(_) => return crate::upstream_client::refused_response(),
    };
    if order.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut attempts = PubAttempts::default();
    for up in &order {
        let url = format!(
            "{}/api/packages/{}/advisories",
            up.base.trim_end_matches('/'),
            encode_segment(&package)
        );
        match fetch_pub_api_at(
            &state,
            &url,
            up.auth.as_deref(),
            BreakerScope::upstream(RegistryType::PubDart, &up.base),
        )
        .await
        {
            Ok(data) => {
                cache_bytes_with_origin(&state, key, data.clone(), Some(up.base.as_str())).await;
                return pub_json_response(data);
            }
            Err(e) => {
                tracing::debug!(error = ?e, upstream = %up.base, package, "pub advisories upstream error");
                attempts.record(e);
            }
        }
    }
    if attempts.not_found {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(reg) = attempts.circuit_open {
        return circuit_open_response(&reg);
    }
    if let Some(ref data) = cached_data {
        if state.config.pub_dart.serve_stale {
            tracing::warn!(registry = "pub", package = %package, "Pub upstream error, serving stale advisories");
            return pub_stale_json_response(data.to_vec());
        }
    }
    StatusCode::BAD_GATEWAY.into_response()
}

async fn download_archive(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((package, archive)): Path<(String, String)>,
) -> Response {
    let Some(version) = archive.strip_suffix(".tar.gz") else {
        return pub_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_version",
            "Invalid package archive name",
        );
    };

    if !is_valid_pub_package_name(&package) || !is_valid_pub_version(version) {
        return pub_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_version",
            "Invalid package name or version",
        );
    }

    // Extract publish date from cached metadata (works for both hosted and proxy)
    let publish_date = extract_pub_publish_date(
        &state.storage,
        &package,
        version,
        state.config.server.trust_upstream_dates,
    )
    .await;

    // Curation check. #733 serve-local: an internal-namespace package is operator-owned — skip
    // curation and serve any local copy below; block the upstream branch separately.
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::PubDart,
        &package,
    );
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            &headers,
            crate::curation::RegistryType::PubDart,
            &package,
            crate::curation::RequestVersion::Known(version.to_string()),
            publish_date,
        ) {
            return response;
        }
    }

    let key = format!("pub/packages/{}/versions/{}.tar.gz", package, version);

    // get_verified discharges the integrity witness at the serve site (compile-time
    // guarantee — see crate::verified). The .sha256 sidecar check below is kept: it
    // is the integrity check on S3 (storage pins are local-only).
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get_verified(&key).await);
    let cached = match cached {
        Some(outcome) => {
            use nora_registry::verified::{verified_body, GateOutcome};
            let data = match outcome {
                GateOutcome::Verified(blob) => verified_body(blob),
                GateOutcome::Unpinned(blob) => blob.into_inner(),
            };
            // Integrity verification (curation allowlist)
            if let Some(response) = crate::curation::verify_integrity(
                &state.curation().curation_engine,
                crate::curation::RegistryType::PubDart,
                &package,
                Some(version),
                &data,
            ) {
                return response;
            }
            match crate::registry::check_sidecar(&state.storage, &key, &data).await {
                crate::registry::Sidecar::Holds => Some(data),
                crate::registry::Sidecar::Differs { .. } => {
                    tracing::error!(package, version, "pub archive integrity check failed");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                // A copy NORA owns has nowhere else to come from: unavailable, its bytes not sent.
                // A proxied one is fetched again below and checked as on its first download.
                crate::registry::Sidecar::Unreadable(e) => {
                    if internal || !pub_has_upstream(&state) {
                        return crate::registry::local_copy_unreadable(
                            "pub",
                            &format!("{key}.sha256"),
                            &e,
                        );
                    }
                    tracing::warn!(package, version, error = %e, "pub archive sidecar unreadable, fetching the archive again");
                    None
                }
            }
        }
        None => None,
    };
    if let Some(data) = cached {
        let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
            state.config.curation.pub_dart.quarantine.as_ref().or(state
                .config
                .curation
                .quarantine
                .as_ref()),
            state
                .config
                .curation
                .pub_dart
                .quarantine_ttl
                .as_deref()
                .or(state.config.curation.quarantine_ttl.as_deref()),
        );
        if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
            &state.digest_store,
            "pub",
            &data,
            &q_mode,
            q_secs,
            "cache",
            crate::digest_quarantine::first_seen_seed(
                state.config.server.trust_upstream_dates,
                publish_date,
            ),
        ) {
            return resp;
        }

        // Range request: 206 Partial Content, or 416 when the client asks past the
        // end. The gates above ran on the whole object; the partial body itself
        // cannot be rehashed, so the client's own checksum covers it (#657).
        if let Some(response) = crate::registry::range::range_response(
            &state.storage,
            &[&key],
            &headers,
            data.len() as u64,
            PUB_ARCHIVE_CONTENT_TYPE,
            &[],
        )
        .await
        {
            if response.status() == StatusCode::PARTIAL_CONTENT {
                state.metrics.record_download("pub");
                state.metrics.record_cache_hit("pub");
            }
            return response;
        }

        state.metrics.record_download("pub");
        state.metrics.record_cache_hit("pub");
        let source = crate::sources::source_name_for_cache(
            &state.storage,
            &state.config,
            RegistryType::PubDart,
            &key,
        )
        .await
        .unwrap_or_else(|| "local".to_string());
        state.activity.push(ActivityEntry::new(
            ActionType::Pull,
            format!("{}@{}", package, version),
            crate::registry_type::RegistryType::PubDart,
            "LOCAL",
            &source,
        ));
        state
            .audit
            .log(AuditEntry::new("pull", "proxy", "", "pub", ""));
        return archive_response(data.to_vec());
    }

    // #733: an internal-namespace package with no local copy is never proxied upstream.
    if internal {
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("pub", &key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::PubDart,
            &package,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    let ups = pub_upstreams(&state);
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let order = match pub_rank(&state, &package, &ups).await {
        Ok(order) => order,
        Err(_) => return crate::upstream_client::refused_response(),
    };
    if order.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut attempts = PubAttempts::default();
    for up in &order {
        let encoded_version = encode_segment(version);
        let url = if up.base.contains("pub.dev") {
            format!(
                "{}/api/archives/{}-{}.tar.gz",
                up.base.trim_end_matches('/'),
                encode_segment(&package),
                encoded_version
            )
        } else {
            format!(
                "{}/packages/{}/versions/{}.tar.gz",
                up.base.trim_end_matches('/'),
                encode_segment(&package),
                encoded_version
            )
        };
        let result = proxy_fetch(
            &state.http_client,
            &url,
            Duration::from_secs(state.config.pub_dart.proxy_timeout),
            up.auth.as_deref().map(UpstreamAuth::Basic),
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::PubDart, &up.base),
        )
        .await;
        match result {
            Ok(data) => {
                // The allowlist's pinned integrity holds on the first download too, before anything is cached:
                // the cache-hit branch checks the same rule.
                if let Some(response) = crate::curation::verify_integrity(
                    &state.curation().curation_engine,
                    crate::curation::RegistryType::PubDart,
                    &package,
                    Some(version),
                    &data,
                ) {
                    return response;
                }
                let hash = hex::encode(sha2::Sha256::digest(&data));
                cache_bytes_with_origin(&state, key.clone(), data.clone(), Some(up.base.as_str()))
                    .await;
                cache_bytes(&state, format!("{}.sha256", key), hash.into_bytes()).await;
                state.repo_index.invalidate("pub");

                state.metrics.record_download("pub");
                state.metrics.record_cache_miss("pub");
                let source = crate::sources::source_name_for_upstream(
                    &state.config,
                    RegistryType::PubDart,
                    &up.base,
                );
                state.activity.push(ActivityEntry::new(
                    ActionType::Pull,
                    format!("{}@{}", package, version),
                    crate::registry_type::RegistryType::PubDart,
                    "PROXY",
                    &source,
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "pub", ""));

                let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                    state.config.curation.pub_dart.quarantine.as_ref().or(state
                        .config
                        .curation
                        .quarantine
                        .as_ref()),
                    state
                        .config
                        .curation
                        .pub_dart
                        .quarantine_ttl
                        .as_deref()
                        .or(state.config.curation.quarantine_ttl.as_deref()),
                );
                if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                    &state.digest_store,
                    "pub",
                    &data,
                    &q_mode,
                    q_secs,
                    &url,
                    crate::digest_quarantine::first_seen_seed(
                        state.config.server.trust_upstream_dates,
                        publish_date,
                    ),
                ) {
                    return resp;
                }
                return archive_response(data);
            }
            Err(e) => {
                tracing::debug!(error = ?e, upstream = %up.base, package, version, "pub archive upstream error");
                attempts.record(e);
            }
        }
    }
    if attempts.not_found {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(reg) = attempts.circuit_open {
        return circuit_open_response(&reg);
    }
    StatusCode::BAD_GATEWAY.into_response()
}

/// One configured pub upstream: its base URL and optional Basic credential.
#[derive(Clone)]
struct PubUpstream {
    base: String,
    auth: Option<String>,
}

fn pub_upstreams(state: &AppState) -> Vec<PubUpstream> {
    state
        .config
        .pub_dart
        .upstreams()
        .into_iter()
        .map(|entry| PubUpstream {
            base: entry.url().to_string(),
            auth: entry.auth().map(str::to_string),
        })
        .collect()
}

fn pub_has_upstream(state: &AppState) -> bool {
    pub_upstreams(state)
        .iter()
        .any(|up| !up.base.trim().is_empty())
}

/// Upstreams for requests without a single package coordinate (search): every non-explicit
/// source in effective source order.
fn pub_index_upstreams(state: &AppState) -> Vec<PubUpstream> {
    let ups = pub_upstreams(state);
    sources_for_config(&state.config, RegistryType::PubDart)
        .into_iter()
        .filter(|source| !source.explicit)
        .filter_map(|source| source.upstream_index)
        .filter_map(|index| ups.get(index))
        .filter(|up| !up.base.trim().is_empty())
        .cloned()
        .collect()
}

fn pub_rank_ttls(state: &AppState) -> (Duration, Duration) {
    let ttl = if state.config.pub_dart.metadata_ttl > 0 {
        Duration::from_secs(state.config.pub_dart.metadata_ttl as u64)
    } else {
        Duration::ZERO
    };
    (ttl, ttl.min(Duration::from_secs(30)))
}

#[derive(Default)]
struct PubAttempts {
    not_found: bool,
    circuit_open: Option<String>,
    failed: bool,
}

impl PubAttempts {
    fn record(&mut self, error: ProxyError) {
        match error {
            ProxyError::NotFound => self.not_found = true,
            ProxyError::CircuitOpen(key) => {
                if self.circuit_open.is_none() {
                    self.circuit_open = Some(key);
                }
            }
            _ => self.failed = true,
        }
    }
}

async fn fetch_pub_api_at(
    state: &AppState,
    url: &str,
    auth: Option<&str>,
    scope: BreakerScope<'_>,
) -> Result<Vec<u8>, ProxyError> {
    super::proxy_fetch_core(
        &state.http_client,
        url,
        Duration::from_secs(state.config.pub_dart.proxy_timeout),
        auth.map(UpstreamAuth::Basic),
        Some(("Accept", PUB_CONTENT_TYPE)),
        |response| async { response.bytes().await.map(|b| b.to_vec()) },
        &state.circuit_breaker,
        scope,
    )
    .await
}

fn pub_probe_versions(data: &[u8]) -> ProbeOutcome {
    let Ok(json) = serde_json::from_slice::<Value>(data) else {
        return ProbeOutcome::Unknown;
    };
    let Some(versions) = json.get("versions").and_then(|v| v.as_array()) else {
        return ProbeOutcome::Unknown;
    };
    ProbeOutcome::Versions(
        versions
            .iter()
            .filter_map(|entry| entry.get("version")?.as_str().map(str::to_string))
            .collect(),
    )
}

async fn pub_rank(
    state: &AppState,
    package: &str,
    ups: &[PubUpstream],
) -> Result<Vec<PubUpstream>, crate::upstream_client::UpstreamError> {
    let sources = candidates_for_config(&state.config, RegistryType::PubDart, package);
    let candidate_indices: Vec<Option<usize>> = sources
        .iter()
        .map(|source| {
            source
                .upstream_index
                .filter(|&index| ups.get(index).is_some_and(|up| !up.base.trim().is_empty()))
        })
        .collect();
    let present: Vec<usize> = candidate_indices
        .iter()
        .enumerate()
        .filter_map(|(i, index)| index.map(|_| i))
        .collect();
    if present.is_empty() {
        return Ok(Vec::new());
    }
    if present.len() == 1 {
        // One candidate: skip the probe; the fetch itself reports its outcome.
        return Ok(present
            .into_iter()
            .filter_map(|i| candidate_indices[i])
            .map(|index| ups[index].clone())
            .collect());
    }
    let cand_urls: Vec<Option<String>> = candidate_indices
        .iter()
        .map(|index| index.map(|i| ups[i].base.clone()))
        .collect();
    let cands: Vec<RankCandidate<'_>> = sources
        .iter()
        .enumerate()
        .map(|(i, source)| RankCandidate {
            name: &source.name,
            url: cand_urls[i].as_deref(),
            anchor: source.ignore_version || source.local,
        })
        .collect();
    let probe_auths: Vec<Option<String>> = candidate_indices
        .iter()
        .map(|index| index.and_then(|i| ups[i].auth.clone()))
        .collect();
    let (ttl, negative_ttl) = pub_rank_ttls(state);
    let package_owned = package.to_string();
    let ranked = rank_candidates(
        state,
        RegistryType::PubDart,
        package,
        &cands,
        false,
        ttl,
        negative_ttl,
        |index, base| {
            let state = state.clone();
            let auth = probe_auths.get(index).cloned().flatten();
            let package = package_owned.clone();
            async move {
                let url = format!(
                    "{}/api/packages/{}",
                    base.trim_end_matches('/'),
                    encode_segment(&package)
                );
                let scope = BreakerScope::upstream(RegistryType::PubDart, &base);
                match fetch_pub_api_at(&state, &url, auth.as_deref(), scope).await {
                    Ok(data) => Ok(pub_probe_versions(&data)),
                    Err(e) => probe_from_proxy_error(&e, &base),
                }
            }
        },
    )
    .await?;
    let indices = if ranked.is_empty() { present } else { ranked };
    Ok(indices
        .into_iter()
        .filter_map(|candidate| candidate_indices.get(candidate).copied().flatten())
        .map(|index| ups[index].clone())
        .collect())
}

async fn cache_bytes(state: &AppState, key: String, data: Vec<u8>) {
    cache_bytes_with_origin(state, key, data, None).await;
}

async fn cache_bytes_with_origin(
    state: &AppState,
    key: String,
    data: Vec<u8>,
    origin: Option<&str>,
) {
    if let Err(e) = state.storage.put(&key, &data).await {
        tracing::warn!(key = %key, error = %e, "pub: failed to cache proxy data");
        return;
    }
    if let Some(origin) = origin {
        let _ = crate::registry::record_origin(&state.storage, &key, origin).await;
    }
}

fn pub_json_response(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(PUB_CONTENT_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
        ],
        data,
    )
        .into_response()
}

fn pub_stale_json_response(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(PUB_CONTENT_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=0, must-revalidate"),
            ),
            (
                axum::http::header::HeaderName::from_static("x-nora-stale"),
                HeaderValue::from_static("true"),
            ),
        ],
        data,
    )
        .into_response()
}

fn archive_response(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(PUB_ARCHIVE_CONTENT_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            ),
            (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
        ],
        data,
    )
        .into_response()
}

fn pub_error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        }
    });
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PUB_CONTENT_TYPE),
        )],
        serde_json::to_vec(&body).unwrap_or_default(),
    )
        .into_response()
}

fn rewrite_package_response(data: &[u8], nora_base: &str, package: &str) -> Result<Vec<u8>, ()> {
    let mut json: Value = serde_json::from_slice(data).map_err(|e| {
        tracing::debug!(error = %e, package, "pub: failed to parse package response");
    })?;

    if let Some(latest) = json.get_mut("latest").and_then(|v| v.as_object_mut()) {
        rewrite_version_object(latest, nora_base, package, false);
    }
    if let Some(versions) = json.get_mut("versions").and_then(|v| v.as_array_mut()) {
        for version in versions {
            if let Some(obj) = version.as_object_mut() {
                rewrite_version_object(obj, nora_base, package, false);
            }
        }
    }

    serde_json::to_vec(&json).map_err(|e| {
        tracing::debug!(error = %e, package, "pub: failed to serialize package response");
    })
}

fn rewrite_version_response(data: &[u8], nora_base: &str, package: &str) -> Result<Vec<u8>, ()> {
    let mut json: Value = serde_json::from_slice(data).map_err(|e| {
        tracing::debug!(error = %e, package, "pub: failed to parse version response");
    })?;
    let Some(obj) = json.as_object_mut() else {
        return Err(());
    };
    rewrite_version_object(obj, nora_base, package, false);
    serde_json::to_vec(&json).map_err(|e| {
        tracing::debug!(error = %e, package, "pub: failed to serialize version response");
    })
}

fn rewrite_search_response(data: &[u8], nora_base: &str, proxy_url: &str) -> Result<Vec<u8>, ()> {
    let mut json: Value = serde_json::from_slice(data).map_err(|e| {
        tracing::debug!(error = %e, "pub: failed to parse search response");
    })?;

    if let Some(packages) = json.get_mut("packages").and_then(|v| v.as_array_mut()) {
        for package in packages {
            let Some(name) = package
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
            else {
                continue;
            };
            if let Some(latest) = package.get_mut("latest").and_then(|v| v.as_object_mut()) {
                rewrite_version_object(latest, nora_base, &name, true);
            }
        }
    }

    if let Some(next_url) = json.get("next_url").and_then(|v| v.as_str()) {
        let rewritten = rewrite_next_url(next_url, nora_base, proxy_url);
        json["next_url"] = Value::String(rewritten);
    }

    serde_json::to_vec(&json).map_err(|_| ())
}

fn rewrite_version_object(
    object: &mut Map<String, Value>,
    nora_base: &str,
    package: &str,
    include_search_urls: bool,
) {
    let Some(version) = object
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
    else {
        return;
    };
    let version = version.as_str();

    object.insert(
        "archive_url".to_string(),
        Value::String(nora_archive_url(nora_base, package, version)),
    );

    if include_search_urls && object.contains_key("package_url") {
        object.insert(
            "package_url".to_string(),
            Value::String(nora_package_url(nora_base, package)),
        );
    }
    if include_search_urls && object.contains_key("url") {
        object.insert(
            "url".to_string(),
            Value::String(nora_version_url(nora_base, package, version)),
        );
    }
}

fn rewrite_next_url(next_url: &str, nora_base: &str, proxy_url: &str) -> String {
    let upstream_prefix = format!("{}/api/packages", proxy_url.trim_end_matches('/'));
    let nora_prefix = format!("{}/api/packages", nora_base.trim_end_matches('/'));

    next_url
        .strip_prefix(&upstream_prefix)
        .filter(|suffix| super::upstream_url_ends(suffix.as_bytes()))
        .map(|suffix| format!("{}{}", nora_prefix, suffix))
        .unwrap_or_else(|| {
            tracing::warn!(
                next_url,
                expected_prefix = %upstream_prefix,
                "pub: next_url does not match expected upstream prefix, returning as-is"
            );
            next_url.to_string()
        })
}

fn nora_archive_url(nora_base: &str, package: &str, version: &str) -> String {
    format!(
        "{}/packages/{}/versions/{}.tar.gz",
        nora_base.trim_end_matches('/'),
        encode_segment(package),
        encode_segment(version)
    )
}

fn nora_package_url(nora_base: &str, package: &str) -> String {
    format!(
        "{}/api/packages/{}",
        nora_base.trim_end_matches('/'),
        encode_segment(package)
    )
}

fn nora_version_url(nora_base: &str, package: &str, version: &str) -> String {
    format!(
        "{}/api/packages/{}/versions/{}",
        nora_base.trim_end_matches('/'),
        encode_segment(package),
        encode_segment(version)
    )
}

/// Build NORA base URL with /pub prefix for URL rewriting.
fn pub_base_url(state: &AppState) -> String {
    format!("{}/pub", nora_base_url_shared(state))
}

fn encode_segment(value: &str) -> String {
    utf8_percent_encode(value, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Extract publish date from cached pub.dev package metadata.
///
/// Pub metadata JSON has a `versions` array, each with `published`:
/// ```json
/// { "versions": [{ "version": "1.0.0", "published": "2024-01-15T10:30:00.000Z" }] }
/// ```
async fn extract_pub_publish_date(
    storage: &crate::storage::Storage,
    package: &str,
    version: &str,
    trust_upstream: bool,
) -> Option<i64> {
    let meta_key = format!("pub/api/packages/{}.json", package);
    // #513: untrusted upstream dates → NORA cache mtime, never upstream published.
    if !trust_upstream {
        return crate::curation::extract_mtime_as_publish_date(storage, &meta_key).await;
    }
    let data = storage.get(&meta_key).await.ok()?;
    let json: serde_json::Value = serde_json::from_slice(&data).ok()?;
    let versions = json.get("versions")?.as_array()?;
    // A row names the version in its own spelling; pub compares versions by pub_semver's key.
    let wanted = crate::curation::curation_version(crate::curation::RegistryType::PubDart, version);
    for v in versions {
        let row = v.get("version")?.as_str()?;
        if crate::curation::curation_version(crate::curation::RegistryType::PubDart, row) == wanted
        {
            let date_str = v.get("published")?.as_str()?;
            return crate::curation::parse_iso8601_to_unix(date_str);
        }
    }
    None
}

fn is_valid_pub_package_name(name: &str) -> bool {
    // pub.dev's own rule (`exceptions.dart`): `[a-zA-Z_][a-zA-Z0-9_]*`, at most 64 characters —
    // a few packages it holds carry capitals, and the client asks for them as written.
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    let Some(first) = name.chars().next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() && first != '_' {
        return false;
    }
    name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_valid_pub_version(version: &str) -> bool {
    validate_storage_key(version).is_ok()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '_'))
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    /// The next page is the upstream's only under its own `/api/packages`: a longer segment,
    /// or a host that only starts like the upstream's, is not moved under NORA.
    #[test]
    fn a_next_page_only_starting_like_the_upstream_is_not_moved_under_nora() {
        let nora = "http://nora.test/pub";
        let proxy = "https://pub.example.dev";
        assert_eq!(
            rewrite_next_url("https://pub.example.dev/api/packages?page=2", nora, proxy),
            "http://nora.test/pub/api/packages?page=2"
        );
        for other in [
            "https://pub.example.dev/api/packages-evil?page=2",
            "https://pub.example.dev/api/packagesX/y",
            "https://pub.example.dev.evil.org/api/packages?page=2",
        ] {
            assert_eq!(rewrite_next_url(other, nora, proxy), other);
        }
    }

    #[test]
    fn search_names_reads_every_name_in_the_term() {
        let names = |query: &str| super::search_names(query);
        let reads = |query: &str| names(query).contains(&"corp_lib".to_string());
        for query in [
            "q=corp_lib",
            "page=2&q=CORP_Lib",
            "q=package:corp_lib",
            "q=dependency%3Acorp_lib",
            "q=tools+corp_lib",
            "q=%63orp_lib",
            "q=public&q=corp_lib",
            "%71=corp_lib",
            "page=corp_lib",
            "a=1&b=2&c=3&q=corp_lib",
            "q=-corp_lib",
            "q=corp_lib-",
        ] {
            assert!(reads(query), "{query}: {:?}", names(query));
        }
        assert!(!reads("q=corp_library"));
        assert!(!reads("q=corp-lib2"));
        assert_eq!(names("q="), ["q"]);
    }

    use super::*;
    use crate::test_helpers::{
        body_bytes, create_test_context_with_config, send, send_with_headers, TestContext,
    };
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn create_pub_proxy_test_context(proxy_url: String) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxy = Some(proxy_url);
        })
    }

    #[test]
    fn test_valid_pub_package_names() {
        assert!(is_valid_pub_package_name("http"));
        assert!(is_valid_pub_package_name("flutter_test"));
        assert!(is_valid_pub_package_name("a1_b2"));
        assert!(is_valid_pub_package_name("_private_pkg"));
        assert!(is_valid_pub_package_name("Http"));
    }

    #[test]
    fn test_invalid_pub_package_names() {
        assert!(!is_valid_pub_package_name(""));
        assert!(!is_valid_pub_package_name("with-dash"));
        assert!(!is_valid_pub_package_name("1starts_with_digit"));
        assert!(!is_valid_pub_package_name("with/slash"));
    }

    #[test]
    fn test_rewrite_package_response_rewrites_archive_urls() {
        let source = serde_json::json!({
            "name": "http",
            "latest": {
                "version": "1.2.0",
                "archive_url": "https://pub.dev/api/archives/http-1.2.0.tar.gz"
            },
            "versions": [{
                "version": "1.2.0",
                "archive_url": "https://pub.dev/api/archives/http-1.2.0.tar.gz"
            }]
        });

        let rewritten = rewrite_package_response(
            &serde_json::to_vec(&source).unwrap(),
            "http://127.0.0.1:4000/pub",
            "http",
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();

        assert_eq!(
            json["latest"]["archive_url"],
            "http://127.0.0.1:4000/pub/packages/http/versions/1.2.0.tar.gz"
        );
        assert_eq!(
            json["versions"][0]["archive_url"],
            "http://127.0.0.1:4000/pub/packages/http/versions/1.2.0.tar.gz"
        );
    }

    #[test]
    fn test_rewrite_search_response_rewrites_next_and_package_urls() {
        let source = serde_json::json!({
            "next_url": "https://pub.dev/api/packages?page=2&q=http",
            "packages": [{
                "name": "http",
                "latest": {
                    "version": "1.2.0",
                    "archive_url": "https://pub.dev/api/archives/http-1.2.0.tar.gz",
                    "package_url": "https://pub.dev/api/packages/http",
                    "url": "https://pub.dev/api/packages/http/versions/1.2.0"
                }
            }]
        });

        let rewritten = rewrite_search_response(
            &serde_json::to_vec(&source).unwrap(),
            "http://127.0.0.1:4000/pub",
            "https://pub.dev",
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();

        assert_eq!(
            json["next_url"],
            "http://127.0.0.1:4000/pub/api/packages?page=2&q=http"
        );
        assert_eq!(
            json["packages"][0]["latest"]["package_url"],
            "http://127.0.0.1:4000/pub/api/packages/http"
        );
        assert_eq!(
            json["packages"][0]["latest"]["url"],
            "http://127.0.0.1:4000/pub/api/packages/http/versions/1.2.0"
        );
    }

    // ========================================================================
    // URL-rewrite systematic tests (#387)
    // ========================================================================

    /// Response without upstream URLs passes through with only archive_url rewritten (#387).
    #[test]
    fn test_rewrite_package_response_no_upstream_urls_noop() {
        let source = serde_json::json!({
            "name": "http",
            "latest": {
                "version": "1.2.0",
                "archive_url": "https://pub.dev/api/archives/http-1.2.0.tar.gz",
                "pubspec": {"name": "http", "version": "1.2.0"}
            },
            "versions": [{
                "version": "1.2.0",
                "archive_url": "https://pub.dev/api/archives/http-1.2.0.tar.gz",
                "pubspec": {"name": "http", "version": "1.2.0"}
            }]
        });
        let rewritten = rewrite_package_response(
            &serde_json::to_vec(&source).unwrap(),
            "http://nora:4000/pub",
            "http",
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        // archive_url rewritten
        assert!(
            json["latest"]["archive_url"]
                .as_str()
                .unwrap()
                .starts_with("http://nora:4000/pub/"),
            "archive_url must be rewritten"
        );
        // pubspec preserved unchanged
        assert_eq!(json["latest"]["pubspec"]["name"], "http");
    }

    /// Custom upstream (not pub.dev) — archive_url still rewritten to NORA (#387).
    #[test]
    fn test_rewrite_package_response_custom_upstream() {
        let source = serde_json::json!({
            "name": "my_pkg",
            "latest": {
                "version": "3.0.0",
                "archive_url": "https://private-dart.corp.com/api/archives/my_pkg-3.0.0.tar.gz"
            },
            "versions": [{
                "version": "3.0.0",
                "archive_url": "https://private-dart.corp.com/api/archives/my_pkg-3.0.0.tar.gz"
            }]
        });
        let rewritten = rewrite_package_response(
            &serde_json::to_vec(&source).unwrap(),
            "http://nora:4000/pub",
            "my_pkg",
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert_eq!(
            json["latest"]["archive_url"],
            "http://nora:4000/pub/packages/my_pkg/versions/3.0.0.tar.gz",
        );
        let body = String::from_utf8(rewritten).unwrap();
        assert!(
            !body.contains("private-dart.corp.com"),
            "upstream URL must not leak (#387)"
        );
    }

    /// Trailing slash on nora_base must not produce double-slash (#387).
    #[test]
    fn test_rewrite_package_response_trailing_slash() {
        let source = serde_json::json!({
            "name": "http",
            "latest": {
                "version": "1.0.0",
                "archive_url": "https://pub.dev/api/archives/http-1.0.0.tar.gz"
            },
            "versions": []
        });
        let rewritten = rewrite_package_response(
            &serde_json::to_vec(&source).unwrap(),
            "http://nora:4000/pub/",
            "http",
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        let url = json["latest"]["archive_url"].as_str().unwrap();
        assert!(
            !url.contains("//packages"),
            "trailing slash must not produce double-slash: {url}"
        );
    }

    /// Search response without next_url — no pagination rewrite needed (#387).
    #[test]
    fn test_rewrite_search_response_no_next_url() {
        let source = serde_json::json!({
            "packages": [{
                "name": "http",
                "latest": {
                    "version": "1.2.0",
                    "archive_url": "https://pub.dev/api/archives/http-1.2.0.tar.gz"
                }
            }]
        });
        let rewritten = rewrite_search_response(
            &serde_json::to_vec(&source).unwrap(),
            "http://nora:4000/pub",
            "https://pub.dev",
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&rewritten).unwrap();
        assert!(
            json.get("next_url").is_none(),
            "missing next_url must not appear in rewritten response"
        );
        let body = String::from_utf8(rewritten).unwrap();
        assert!(
            !body.contains("pub.dev"),
            "upstream URL must not leak in search response (#387)"
        );
    }

    #[tokio::test]
    async fn test_pub_disabled_returns_404() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.pub_dart.enabled = false;
        });
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_pub_package_metadata_proxy_and_cache() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/packages/http"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", PUB_CONTENT_TYPE)
                    .set_body_json(serde_json::json!({
                        "name": "http",
                        "latest": {
                            "version": "1.2.0",
                            "archive_url": format!("{}/api/archives/http-1.2.0.tar.gz", server.uri()),
                            "archive_sha256": "abc123",
                            "pubspec": {"name": "http", "version": "1.2.0"}
                        },
                        "versions": [{
                            "version": "1.2.0",
                            "archive_url": format!("{}/api/archives/http-1.2.0.tar.gz", server.uri()),
                            "archive_sha256": "abc123",
                            "pubspec": {"name": "http", "version": "1.2.0"}
                        }]
                    })),
            )
            .mount(&server)
            .await;

        let ctx = create_pub_proxy_test_context(server.uri());

        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_bytes(resp).await;
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert!(json["latest"]["archive_url"]
            .as_str()
            .unwrap()
            .contains("/pub/packages/http/versions/1.2.0.tar.gz"));

        let cached = ctx
            .state
            .storage
            .get("pub/api/packages/http.json")
            .await
            .unwrap();
        let cached_json: Value = serde_json::from_slice(&cached).unwrap();
        assert_eq!(cached_json["name"], "http");
    }

    #[tokio::test]
    async fn test_pub_archive_from_storage() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.pub_dart.enabled = true;
        });
        ctx.state
            .storage
            .put("pub/packages/http/versions/1.2.0.tar.gz", b"archive-data")
            .await
            .unwrap();
        ctx.state
            .storage
            .put(
                "pub/packages/http/versions/1.2.0.tar.gz.sha256",
                hex::encode(sha2::Sha256::digest(b"archive-data")).as_bytes(),
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/1.2.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"archive-data");
    }

    /// Resume support on a cached package archive: 206 for a byte range, 416 past
    /// the end, `Accept-Ranges` on the full 200.
    #[tokio::test]
    async fn test_pub_archive_range_request() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.pub_dart.enabled = true;
        });
        let url = "/pub/packages/http/versions/1.3.0.tar.gz";
        ctx.state
            .storage
            .put("pub/packages/http/versions/1.3.0.tar.gz", b"0123456789")
            .await
            .unwrap();

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=2-5")], "").await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 2-5/10"
        );
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(&body_bytes(resp).await[..], b"2345");

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=10-")], "").await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes */10"
        );

        let resp = send(&ctx.app, Method::GET, url, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
    }

    #[tokio::test]
    async fn test_pub_advisories_proxy_and_cache() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/packages/http/advisories"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", PUB_CONTENT_TYPE)
                    .set_body_json(serde_json::json!({
                        "advisories": [],
                        "advisoriesUpdated": "2024-04-28T09:27:57.869544Z"
                    })),
            )
            .mount(&server)
            .await;

        let ctx = create_pub_proxy_test_context(server.uri());

        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/api/packages/http/advisories",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let cached = ctx
            .state
            .storage
            .get("pub/api/packages/http/advisories.json")
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&cached).unwrap();
        assert!(json["advisories"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_extract_pub_publish_date_found() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());
        let meta = serde_json::json!({
            "name": "http",
            "versions": [
                {"version": "0.13.0", "published": "2021-01-08T12:30:00.000Z"},
                {"version": "1.0.0", "published": "2023-05-15T08:00:00.000Z"}
            ]
        });
        storage
            .put(
                "pub/api/packages/http.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let result = super::extract_pub_publish_date(&storage, "http", "1.0.0", true).await;
        assert!(result.is_some());
    }

    #[tokio::test]
    async fn test_extract_pub_publish_date_version_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());
        let meta = serde_json::json!({
            "name": "http",
            "versions": [{"version": "1.0.0", "published": "2023-05-15T08:00:00Z"}]
        });
        storage
            .put(
                "pub/api/packages/http.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let result = super::extract_pub_publish_date(&storage, "http", "2.0.0", true).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_extract_pub_publish_date_no_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());

        let result = super::extract_pub_publish_date(&storage, "nonexistent", "1.0.0", true).await;
        assert!(result.is_none());
    }

    /// #52 acceptance: with a cached package listing + stored validators, a stale
    /// request revalidates with `If-None-Match`; on upstream 304 the cached body
    /// is served with no 200-body download. pub.dev returns validators on the
    /// package-listing endpoint, so this is a real revalidation.
    #[tokio::test]
    async fn test_pub_revalidation_304_serves_cache_no_body_download() {
        use crate::registry::{write_validators, Validators};
        use axum::http::{Method, StatusCode};
        use wiremock::matchers::{header_exists, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        // Conditional request (has If-None-Match) → 304. A request WITHOUT it
        // would 404 (no other mount), so any full fetch would visibly fail.
        Mock::given(method("GET"))
            .and(header_exists("if-none-match"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&upstream)
            .await;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxy = Some(upstream.uri());
            cfg.pub_dart.metadata_ttl = 0; // always stale → always revalidate
            cfg.pub_dart.revalidate = true;
            cfg.pub_dart.serve_stale = false;
        });

        let key = "pub/api/packages/http.json";
        ctx.state
            .storage
            .put(key, br#"{"name":"http","versions":[{"version":"1.0.0"}]}"#)
            .await
            .unwrap();
        write_validators(
            &ctx.state.storage,
            key,
            &Validators {
                etag: Some("\"v1\"".to_string()),
                last_modified: None,
                checked: None,
            },
        )
        .await;

        let before = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["pub"])
            .get();

        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert!(
            String::from_utf8_lossy(&body).contains("1.0.0"),
            "must serve the cached package listing"
        );

        let after = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["pub"])
            .get();
        assert!(after > before, "a 304 revalidation must be recorded");
    }
}

/// pub's names, versions and archive paths as `dart pub` and pub_semver write them
/// (testdata/pub, regenerated by the scripts there).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod per_dart_pub {
    use super::{is_valid_pub_version, nora_archive_url};
    use crate::storage::{ObjectStorage, Storage};
    use crate::test_helpers::{
        body_bytes, create_test_context_with_config, create_test_context_with_storage_and_config,
        send, upstream_paths,
    };
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn corpus(file: &str, columns: usize) -> Vec<Vec<String>> {
        let path = format!("{}/testdata/pub/{file}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|row| !row.starts_with('#'))
            .map(|row| {
                let fields: Vec<String> = row.split('\t').map(String::from).collect();
                assert_eq!(fields.len(), columns, "{row}");
                fields
            })
            .collect()
    }

    // pub.dev keeps every version in pub_semver's canonical form; curation compares pub versions
    // in that form, and a string pub_semver does not parse compares as written.
    #[test]
    fn every_version_keys_as_pub_dev_keeps_it() {
        let rows = corpus("versions.tsv", 2);
        assert!(rows.len() > 1300);
        for row in rows {
            let expected = (row[1] != "INVALID").then(|| row[1].clone());
            assert_eq!(
                crate::curation::pub_version_key(&row[0]),
                expected,
                "{}",
                row[0]
            );
        }
    }

    // Every version pub_semver parses, written into an archive URL as NORA writes it into a
    // listing, reads back as that version: the archive stored under it is served, and a rule
    // naming it refuses it.
    #[tokio::test]
    async fn every_version_pub_parses_reads_back_from_the_archive_url_nora_writes() {
        let rows: Vec<Vec<String>> = corpus("versions.tsv", 2)
            .into_iter()
            .filter(|row| row[1] != "INVALID")
            .collect();
        let versions: Vec<String> = rows.iter().map(|row| row[0].clone()).collect();
        // The control for version `i`: the next version pub.dev reads as another version.
        let other_than = |i: usize| -> &String {
            let j = (1..rows.len())
                .map(|k| (i + k) % rows.len())
                .find(|&j| rows[j][1] != rows[i][1])
                .unwrap();
            &versions[j]
        };
        assert_eq!(versions.len(), 1298);
        let dir = tempfile::TempDir::new().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        // Package `b{i}` has a rule on version `i` only: version `i` is refused, another version
        // (stored too) is not, so a reading that turns one version into another shows.
        let rules: Vec<serde_json::Value> = versions
            .iter()
            .enumerate()
            .map(|(i, v)| serde_json::json!({"registry": "pub", "name": format!("b{i}"), "version": v, "reason": "test"}))
            .collect();
        std::fs::write(
            &blocklist,
            serde_json::json!({"version": 1, "rules": rules}).to_string(),
        )
        .unwrap();
        // In memory: the rows are many, and the local backend syncs every write.
        let storage = Storage::from_backend(std::sync::Arc::new(ObjectStorage::in_memory()));
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.pub_dart.enabled = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        for (i, version) in versions.iter().enumerate() {
            assert!(is_valid_pub_version(version), "{version:?}");
            let next = other_than(i);
            for (package, version) in [
                ("served", version),
                (&format!("b{i}"), version),
                (&format!("b{i}"), next),
            ] {
                let key = format!("pub/packages/{package}/versions/{version}.tar.gz");
                ctx.state
                    .storage
                    .put(&key, version.as_bytes())
                    .await
                    .unwrap();
            }
            let served = nora_archive_url("/pub", "served", version);
            let resp = send(&ctx.app, Method::GET, &served, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{served}");
            assert_eq!(&body_bytes(resp).await[..], version.as_bytes(), "{served}");
            let blocked = nora_archive_url("/pub", &format!("b{i}"), version);
            let resp = send(&ctx.app, Method::GET, &blocked, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{blocked}");
            let other = nora_archive_url("/pub", &format!("b{i}"), next);
            let resp = send(&ctx.app, Method::GET, &other, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{other}");
        }
    }

    // `dart pub get` against NORA's mount: every listing and archive request for a package
    // named as pub.dev names new packages (lowercase, `validateNewPackageName`) reads as the
    // package and version the client asked for.
    #[tokio::test]
    async fn every_request_dart_pub_sends_reads_as_its_package_and_version() {
        let rows: Vec<Vec<String>> = corpus("client-requests.tsv", 4)
            .into_iter()
            .filter(|row| row[0] == row[0].to_lowercase())
            .collect();
        assert_eq!(rows.len(), 18);
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"name": "x", "latest": {}, "versions": []})),
            )
            .mount(&up)
            .await;
        let proxy = up.uri();
        let ctx = create_test_context_with_config(|cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxy = Some(proxy);
        });
        for row in rows {
            let (package, version, request) = (&row[0], &row[1], &row[3]);
            assert_eq!(row[2], "GET");
            if version.is_empty() {
                let before = upstream_paths(&up).await.len();
                send(&ctx.app, Method::GET, request, "").await;
                let sent = upstream_paths(&up).await;
                assert_eq!(
                    sent[before..],
                    [format!("/api/packages/{package}")],
                    "{request}"
                );
            } else {
                let key = format!("pub/packages/{package}/versions/{version}.tar.gz");
                ctx.state.storage.put(&key, key.as_bytes()).await.unwrap();
                let resp = send(&ctx.app, Method::GET, request, "").await;
                assert_eq!(resp.status(), StatusCode::OK, "{request}");
                assert_eq!(&body_bytes(resp).await[..], key.as_bytes(), "{request}");
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod pub_version_every_spelling {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // pub_semver compares the numbers of a version, not its digits (`version.dart:121-137,
    // 163-178`: `01.0.0 == 1.0.0`, `1.0.0-dev.01 == 1.0.0-dev.1`), and the pub-dev application
    // looks an archive up by the canonical form (`backend.dart:603-606`, `utils.dart:50-76`):
    // `/packages/http/versions/01.0.0.tar.gz` redirects (`pubapi.dart:69-80`) to the archive
    // of 1.0.0. A rule naming 1.0.0 names every spelling of it.
    #[tokio::test]
    async fn a_rule_holds_for_every_spelling_pub_semver_reads_as_its_version() {
        let up = MockServer::start().await;
        for (spelling, canonical) in [
            ("01.0.0", "1.0.0"),
            ("1.00.0", "1.0.0"),
            ("1.0.00", "1.0.0"),
            ("1.0.0-dev.01", "1.0.0-dev.1"),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/packages/http/versions/{spelling}.tar.gz")))
                .respond_with(
                    ResponseTemplate::new(303).insert_header(
                        "location",
                        format!("/api/archives/http-{canonical}.tar.gz"),
                    ),
                )
                .mount(&up)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/api/archives/http-{canonical}.tar.gz")))
                .respond_with(
                    ResponseTemplate::new(200).set_body_bytes(canonical.as_bytes().to_vec()),
                )
                .mount(&up)
                .await;
        }
        let dir = tempfile::TempDir::new().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [
                {"registry": "pub", "name": "http", "version": "1.0.0", "reason": "test"},
                {"registry": "pub", "name": "http", "version": "1.0.0-dev.1", "reason": "test"}]}"#,
        )
        .unwrap();
        let proxy = up.uri();
        let ctx = create_test_context_with_config(|cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxy = Some(proxy);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        let control = "/pub/packages/http/versions/1.0.0.tar.gz";
        let resp = send(&ctx.app, Method::GET, control, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "control");
        for spelling in ["01.0.0", "1.00.0", "1.0.00", "1.0.0-dev.01"] {
            let request = format!("/pub/packages/http/versions/{spelling}.tar.gz");
            let resp = send(&ctx.app, Method::GET, &request, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{request}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod pub_mixed_case_names {
    use crate::test_helpers::{create_test_context_with_config, send, upstream_paths};
    use axum::http::Method;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // pub.dev takes `^[a-zA-Z_][a-zA-Z0-9_]*$` (app/lib/shared/exceptions.dart:202) and holds
    // twelve mixed-case packages (pkg/pub_package_reader/lib/src/names.dart:79-92); `dart pub
    // get` asks for them as written (testdata/pub/client-requests.tsv: `/pub/api/packages/Pong`).
    #[tokio::test]
    async fn a_mixed_case_package_pub_dev_holds_is_asked_upstream_as_written() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"name": "Pong", "latest": {}, "versions": []}),
                ),
            )
            .mount(&up)
            .await;
        let proxy = up.uri();
        let ctx = create_test_context_with_config(|cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxy = Some(proxy);
        });
        for (request, upstream) in [
            ("/pub/api/packages/Pong", "/api/packages/Pong"),
            ("/pub/api/packages/RAL", "/api/packages/RAL"),
            (
                "/pub/packages/RAL/versions/1.0.0+2.tar.gz",
                "/packages/RAL/versions/1.0.0+2.tar.gz",
            ),
        ] {
            let resp = send(&ctx.app, Method::GET, request, "").await;
            let sent = upstream_paths(&up).await;
            assert!(
                sent.contains(&upstream.to_string()),
                "{request}: {} sent {sent:?}",
                resp.status()
            );
        }
    }
}

/// Without trusted upstream dates the quarantine counts from NORA's own first fetch of an
/// artifact's bytes: metadata cached a month ago says when NORA last wrote it, not when it first
/// fetched this file, and its age would let a file first fetched now pass as mature. With trusted
/// dates the release date seeds it (#750), so an old release is not held as new to this mirror.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod quarantine_first_seen {
    use crate::test_helpers::{
        create_test_context_with_config, put_written_days_ago, quarantine_7d, send, TestContext,
    };
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn serve(up: &MockServer, at: &str, body: Vec<u8>) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(up)
            .await;
    }

    async fn status(ctx: &TestContext, uri: &str) -> StatusCode {
        send(&ctx.app, Method::GET, uri, "").await.status()
    }

    const DOWNLOAD: &str = "/pub/packages/oldpkg/versions/1.0.0.tar.gz";
    const LISTING: &[u8] = br#"{"name":"oldpkg","versions":[{"version":"1.0.0","published":"2019-01-01T00:00:00.000Z"}]}"#;

    async fn context(trust: bool) -> (MockServer, TestContext) {
        let up = MockServer::start().await;
        serve(
            &up,
            "/packages/oldpkg/versions/1.0.0.tar.gz",
            b"TARGZ".to_vec(),
        )
        .await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxy = Some(uri);
            cfg.server.trust_upstream_dates = trust;
            quarantine_7d(cfg);
        });
        put_written_days_ago(&ctx, "pub/api/packages/oldpkg.json", LISTING, 30).await;
        (up, ctx)
    }

    #[tokio::test]
    async fn without_trusted_dates_a_cached_listing_does_not_date_the_quarantine() {
        let (_up, ctx) = context(false).await;
        assert_eq!(status(&ctx, DOWNLOAD).await, StatusCode::FORBIDDEN);
    }

    /// An archive cached before the quarantine recorded it is counted from now on the cache path.
    #[tokio::test]
    async fn a_file_cached_before_the_quarantine_saw_it_counts_from_now() {
        let (up, ctx) = context(false).await;
        put_written_days_ago(
            &ctx,
            "pub/packages/oldpkg/versions/1.0.0.tar.gz",
            b"TARGZ",
            30,
        )
        .await;
        assert_eq!(status(&ctx, DOWNLOAD).await, StatusCode::FORBIDDEN);
        assert!(crate::test_helpers::upstream_paths(&up).await.is_empty());
    }

    #[tokio::test]
    async fn with_trusted_dates_an_old_release_matures_in_the_quarantine() {
        let (_up, ctx) = context(true).await;
        assert_eq!(status(&ctx, DOWNLOAD).await, StatusCode::OK);
    }
}

/// A cached archive whose `.sha256` sidecar the store cannot read is not served unchecked. NORA's
/// own copy (an internal package, or any package without an upstream) is unavailable (503), its
/// bytes not sent. A proxied copy is fetched again and checked as on its first download; an
/// upstream that fails then answers as on a cache miss.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod unreadable_sidecar {
    use crate::test_helpers::{
        body_bytes, create_test_context_with_storage_and_config, outage_storage, send, ReadFault,
        StorageOutage, TestContext,
    };
    use axum::http::{Method, StatusCode};
    use sha2::Digest;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn upstream(status: u16) -> MockServer {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(status).set_body_bytes(b"UPSTREAM".to_vec()))
            .mount(&up)
            .await;
        up
    }

    fn context(up: Option<&MockServer>) -> (TestContext, StorageOutage) {
        let uri = up.map(MockServer::uri);
        let (storage, outage) = outage_storage();
        let ctx = create_test_context_with_storage_and_config(storage, move |c| {
            c.pub_dart.enabled = true;
            c.pub_dart.proxy = uri;
            c.curation.internal_namespaces = vec!["internal*".to_string()];
        });
        (ctx, outage)
    }

    async fn cache(ctx: &TestContext, name: &str, bytes: &[u8]) {
        let key = format!("pub/packages/{name}/versions/1.0.0.tar.gz");
        ctx.state.storage.put(&key, bytes).await.unwrap();
        let pin = hex::encode(sha2::Sha256::digest(bytes));
        let sidecar = format!("{key}.sha256");
        ctx.state
            .storage
            .put(&sidecar, pin.as_bytes())
            .await
            .unwrap();
    }

    async fn get(ctx: &TestContext, name: &str) -> (StatusCode, Vec<u8>) {
        let uri = format!("/pub/packages/{name}/versions/1.0.0.tar.gz");
        let resp = send(&ctx.app, Method::GET, &uri, "").await;
        let status = resp.status();
        (status, body_bytes(resp).await.to_vec())
    }

    #[tokio::test]
    async fn own_copies_whose_sidecar_cannot_be_read_are_unavailable() {
        let up = upstream(200).await;
        let mut wrong = Vec::new();
        for (case, name, upstream) in [
            ("internal", "internal_pkg", Some(&up)),
            ("no upstream", "pkg", None),
        ] {
            let (ctx, outage) = context(upstream);
            cache(&ctx, name, b"CACHED").await;
            if get(&ctx, name).await != (StatusCode::OK, b"CACHED".to_vec()) {
                wrong.push(format!("{case}: not served with the store up"));
            }
            outage.fault_reads_of(".tar.gz.sha256", ReadFault::Network);
            let (status, body) = get(&ctx, name).await;
            if status != StatusCode::SERVICE_UNAVAILABLE || body.windows(6).any(|w| w == b"CACHED")
            {
                wrong.push(format!(
                    "{case}: {status} {:?}",
                    String::from_utf8_lossy(&body)
                ));
            }
        }
        assert!(up.received_requests().await.unwrap().is_empty());
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[tokio::test]
    async fn a_proxied_copy_whose_sidecar_cannot_be_read_is_fetched_again() {
        let up = upstream(200).await;
        let (ctx, outage) = context(Some(&up));
        cache(&ctx, "pkg", b"CACHED").await;
        assert_eq!(get(&ctx, "pkg").await, (StatusCode::OK, b"CACHED".to_vec()));
        assert!(up.received_requests().await.unwrap().is_empty());
        outage.fault_reads_of(".tar.gz.sha256", ReadFault::Network);
        assert_eq!(
            get(&ctx, "pkg").await,
            (StatusCode::OK, b"UPSTREAM".to_vec())
        );
        let paths: Vec<String> = up
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(paths, vec!["/packages/pkg/versions/1.0.0.tar.gz"]);
    }

    #[tokio::test]
    async fn a_failing_upstream_answers_as_on_a_cache_miss() {
        for status in [500, 404] {
            let up = upstream(status).await;
            let (ctx, outage) = context(Some(&up));
            let (miss, _) = get(&ctx, "other").await;
            cache(&ctx, "pkg", b"CACHED").await;
            outage.fault_reads_of(".tar.gz.sha256", ReadFault::Network);
            let (got, body) = get(&ctx, "pkg").await;
            assert_eq!(got, miss, "upstream {status}");
            assert!(
                !body.windows(6).any(|w| w == b"CACHED"),
                "upstream {status}"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod multi_upstream_tests {
    use super::*;
    use crate::config::{Proxy, ProxyEntry};
    use crate::secrets::ProtectedString;
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn listing(base: &str, versions: &[&str]) -> String {
        let rows: Vec<Value> = versions
            .iter()
            .map(|version| {
                serde_json::json!({
                    "version": version,
                    "archive_url": format!("{base}/api/archives/http-{version}.tar.gz"),
                    "archive_sha256": "abc123",
                    "pubspec": {"name": "http", "version": version}
                })
            })
            .collect();
        serde_json::json!({
            "name": "http",
            "latest": rows.last(),
            "versions": rows
        })
        .to_string()
    }

    fn full(url: String, auth: &str) -> ProxyEntry {
        ProxyEntry::Full(Proxy {
            url,
            auth: Some(ProtectedString::from(auth)),
            ..Default::default()
        })
    }

    fn context(proxies: Vec<ProxyEntry>) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxies = proxies;
            cfg.pub_dart.metadata_ttl = 300;
            cfg.pub_dart.revalidate = false;
            cfg.server.trust_upstream_dates = false;
        })
    }

    fn named(url: String, name: &str, ignore_version: bool, explicit: bool) -> ProxyEntry {
        ProxyEntry::Full(Proxy {
            url,
            name: Some(name.to_string()),
            ignore_version,
            explicit,
            ..Default::default()
        })
    }

    fn context_with_rules(
        proxies: Vec<ProxyEntry>,
        rules: Vec<crate::config::PackageSourceRule>,
    ) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxies = proxies;
            cfg.pub_dart.package_sources = rules;
            cfg.pub_dart.metadata_ttl = 300;
            cfg.pub_dart.revalidate = false;
            cfg.server.trust_upstream_dates = false;
        })
    }

    async fn mount_listing(up: &MockServer, package: &str, body: String) {
        Mock::given(method("GET"))
            .and(path(format!("/api/packages/{package}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(up)
            .await;
    }

    async fn mount_archive(up: &MockServer, package: &str, version: &str, body: &str) {
        Mock::given(method("GET"))
            .and(path(format!(
                "/packages/{package}/versions/{version}.tar.gz"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.as_bytes().to_vec()))
            .mount(up)
            .await;
    }

    async fn mount_archive_status(up: &MockServer, package: &str, version: &str, status: u16) {
        Mock::given(method("GET"))
            .and(path(format!(
                "/packages/{package}/versions/{version}.tar.gz"
            )))
            .respond_with(ResponseTemplate::new(status))
            .mount(up)
            .await;
    }

    async fn listing_requests(up: &MockServer, package: &str) -> usize {
        let target = format!("/api/packages/{package}");
        up.received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == target)
            .count()
    }

    #[tokio::test]
    async fn higher_version_upstream_wins_and_metadata_has_only_its_versions() {
        let (low, high) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&low, "http", listing(&low.uri(), &["1.0.0"])).await;
        mount_listing(&high, "http", listing(&high.uri(), &["2.0.0"])).await;
        let urls = (low.uri(), high.uri());
        let ctx = context(vec![
            ProxyEntry::Simple(urls.0.clone()),
            ProxyEntry::Simple(urls.1.clone()),
        ]);
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("2.0.0"), "{body}");
        assert!(!body.contains("1.0.0"), "{body}");
        assert!(!body.contains(&urls.0), "{body}");
        assert!(!body.contains(&urls.1), "{body}");
        assert!(
            body.contains("/pub/packages/http/versions/2.0.0.tar.gz"),
            "{body}"
        );
        assert_eq!(
            crate::registry::recorded_origin(&ctx.state.storage, "pub/api/packages/http.json")
                .await
                .as_deref(),
            Some(crate::registry::origin_identity(RegistryType::PubDart, &urls.1).as_str())
        );
    }

    #[tokio::test]
    async fn equal_or_unknown_versions_follow_written_order() {
        let (first, second) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&first, "http", listing(&first.uri(), &["1.0.0"])).await;
        mount_listing(&second, "http", listing(&second.uri(), &["1.0.0"])).await;
        mount_archive(&first, "http", "1.0.0", "first").await;
        mount_archive(&second, "http", "1.0.0", "second").await;
        let urls = (first.uri(), second.uri());
        let ctx = context(vec![ProxyEntry::Simple(urls.0), ProxyEntry::Simple(urls.1)]);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/1.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"first");

        // An answer whose versions cannot be read ranks as unknown: written order holds.
        let (u0, u1) = (MockServer::start().await, MockServer::start().await);
        for up in [&u0, &u1] {
            Mock::given(method("GET"))
                .and(path("/api/packages/http"))
                .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
                .mount(up)
                .await;
        }
        mount_archive(&u0, "http", "1.0.0", "first-unknown").await;
        mount_archive(&u1, "http", "1.0.0", "second-unknown").await;
        let urls = (u0.uri(), u1.uri());
        let ctx = context(vec![ProxyEntry::Simple(urls.0), ProxyEntry::Simple(urls.1)]);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/1.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"first-unknown");
    }

    #[tokio::test]
    async fn missing_version_and_failures_fall_back_along_the_ranking() {
        // Winner ranks higher but lacks the requested archive version.
        let (winner, next) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&winner, "http", listing(&winner.uri(), &["2.0.0"])).await;
        mount_listing(&next, "http", listing(&next.uri(), &["1.0.0"])).await;
        mount_archive(&next, "http", "1.0.0", "from-next").await;
        let urls = (winner.uri(), next.uri());
        let ctx = context(vec![ProxyEntry::Simple(urls.0), ProxyEntry::Simple(urls.1)]);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/1.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"from-next");

        // Winner fails with 5xx: next ranked upstream serves.
        let (failing, healthy) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&failing, "http", listing(&failing.uri(), &["2.0.0"])).await;
        mount_listing(&healthy, "http", listing(&healthy.uri(), &["2.0.0"])).await;
        mount_archive_status(&failing, "http", "2.0.0", 503).await;
        mount_archive(&healthy, "http", "2.0.0", "healthy").await;
        let urls = (failing.uri(), healthy.uri());
        let ctx = context(vec![ProxyEntry::Simple(urls.0), ProxyEntry::Simple(urls.1)]);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/2.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"healthy");

        // Winner's breaker is open: next ranked upstream serves.
        let (tripped, backup) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&tripped, "http", listing(&tripped.uri(), &["2.0.0"])).await;
        mount_listing(&backup, "http", listing(&backup.uri(), &["2.0.0"])).await;
        mount_archive(&backup, "http", "2.0.0", "backup").await;
        let urls = (tripped.uri(), backup.uri());
        let tripped_url = urls.0.clone();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pub_dart.enabled = true;
            cfg.pub_dart.proxies =
                vec![ProxyEntry::Simple(tripped_url), ProxyEntry::Simple(urls.1)];
            cfg.pub_dart.metadata_ttl = 300;
            cfg.pub_dart.revalidate = false;
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.reset_timeout = 3600;
            cfg.server.trust_upstream_dates = false;
        });
        let warm = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(warm.status(), StatusCode::OK);
        ctx.state
            .circuit_breaker
            .open_for_test(&crate::circuit_breaker::upstream_key("pub", &urls.0));
        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/2.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"backup");
    }

    #[tokio::test]
    async fn search_next_url_and_archive_host_are_rewritten_to_nora() {
        let (low, high) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&low, "http", listing(&low.uri(), &["1.0.0"])).await;
        mount_listing(&high, "http", listing(&high.uri(), &["2.0.0"])).await;
        mount_archive(&high, "http", "2.0.0", "archive-high").await;
        // Search has no package coordinate: first source answers and its next_url is rewritten.
        Mock::given(method("GET"))
            .and(path("/api/packages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": [],
                "next_url": format!("{}/api/packages?page=2", low.uri())
            })))
            .mount(&low)
            .await;
        let urls = (low.uri(), high.uri());
        let ctx = context(vec![
            ProxyEntry::Simple(urls.0.clone()),
            ProxyEntry::Simple(urls.1.clone()),
        ]);
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages?q=http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("/pub/api/packages?page=2"), "{body}");
        assert!(!body.contains(&urls.0), "{body}");

        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/2.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"archive-high");
        assert_eq!(
            crate::registry::recorded_origin(
                &ctx.state.storage,
                "pub/packages/http/versions/2.0.0.tar.gz"
            )
            .await
            .as_deref(),
            Some(crate::registry::origin_identity(RegistryType::PubDart, &urls.1).as_str())
        );
    }

    #[tokio::test]
    async fn credentials_go_only_to_their_own_upstream() {
        let (auth_a, auth_b) = ("user:alpha", "user:beta");
        let (low, high) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&low, "http", listing(&low.uri(), &["1.0.0"])).await;
        mount_listing(&high, "http", listing(&high.uri(), &["2.0.0"])).await;
        mount_archive(&high, "http", "2.0.0", "high").await;
        let ctx = context(vec![full(low.uri(), auth_a), full(high.uri(), auth_b)]);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/2.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let expected_a = crate::config::basic_auth_header(auth_a);
        let expected_b = crate::config::basic_auth_header(auth_b);
        let low_requests = low.received_requests().await.unwrap_or_default();
        assert!(!low_requests.is_empty());
        for req in &low_requests {
            assert_eq!(
                req.headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_a.as_str())
            );
        }
        let high_requests = high.received_requests().await.unwrap_or_default();
        assert!(high_requests
            .iter()
            .any(|r| r.url.path().ends_with(".tar.gz")));
        for req in &high_requests {
            assert_eq!(
                req.headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok()),
                Some(expected_b.as_str())
            );
        }
    }

    #[tokio::test]
    async fn ranking_is_probed_once_within_ttl() {
        let (low, high) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&low, "http", listing(&low.uri(), &["1.0.0"])).await;
        mount_listing(&high, "http", listing(&high.uri(), &["2.0.0"])).await;
        mount_archive(&high, "http", "1.0.0", "one").await;
        mount_archive(&high, "http", "2.0.0", "two").await;
        let urls = (low.uri(), high.uri());
        let ctx = context(vec![ProxyEntry::Simple(urls.0), ProxyEntry::Simple(urls.1)]);
        let first = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/1.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(first.status(), StatusCode::OK);
        let before = (
            listing_requests(&low, "http").await,
            listing_requests(&high, "http").await,
        );
        assert_eq!(before, (1, 1));
        let second = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/2.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(second.status(), StatusCode::OK);
        assert_eq!(
            (
                listing_requests(&low, "http").await,
                listing_requests(&high, "http").await
            ),
            before
        );
    }

    #[tokio::test]
    async fn ignore_version_sources_keep_written_order() {
        let (first, second) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&first, "http", listing(&first.uri(), &["1.0.0"])).await;
        mount_listing(&second, "http", listing(&second.uri(), &["2.0.0"])).await;
        mount_archive(&first, "http", "1.0.0", "first").await;
        mount_archive(&second, "http", "1.0.0", "second").await;
        let urls = (first.uri(), second.uri());
        let ctx = context(vec![
            named(urls.0.clone(), "first", true, false),
            named(urls.1.clone(), "second", true, false),
        ]);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/pub/packages/http/versions/1.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"first");
        // Both anchors are probed for availability, but the written order decides the answer.
        assert_eq!(listing_requests(&first, "http").await, 1);
        assert_eq!(listing_requests(&second, "http").await, 1);
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("1.0.0"), "{body}");
        assert!(!body.contains("2.0.0"), "{body}");
    }

    #[tokio::test]
    async fn package_sources_limits_probing_and_serving_to_named_sources() {
        let (alpha, beta) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&alpha, "http", listing(&alpha.uri(), &["1.0.0"])).await;
        mount_listing(&beta, "http", listing(&beta.uri(), &["2.0.0"])).await;
        let proxies = vec![
            named(alpha.uri(), "alpha", false, false),
            named(beta.uri(), "beta", false, false),
        ];
        let rules = vec![crate::config::PackageSourceRule {
            pattern: "http".to_string(),
            sources: vec!["beta".to_string()],
        }];
        let ctx = context_with_rules(proxies, rules);
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("2.0.0"), "{body}");
        assert!(alpha
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
        assert!(!beta
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());

        let (alpha2, beta2) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&alpha2, "http", listing(&alpha2.uri(), &["1.0.0"])).await;
        mount_listing(&beta2, "http", listing(&beta2.uri(), &["2.0.0"])).await;
        let proxies = vec![
            named(alpha2.uri(), "alpha", false, false),
            named(beta2.uri(), "beta", false, false),
        ];
        let local_only = vec![crate::config::PackageSourceRule {
            pattern: "http".to_string(),
            sources: vec!["local".to_string()],
        }];
        let ctx = context_with_rules(proxies, local_only);
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(alpha2
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
        assert!(beta2
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    #[tokio::test]
    async fn explicit_source_is_only_asked_when_a_rule_names_it() {
        let (alpha, private) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&alpha, "http", listing(&alpha.uri(), &["1.0.0"])).await;
        mount_listing(&private, "http", listing(&private.uri(), &["2.0.0"])).await;
        let proxies = vec![
            named(alpha.uri(), "alpha", false, false),
            named(private.uri(), "private", false, true),
        ];
        let ctx = context_with_rules(proxies, Vec::new());
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!alpha
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
        assert!(private
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());

        let (alpha2, private2) = (MockServer::start().await, MockServer::start().await);
        mount_listing(&alpha2, "http", listing(&alpha2.uri(), &["1.0.0"])).await;
        mount_listing(&private2, "http", listing(&private2.uri(), &["2.0.0"])).await;
        let proxies = vec![
            named(alpha2.uri(), "alpha", false, false),
            named(private2.uri(), "private", false, true),
        ];
        let rules = vec![crate::config::PackageSourceRule {
            pattern: "*".to_string(),
            sources: vec!["private".to_string()],
        }];
        let ctx = context_with_rules(proxies, rules);
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("2.0.0"), "{body}");
        assert!(alpha2
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
        assert!(!private2
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
    }

    #[tokio::test]
    async fn ignore_version_anchor_splits_version_comparison_segments() {
        let alpha = MockServer::start().await;
        mount_listing(&alpha, "http", listing(&alpha.uri(), &["9.0.0"])).await;
        let beta = MockServer::start().await;
        mount_listing(&beta, "http", listing(&beta.uri(), &["1.0.0"])).await;
        let gamma = MockServer::start().await;
        mount_listing(&gamma, "http", listing(&gamma.uri(), &["2.0.0"])).await;
        let delta = MockServer::start().await;
        mount_listing(&delta, "http", listing(&delta.uri(), &["5.0.0"])).await;
        let proxies = vec![
            named(alpha.uri(), "alpha", false, false),
            named(beta.uri(), "beta", true, false),
            named(gamma.uri(), "gamma", false, false),
            named(delta.uri(), "delta", false, false),
        ];
        let ctx = context_with_rules(proxies, Vec::new());
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("9.0.0"), "{body}");

        let alpha_missing = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/packages/http"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&alpha_missing)
            .await;
        let beta2 = MockServer::start().await;
        mount_listing(&beta2, "http", listing(&beta2.uri(), &["1.0.0"])).await;
        let proxies = vec![
            named(alpha_missing.uri(), "alpha", false, false),
            named(beta2.uri(), "beta", true, false),
            named(gamma.uri(), "gamma", false, false),
            named(delta.uri(), "delta", false, false),
        ];
        let ctx = context_with_rules(proxies, Vec::new());
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("1.0.0"), "{body}");
        assert!(!body.contains("5.0.0"), "{body}");

        let beta_missing = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/packages/http"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&beta_missing)
            .await;
        let gamma2 = MockServer::start().await;
        mount_listing(&gamma2, "http", listing(&gamma2.uri(), &["2.0.0"])).await;
        let delta2 = MockServer::start().await;
        mount_listing(&delta2, "http", listing(&delta2.uri(), &["5.0.0"])).await;
        let proxies = vec![
            named(alpha_missing.uri(), "alpha", false, false),
            named(beta_missing.uri(), "beta", true, false),
            named(gamma2.uri(), "gamma", false, false),
            named(delta2.uri(), "delta", false, false),
        ];
        let ctx = context_with_rules(proxies, Vec::new());
        let resp = send(&ctx.app, Method::GET, "/pub/api/packages/http", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("5.0.0"), "{body}");
    }
}
