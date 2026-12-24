// Copyright (c) 2026 The Nora Authors
// SPDX-License-Identifier: MIT

//! Conan V2 proxy registry (C/C++ packages).
//!
//! Implements a caching proxy for ConanCenter (center2.conan.io):
//!
//! ## Endpoints
//!   GET /conan/v1/ping                             — health + capabilities (v2 client compat)
//!   GET /conan/v2/ping                             — health + capabilities
//!   GET /conan/v2/conans/search                    — search recipes
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/latest — latest recipe revision
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions — list recipe revisions
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/files — list recipe files
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/files/{filename} — download recipe file (immutable)
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/latest — latest package revision
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/revisions — list package revisions
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/revisions/{prev}/files — list package files
//!   GET /conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/revisions/{prev}/files/{filename} — download package file (immutable)
//!
//! ## Client config
//!   conan remote add nora http://nora:4000/conan
//!
//! ## Design
//! - All revision-scoped files are immutably cached (revisions never change)
//! - Metadata endpoints (latest, revisions, search) use TTL-based caching
//! - Uses a single wildcard route + dispatcher pattern (deep URL hierarchy)

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::circuit_breaker::BreakerScope;
use crate::config::{ProxyEntry, UpstreamAuth};
use crate::registry::{
    origin_identity, proxy_fetch, proxy_fetch_conditional, proxy_fetch_text, read_validators,
    record_origin, recorded_origin, write_validators, ProxyError, Revalidation, UpstreamMiss,
    Validators,
};
use crate::registry_type::RegistryType;
use crate::sources::{candidates_for_config, sources_for_config};
use crate::upstream_client::UpstreamError;
use crate::upstream_select::{
    probe_from_proxy_error, rank_candidates, ProbeOutcome, RankCandidate,
};
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::collections::HashMap;
use std::time::Duration;

pub fn routes() -> Router<AppState> {
    Router::new()
        // Ping — must come before the wildcard.
        // v1/ping is required: Conan 2.x client calls GET /v1/ping first
        // (ClientV2Router.ping()) before any v2 API calls (#901).
        .route("/conan/v1/ping", get(ping))
        .route("/conan/v2/ping", get(ping))
        // Search
        .route("/conan/v2/conans/search", get(search))
        // Recipe file download (deepest, most specific — must be before shorter patterns)
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/revisions/{prev}/files/{filename}",
            get(package_file_download),
        )
        // Package file listing
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/revisions/{prev}/files",
            get(package_file_list),
        )
        // Package revision list
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/revisions",
            get(package_revisions),
        )
        // Package latest revision
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/packages/{pkg_id}/latest",
            get(package_latest),
        )
        // Recipe file download
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/files/{filename}",
            get(recipe_file_download),
        )
        // Recipe file listing
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/files",
            get(recipe_file_list),
        )
        // Recipe revision list
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions",
            get(recipe_revisions),
        )
        // Recipe latest revision
        .route(
            "/conan/v2/conans/{name}/{ver}/{user}/{chan}/latest",
            get(recipe_latest),
        )
}

// ── Ping ──────────────────────────────────────────────────────────────

async fn ping() -> Response {
    (
        StatusCode::OK,
        [
            ("X-Conan-Server-Capabilities", "revisions"),
            ("Content-Type", "text/plain"),
        ],
        "",
    )
        .into_response()
}

// ── Search ────────────────────────────────────────────────────────────

async fn search(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let query = params.get("q").cloned().unwrap_or_default();
    if query.len() > 256 {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // #68 namespace isolation: never forward a search term matching an internal
    // namespace upstream (dependency confusion) — return an empty result set.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &query,
    ) {
        return with_json(br#"{"results":[]}"#.to_vec());
    }

    // No upstream when the operator switched it off: nothing beyond what is stored is searched.
    let ups = search_upstreams(&state);
    if ups.is_empty() {
        return with_json(br#"{"results":[]}"#.to_vec());
    }
    let encoded_query = encode_search_query(&query);
    let mut miss = UpstreamMiss::default();
    let mut failed = false;
    for up in &ups {
        let url = format!(
            "{}/v2/conans/search?q={}",
            up.url().trim_end_matches('/'),
            encoded_query
        );
        match proxy_fetch_text(
            &state.http_client,
            &url,
            Duration::from_secs(state.config.conan.proxy_timeout),
            up.auth().map(UpstreamAuth::Basic),
            None,
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::Conan, up.url()),
        )
        .await
        {
            Ok(text) => {
                state.metrics.record_download("conan");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    format!("search:{}", query),
                    crate::registry_type::RegistryType::Conan,
                    "PROXY",
                    &crate::sources::source_name_for_upstream(
                        &state.config,
                        RegistryType::Conan,
                        up.url(),
                    ),
                ));
                return with_json(text.into_bytes());
            }
            Err(e) => {
                if matches!(e, ProxyError::Refused) {
                    return UpstreamMiss::of(&e).response("conan", &format!("search:{query}"));
                }
                tracing::debug!(error = ?e, "Conan search error");
                if !matches!(e, ProxyError::NotFound) {
                    failed = true;
                }
                miss.record(&e);
            }
        }
    }
    if failed {
        return miss
            .for_listing()
            .response("conan", &format!("search:{query}"));
    }
    StatusCode::NOT_FOUND.into_response()
}

// ── Recipe latest revision (TTL cached) ───────────────────────────────

async fn recipe_latest(
    State(state): State<AppState>,
    Path((name, ver, user, chan)): Path<(String, String, String, String)>,
) -> Response {
    if !is_valid_ref(&name) || !is_valid_ref(&ver) || !is_valid_ref(&user) || !is_valid_ref(&chan) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let storage_key = format!("conan/{}/latest.json", ref_str);

    // Eager cache read — preserve data for serve-stale fallback
    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.conan.metadata_ttl) {
                state.metrics.record_download("conan");
                state.metrics.record_cache_hit("conan");
                return with_json(data.to_vec());
            }
        }
    }

    // #68 namespace isolation: an internal-namespace recipe must never be fetched
    // upstream (dependency confusion). Serve any local copy (the fresh path returned
    // above), else block — never proxy.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    ) {
        if let Some(ref data) = cached_data {
            state.metrics.record_download("conan");
            state.metrics.record_cache_hit("conan");
            return with_json(data.to_vec());
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("conan", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // The fetch helpers answer from storage alone when the upstream is switched off.
    let ups = configured_upstreams(&state);
    let path = format!("/v2/conans/{}/latest", ref_str);

    fetch_and_cache_json(
        &state,
        &path,
        &storage_key,
        &ref_str,
        cached_data,
        &name,
        &ups,
    )
    .await
}

// ── Recipe revisions (TTL cached) ─────────────────────────────────────

async fn recipe_revisions(
    State(state): State<AppState>,
    Path((name, ver, user, chan)): Path<(String, String, String, String)>,
) -> Response {
    if !is_valid_ref(&name) || !is_valid_ref(&ver) || !is_valid_ref(&user) || !is_valid_ref(&chan) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let storage_key = format!("conan/{}/revisions.json", ref_str);

    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.conan.metadata_ttl) {
                state.metrics.record_download("conan");
                state.metrics.record_cache_hit("conan");
                return with_json(data.to_vec());
            }
        }
    }

    // #68 namespace isolation: an internal-namespace recipe must never be fetched
    // upstream (dependency confusion). Serve any local copy (the fresh path returned
    // above), else block — never proxy.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    ) {
        if let Some(ref data) = cached_data {
            state.metrics.record_download("conan");
            state.metrics.record_cache_hit("conan");
            return with_json(data.to_vec());
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("conan", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // The fetch helpers answer from storage alone when the upstream is switched off.
    let ups = configured_upstreams(&state);
    let path = format!("/v2/conans/{}/revisions", ref_str);

    fetch_and_cache_json(
        &state,
        &path,
        &storage_key,
        &ref_str,
        cached_data,
        &name,
        &ups,
    )
    .await
}

// ── Recipe file listing (immutable — scoped to revision) ──────────────

async fn recipe_file_list(
    State(state): State<AppState>,
    Path((name, ver, user, chan, rrev)): Path<(String, String, String, String, String)>,
) -> Response {
    if !is_valid_ref(&name)
        || !is_valid_ref(&ver)
        || !is_valid_ref(&user)
        || !is_valid_ref(&chan)
        || !is_valid_revision(&rrev)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let storage_key = format!("conan/{}/revisions/{}/files.json", ref_str, rrev);

    // Immutable: if cached, serve directly
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    if let Some(data) = cached {
        state.metrics.record_download("conan");
        state.metrics.record_cache_hit("conan");
        return with_json(data.to_vec());
    }

    // #68 namespace isolation: a cached internal recipe's file list was served above;
    // an internal name with no local copy must not be fetched upstream, and one whose copy the
    // store could not read is unavailable, not absent.
    if let Some(e) = read_failure.as_ref().filter(|_| {
        crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
    }) {
        return crate::registry::local_copy_unreadable("conan", &storage_key, e);
    }
    if let Some(response) = crate::curation::check_namespace_isolation(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    ) {
        return response;
    }

    // The fetch helpers answer from storage alone when the upstream is switched off.
    let ups = configured_upstreams(&state);
    let path = format!("/v2/conans/{}/revisions/{}/files", ref_str, rrev);

    fetch_and_cache_immutable_json(&state, &path, &storage_key, &ref_str, &name, &ups).await
}

// ── Recipe file download (immutable) ──────────────────────────────────

async fn recipe_file_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, ver, user, chan, rrev, filename)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Response {
    if !is_valid_ref(&name)
        || !is_valid_ref(&ver)
        || !is_valid_ref(&user)
        || !is_valid_ref(&chan)
        || !is_valid_revision(&rrev)
        || !is_valid_filename(&filename)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let artifact = format!("{} rrev={} {}", ref_str, rrev, filename);

    // Extract publish date from cached revision metadata
    let publish_date = extract_conan_publish_date(
        &state.storage,
        &name,
        &ver,
        &user,
        &chan,
        state.config.server.trust_upstream_dates,
    )
    .await;

    // Curation check. #733 serve-local: an internal-namespace recipe is operator-owned — skip
    // curation and serve any local copy below; block the upstream branch separately.
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    );
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            &headers,
            crate::curation::RegistryType::Conan,
            &name,
            crate::curation::RequestVersion::Known(ver.to_string()),
            publish_date,
        ) {
            return response;
        }
    }

    let storage_key = format!("conan/{}/revisions/{}/files/{}", ref_str, rrev, filename);

    // Immutable cache. get_verified discharges the integrity witness at serve
    // (compile-time guarantee — see crate::verified).
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get_verified(&storage_key).await);
    if let Some(outcome) = cached {
        use nora_registry::verified::{verified_body, GateOutcome};
        let data = match outcome {
            GateOutcome::Verified(blob) => verified_body(blob),
            GateOutcome::Unpinned(blob) => blob.into_inner(),
        };
        // Curation integrity
        if let Some(response) = crate::curation::verify_integrity(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
            Some(&ver),
            &data,
        ) {
            return response;
        }

        let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
            state.config.curation.conan.quarantine.as_ref().or(state
                .config
                .curation
                .quarantine
                .as_ref()),
            state
                .config
                .curation
                .conan
                .quarantine_ttl
                .as_deref()
                .or(state.config.curation.quarantine_ttl.as_deref()),
        );
        if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
            &state.digest_store,
            "conan",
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
            &[&storage_key],
            &headers,
            data.len() as u64,
            "application/octet-stream",
            &[],
        )
        .await
        {
            if response.status() == StatusCode::PARTIAL_CONTENT {
                state.metrics.record_download("conan");
                state.metrics.record_cache_hit("conan");
            }
            return response;
        }

        state.metrics.record_download("conan");
        state.metrics.record_cache_hit("conan");
        let source_name = crate::sources::source_name_for_cache(
            &state.storage,
            &state.config,
            RegistryType::Conan,
            &storage_key,
        )
        .await
        .unwrap_or_else(|| "local".to_string());
        state.activity.push(ActivityEntry::new(
            ActionType::CacheHit,
            artifact,
            crate::registry_type::RegistryType::Conan,
            "CACHE",
            &source_name,
        ));
        return with_binary(data.to_vec());
    }

    // #733: an internal-namespace recipe with no local copy is never proxied upstream.
    if internal {
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("conan", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // Fetch from upstream — none when the operator switched it off.
    let path = format!(
        "/v2/conans/{}/revisions/{}/files/{}",
        ref_str, rrev, filename
    );
    fetch_binary_ranked(
        &state,
        &path,
        &storage_key,
        &artifact,
        &name,
        &ver,
        state.config.conan.proxy_timeout,
        publish_date,
        "Conan recipe file download error",
    )
    .await
}

// ── Package latest revision (TTL cached) ──────────────────────────────

async fn package_latest(
    State(state): State<AppState>,
    Path((name, ver, user, chan, rrev, pkg_id)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Response {
    if !is_valid_ref(&name)
        || !is_valid_ref(&ver)
        || !is_valid_ref(&user)
        || !is_valid_ref(&chan)
        || !is_valid_revision(&rrev)
        || !is_valid_revision(&pkg_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let storage_key = format!(
        "conan/{}/revisions/{}/packages/{}/latest.json",
        ref_str, rrev, pkg_id
    );

    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.conan.metadata_ttl) {
                state.metrics.record_download("conan");
                state.metrics.record_cache_hit("conan");
                return with_json(data.to_vec());
            }
        }
    }

    // #68 namespace isolation: an internal-namespace package must never be fetched
    // upstream (dependency confusion). Serve any local copy (the fresh path returned
    // above), else block — never proxy.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    ) {
        if let Some(ref data) = cached_data {
            state.metrics.record_download("conan");
            state.metrics.record_cache_hit("conan");
            return with_json(data.to_vec());
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("conan", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // The fetch helpers answer from storage alone when the upstream is switched off.
    let ups = configured_upstreams(&state);
    let path = format!(
        "/v2/conans/{}/revisions/{}/packages/{}/latest",
        ref_str, rrev, pkg_id
    );

    fetch_and_cache_json(
        &state,
        &path,
        &storage_key,
        &ref_str,
        cached_data,
        &name,
        &ups,
    )
    .await
}

// ── Package revisions (TTL cached) ────────────────────────────────────

async fn package_revisions(
    State(state): State<AppState>,
    Path((name, ver, user, chan, rrev, pkg_id)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Response {
    if !is_valid_ref(&name)
        || !is_valid_ref(&ver)
        || !is_valid_ref(&user)
        || !is_valid_ref(&chan)
        || !is_valid_revision(&rrev)
        || !is_valid_revision(&pkg_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let storage_key = format!(
        "conan/{}/revisions/{}/packages/{}/revisions.json",
        ref_str, rrev, pkg_id
    );

    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.conan.metadata_ttl) {
                state.metrics.record_download("conan");
                state.metrics.record_cache_hit("conan");
                return with_json(data.to_vec());
            }
        }
    }

    // #68 namespace isolation: an internal-namespace package must never be fetched
    // upstream (dependency confusion). Serve any local copy (the fresh path returned
    // above), else block — never proxy.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    ) {
        if let Some(ref data) = cached_data {
            state.metrics.record_download("conan");
            state.metrics.record_cache_hit("conan");
            return with_json(data.to_vec());
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("conan", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // The fetch helpers answer from storage alone when the upstream is switched off.
    let ups = configured_upstreams(&state);
    let path = format!(
        "/v2/conans/{}/revisions/{}/packages/{}/revisions",
        ref_str, rrev, pkg_id
    );

    fetch_and_cache_json(
        &state,
        &path,
        &storage_key,
        &ref_str,
        cached_data,
        &name,
        &ups,
    )
    .await
}

// ── Package file listing (immutable — scoped to PREV) ─────────────────

async fn package_file_list(
    State(state): State<AppState>,
    Path((name, ver, user, chan, rrev, pkg_id, prev)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Response {
    if !is_valid_ref(&name)
        || !is_valid_ref(&ver)
        || !is_valid_ref(&user)
        || !is_valid_ref(&chan)
        || !is_valid_revision(&rrev)
        || !is_valid_revision(&pkg_id)
        || !is_valid_revision(&prev)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let storage_key = format!(
        "conan/{}/revisions/{}/packages/{}/revisions/{}/files.json",
        ref_str, rrev, pkg_id, prev
    );

    // Immutable
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    if let Some(data) = cached {
        state.metrics.record_download("conan");
        state.metrics.record_cache_hit("conan");
        return with_json(data.to_vec());
    }

    // #68 namespace isolation: a cached internal package's file list was served above;
    // an internal name with no local copy must not be fetched upstream, and one whose copy the
    // store could not read is unavailable, not absent.
    if let Some(e) = read_failure.as_ref().filter(|_| {
        crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
    }) {
        return crate::registry::local_copy_unreadable("conan", &storage_key, e);
    }
    if let Some(response) = crate::curation::check_namespace_isolation(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    ) {
        return response;
    }

    // The fetch helpers answer from storage alone when the upstream is switched off.
    let ups = configured_upstreams(&state);
    let path = format!(
        "/v2/conans/{}/revisions/{}/packages/{}/revisions/{}/files",
        ref_str, rrev, pkg_id, prev
    );

    fetch_and_cache_immutable_json(&state, &path, &storage_key, &ref_str, &name, &ups).await
}

// ── Package file download (immutable) ─────────────────────────────────

async fn package_file_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, ver, user, chan, rrev, pkg_id, prev, filename)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Response {
    if !is_valid_ref(&name)
        || !is_valid_ref(&ver)
        || !is_valid_ref(&user)
        || !is_valid_ref(&chan)
        || !is_valid_revision(&rrev)
        || !is_valid_revision(&pkg_id)
        || !is_valid_revision(&prev)
        || !is_valid_filename(&filename)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let artifact = format!("{}#{}:{}#{} {}", ref_str, rrev, pkg_id, prev, filename);

    // Extract publish date from cached revision metadata
    let publish_date = extract_conan_publish_date(
        &state.storage,
        &name,
        &ver,
        &user,
        &chan,
        state.config.server.trust_upstream_dates,
    )
    .await;

    // Curation check. #733 serve-local: an internal-namespace package is operator-owned — skip
    // curation and serve any local copy below; block the upstream branch separately.
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Conan,
        &name,
    );
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            &headers,
            crate::curation::RegistryType::Conan,
            &name,
            crate::curation::RequestVersion::Known(ver.to_string()),
            publish_date,
        ) {
            return response;
        }
    }

    let storage_key = format!(
        "conan/{}/revisions/{}/packages/{}/revisions/{}/files/{}",
        ref_str, rrev, pkg_id, prev, filename
    );

    // Immutable cache. get_verified discharges the integrity witness at serve
    // (compile-time guarantee — see crate::verified).
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get_verified(&storage_key).await);
    if let Some(outcome) = cached {
        use nora_registry::verified::{verified_body, GateOutcome};
        let data = match outcome {
            GateOutcome::Verified(blob) => verified_body(blob),
            GateOutcome::Unpinned(blob) => blob.into_inner(),
        };
        // Curation integrity
        if let Some(response) = crate::curation::verify_integrity(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
            Some(&ver),
            &data,
        ) {
            return response;
        }

        let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
            state.config.curation.conan.quarantine.as_ref().or(state
                .config
                .curation
                .quarantine
                .as_ref()),
            state
                .config
                .curation
                .conan
                .quarantine_ttl
                .as_deref()
                .or(state.config.curation.quarantine_ttl.as_deref()),
        );
        if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
            &state.digest_store,
            "conan",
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
            &[&storage_key],
            &headers,
            data.len() as u64,
            "application/octet-stream",
            &[],
        )
        .await
        {
            if response.status() == StatusCode::PARTIAL_CONTENT {
                state.metrics.record_download("conan");
                state.metrics.record_cache_hit("conan");
            }
            return response;
        }

        state.metrics.record_download("conan");
        state.metrics.record_cache_hit("conan");
        let source_name = crate::sources::source_name_for_cache(
            &state.storage,
            &state.config,
            RegistryType::Conan,
            &storage_key,
        )
        .await
        .unwrap_or_else(|| "local".to_string());
        state.activity.push(ActivityEntry::new(
            ActionType::CacheHit,
            artifact,
            crate::registry_type::RegistryType::Conan,
            "CACHE",
            &source_name,
        ));
        return with_binary(data.to_vec());
    }

    // #733: an internal-namespace package with no local copy is never proxied upstream.
    if internal {
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("conan", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Conan,
            &name,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // Fetch from upstream — none when the operator switched it off.
    let path = format!(
        "/v2/conans/{}/revisions/{}/packages/{}/revisions/{}/files/{}",
        ref_str, rrev, pkg_id, prev, filename
    );
    fetch_binary_ranked(
        &state,
        &path,
        &storage_key,
        &artifact,
        &name,
        &ver,
        state.config.conan.proxy_timeout_dl,
        publish_date,
        "Conan package file download error",
    )
    .await
}

// ── Shared fetch helpers ──────────────────────────────────────────────

/// Fetch an immutable recipe or package file, walking the ranked upstreams, caching it and
/// recording its source in `highest_version` mode.
#[allow(clippy::too_many_arguments)]
async fn fetch_binary_ranked(
    state: &AppState,
    path: &str,
    storage_key: &str,
    artifact: &str,
    package_name: &str,
    ver: &str,
    timeout_secs: u64,
    publish_date: Option<i64>,
    error_label: &'static str,
) -> Response {
    // Fetch from upstream — none when the operator switched it off.
    let ups = configured_upstreams(state);
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let order = match ordered_candidates(state, &ups, package_name, storage_key).await {
        Ok(order) => order,
        Err(response) => return response,
    };
    if order.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut miss = UpstreamMiss::default();
    let mut failed = false;
    for index in order {
        let up = &ups[index];
        let url = format!("{}{}", up.url().trim_end_matches('/'), path);
        match proxy_fetch(
            &state.http_client,
            &url,
            Duration::from_secs(timeout_secs),
            up.auth().map(UpstreamAuth::Basic),
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::Conan, up.url()),
        )
        .await
        {
            Ok(bytes) => {
                // The allowlist's pinned integrity holds on the first download too, before anything is cached:
                // the cache-hit branch checks the same rule.
                if let Some(response) = crate::curation::verify_integrity(
                    &state.curation().curation_engine,
                    crate::curation::RegistryType::Conan,
                    package_name,
                    Some(ver),
                    &bytes,
                ) {
                    return response;
                }
                state.metrics.record_download("conan");
                state.metrics.record_cache_miss("conan");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    artifact.to_string(),
                    crate::registry_type::RegistryType::Conan,
                    "PROXY",
                    &crate::sources::source_name_for_upstream(
                        &state.config,
                        RegistryType::Conan,
                        up.url(),
                    ),
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "conan", ""));

                if let Err(e) = state.storage.put(storage_key, &bytes).await {
                    tracing::warn!(key = %storage_key, error = ?e, "conan: failed to cache file");
                } else if let Err(e) = record_origin(&state.storage, storage_key, up.url()).await {
                    tracing::warn!(key = %storage_key, error = ?e, "conan: failed to record file origin");
                }
                let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                    state.config.curation.conan.quarantine.as_ref().or(state
                        .config
                        .curation
                        .quarantine
                        .as_ref()),
                    state
                        .config
                        .curation
                        .conan
                        .quarantine_ttl
                        .as_deref()
                        .or(state.config.curation.quarantine_ttl.as_deref()),
                );
                if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                    &state.digest_store,
                    "conan",
                    &bytes,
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
                return with_binary(bytes);
            }
            Err(e) => {
                if matches!(e, ProxyError::Refused) {
                    return UpstreamMiss::of(&e).response("conan", storage_key);
                }
                tracing::debug!(error = ?e, "{}", error_label);
                if !matches!(e, ProxyError::NotFound) {
                    failed = true;
                }
                miss.record(&e);
            }
        }
    }
    if failed {
        return miss.for_listing().response("conan", storage_key);
    }
    StatusCode::NOT_FOUND.into_response()
}

/// Fetch JSON from upstream metadata, cache with TTL (mutable content), ranking upstreams and
/// recording the source in `highest_version` mode.
async fn fetch_and_cache_json(
    state: &AppState,
    path: &str,
    storage_key: &str,
    artifact: &str,
    cached: Option<Bytes>,
    package_name: &str,
    ups: &[ProxyEntry],
) -> Response {
    // No upstream when the operator switched it off: what is stored is all there is.
    if ups.is_empty() {
        return match cached {
            Some(data) => with_json(data.to_vec()),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let order = match ordered_candidates(state, ups, package_name, storage_key).await {
        Ok(order) => order,
        Err(response) => return response,
    };
    if order.is_empty() {
        return match cached {
            Some(data) => with_json(data.to_vec()),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let recorded = recorded_origin(&state.storage, storage_key).await;
    let cached_validators = if state.config.conan.revalidate {
        read_validators(&state.storage, storage_key)
            .await
            .unwrap_or_default()
    } else {
        Validators::default()
    };
    let mut miss = UpstreamMiss::default();
    let mut failed = false;
    for &index in &order {
        let up = &ups[index];
        let send_validators = recorded.is_none()
            || recorded.as_deref() == Some(origin_identity(RegistryType::Conan, up.url()).as_str());
        let validators = if send_validators {
            cached_validators.clone()
        } else {
            Validators::default()
        };
        let had_validators = validators.is_some();
        let url = format!("{}{}", up.url().trim_end_matches('/'), path);
        match proxy_fetch_conditional(
            &state.http_client,
            &url,
            Duration::from_secs(state.config.conan.proxy_timeout),
            up.auth().map(UpstreamAuth::Basic),
            &validators,
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::Conan, up.url()),
        )
        .await
        {
            Ok(Revalidation::NotModified) => {
                if !validators.is_some() {
                    failed = true;
                    miss.record(&ProxyError::Upstream(304));
                    continue;
                }
                let body = match state.storage.get(storage_key).await {
                    Ok(body) => body,
                    Err(_) => match cached.clone() {
                        Some(body) => body,
                        None => {
                            failed = true;
                            miss.record(&ProxyError::Network("cached metadata vanished".into()));
                            continue;
                        }
                    },
                };
                crate::metrics::PROXY_UPSTREAM_304_TOTAL
                    .with_label_values(&["conan"])
                    .inc();
                crate::metrics::PROXY_REVALIDATION_BYTES_SAVED_TOTAL
                    .with_label_values(&["conan"])
                    .inc_by(body.len() as u64);
                state.metrics.record_download("conan");
                state.metrics.record_cache_hit("conan");
                if let Err(e) = state.storage.put(storage_key, &body).await {
                    tracing::warn!(key = %storage_key, error = ?e, "conan proxy: failed to refresh metadata");
                } else if let Err(e) = record_origin(&state.storage, storage_key, up.url()).await {
                    tracing::warn!(key = %storage_key, error = ?e, "conan proxy: failed to record metadata origin");
                }
                return with_json(body.to_vec());
            }
            Ok(Revalidation::Modified { body, validators }) => {
                state.metrics.record_download("conan");
                state.metrics.record_cache_miss("conan");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    artifact.to_string(),
                    crate::registry_type::RegistryType::Conan,
                    "PROXY",
                    &crate::sources::source_name_for_upstream(
                        &state.config,
                        RegistryType::Conan,
                        up.url(),
                    ),
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "conan", ""));

                let raw = Bytes::from(body);
                if let Err(e) = state.storage.put(storage_key, &raw).await {
                    tracing::warn!(key = %storage_key, error = ?e, "conan proxy: failed to cache metadata");
                } else {
                    if let Err(e) = record_origin(&state.storage, storage_key, up.url()).await {
                        tracing::warn!(key = %storage_key, error = ?e, "conan proxy: failed to record metadata origin");
                    }
                    write_validators(&state.storage, storage_key, &validators).await;
                }
                return with_json(raw.to_vec());
            }
            Err(e) => {
                if had_validators {
                    crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                        .with_label_values(&["conan"])
                        .inc();
                }
                if matches!(e, ProxyError::Refused) {
                    return UpstreamMiss::of(&e).response("conan", storage_key);
                }
                tracing::debug!(url, error = ?e, "Conan upstream error");
                if !matches!(e, ProxyError::NotFound) {
                    failed = true;
                }
                miss.record(&e);
            }
        }
    }
    if failed {
        if let Some(ref data) = cached {
            if state.config.conan.serve_stale {
                tracing::warn!(
                    registry = "conan",
                    artifact,
                    "Conan upstream error, serving stale metadata"
                );
                return (
                    StatusCode::OK,
                    [
                        (
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/json"),
                        ),
                        (
                            header::CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=0, must-revalidate"),
                        ),
                        (
                            axum::http::header::HeaderName::from_static("x-nora-stale"),
                            axum::http::header::HeaderValue::from_static("true"),
                        ),
                    ],
                    data.to_vec(),
                )
                    .into_response();
            }
        }
        return miss.for_listing().response("conan", storage_key);
    }
    StatusCode::NOT_FOUND.into_response()
}

/// Fetch JSON from upstream, cache immutably (content scoped to revision, never changes),
/// selecting the ranked upstream and recording the source in `highest_version` mode.
async fn fetch_and_cache_immutable_json(
    state: &AppState,
    path: &str,
    storage_key: &str,
    artifact: &str,
    package_name: &str,
    ups: &[ProxyEntry],
) -> Response {
    // No upstream when the operator switched it off.
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let order = match immutable_candidates(state, ups, package_name, storage_key).await {
        Ok(order) => order,
        Err(response) => return response,
    };
    if order.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut miss = UpstreamMiss::default();
    let mut failed = false;
    for index in order {
        let up = &ups[index];
        let url = format!("{}{}", up.url().trim_end_matches('/'), path);
        match proxy_fetch_text(
            &state.http_client,
            &url,
            Duration::from_secs(state.config.conan.proxy_timeout),
            up.auth().map(UpstreamAuth::Basic),
            None,
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::Conan, up.url()),
        )
        .await
        {
            Ok(text) => {
                state.metrics.record_download("conan");
                state.metrics.record_cache_miss("conan");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    artifact.to_string(),
                    crate::registry_type::RegistryType::Conan,
                    "PROXY",
                    &crate::sources::source_name_for_upstream(
                        &state.config,
                        RegistryType::Conan,
                        up.url(),
                    ),
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "conan", ""));

                if let Err(e) = state.storage.put(storage_key, text.as_bytes()).await {
                    tracing::warn!(key = %storage_key, error = ?e, "conan proxy: failed to cache metadata");
                } else if let Err(e) = record_origin(&state.storage, storage_key, up.url()).await {
                    tracing::warn!(key = %storage_key, error = ?e, "conan proxy: failed to record metadata origin");
                }
                return with_json(text.into_bytes());
            }
            Err(e) => {
                if matches!(e, ProxyError::Refused) {
                    return UpstreamMiss::of(&e).response("conan", storage_key);
                }
                tracing::debug!(url, error = ?e, "Conan upstream error");
                if !matches!(e, ProxyError::NotFound) {
                    failed = true;
                }
                miss.record(&e);
            }
        }
    }
    if failed {
        return miss.for_listing().response("conan", storage_key);
    }
    StatusCode::NOT_FOUND.into_response()
}

// ── Helpers ──────────────────────────────────────────────────────────

/// Extract publish date from cached Conan recipe revision metadata.
///
/// Conan v2 `latest.json` contains:
/// ```json
/// { "revision": "abc123", "time": "2024-01-15T10:30:00.000+0000" }
/// ```
async fn extract_conan_publish_date(
    storage: &crate::storage::Storage,
    name: &str,
    ver: &str,
    user: &str,
    chan: &str,
    trust_upstream: bool,
) -> Option<i64> {
    let ref_str = format!("{}/{}/{}/{}", name, ver, user, chan);
    let meta_key = format!("conan/{}/latest.json", ref_str);
    // #513: untrusted upstream dates → NORA cache mtime, never upstream time.
    if !trust_upstream {
        return crate::curation::extract_mtime_as_publish_date(storage, &meta_key).await;
    }
    let data = storage.get(&meta_key).await.ok()?;
    let json: serde_json::Value = serde_json::from_slice(&data).ok()?;
    let date_str = json.get("time")?.as_str()?;
    crate::curation::parse_iso8601_to_unix(date_str)
}

/// The configured upstreams in written order (indices match the format's effective list).
fn configured_upstreams(state: &AppState) -> Vec<ProxyEntry> {
    state.config.conan.upstreams()
}

/// Upstreams for a search request without a package coordinate: every non-explicit source in
/// effective source order.
fn search_upstreams(state: &AppState) -> Vec<ProxyEntry> {
    let ups = configured_upstreams(state);
    sources_for_config(&state.config, RegistryType::Conan)
        .into_iter()
        .filter(|source| !source.explicit)
        .filter_map(|source| source.upstream_index)
        .filter_map(|index| ups.get(index))
        .filter(|up| !up.url().trim().is_empty())
        .cloned()
        .collect()
}

/// Rank cache TTLs from `metadata_ttl`: zero when it is not positive (every request probes),
/// otherwise the metadata TTL with at most 30 s for an empty ranking.
fn rank_ttls(state: &AppState) -> (Duration, Duration) {
    let secs = state.config.conan.metadata_ttl;
    if secs <= 0 {
        return (Duration::ZERO, Duration::ZERO);
    }
    let ttl = Duration::from_secs(secs as u64);
    (ttl, ttl.min(Duration::from_secs(30)))
}

/// Percent-encode a Conan search query as the upstream API takes it.
fn encode_search_query(query: &str) -> String {
    query
        .bytes()
        .flat_map(|b| {
            if b.is_ascii_alphanumeric()
                || b == b'-'
                || b == b'_'
                || b == b'.'
                || b == b'*'
                || b == b'/'
            {
                vec![b as char]
            } else if b == b' ' {
                vec!['+']
            } else {
                format!("%{:02X}", b).chars().collect()
            }
        })
        .collect()
}

/// The versions of `name` one search response names.
fn search_versions(body: &str, name: &str) -> Option<Vec<String>> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let results = json.get("results")?.as_array()?;
    let mut versions = Vec::new();
    for item in results {
        let Some(reference) = item.as_str() else {
            continue;
        };
        let name_version = reference.split('@').next().unwrap_or(reference);
        if let Some((pkg, version)) = name_version.split_once('/') {
            if pkg == name && !version.is_empty() {
                versions.push(version.to_string());
            }
        }
    }
    Some(versions)
}

/// One upstream's answer to the search probe of package `name`: the versions its search
/// results list for the package.
async fn probe_package(
    state: &AppState,
    up: &ProxyEntry,
    name: &str,
) -> Result<ProbeOutcome, UpstreamError> {
    let encoded = encode_search_query(name);
    let base = up.url().trim_end_matches('/');
    let mut urls = vec![
        format!("{base}/v2/conans/search?q={encoded}"),
        format!("{base}/v2/conans/search?name={encoded}"),
    ];
    let mut last = Ok(ProbeOutcome::Missing);
    for url in urls.drain(..) {
        match proxy_fetch_text(
            &state.http_client,
            &url,
            Duration::from_secs(state.config.conan.proxy_timeout),
            up.auth().map(UpstreamAuth::Basic),
            None,
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::Conan, up.url()),
        )
        .await
        {
            Ok(text) => match search_versions(&text, name) {
                Some(versions) if versions.is_empty() => {
                    last = Ok(ProbeOutcome::Missing);
                    return last;
                }
                Some(versions) => return Ok(ProbeOutcome::Versions(versions)),
                None => {
                    // Valid JSON without a results list, or not JSON at all: cannot tell.
                    return Ok(
                        if serde_json::from_str::<serde_json::Value>(&text).is_ok() {
                            ProbeOutcome::Unknown
                        } else {
                            ProbeOutcome::Failed
                        },
                    );
                }
            },
            Err(ProxyError::NotFound) | Err(ProxyError::Upstream(400..=499)) => {
                last = probe_from_proxy_error(&ProxyError::NotFound, up.url());
            }
            Err(e) => return probe_from_proxy_error(&e, up.url()),
        }
    }
    last
}

/// The candidate upstream indices ranked for package `name` under the anchored source model.
/// Returns indices into `ups`; empty means no upstream candidate remains.
async fn ranked_order(
    state: &AppState,
    ups: &[ProxyEntry],
    name: &str,
) -> Result<Vec<usize>, Response> {
    let sources = candidates_for_config(&state.config, RegistryType::Conan, name);
    let candidate_indices: Vec<Option<usize>> = sources
        .iter()
        .map(|source| {
            source
                .upstream_index
                .filter(|&index| ups.get(index).is_some_and(|up| !up.url().trim().is_empty()))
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
            .iter()
            .filter_map(|&i| candidate_indices[i])
            .collect());
    }
    let cand_urls: Vec<Option<String>> = candidate_indices
        .iter()
        .map(|index| index.map(|i| ups[i].url().to_string()))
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
    let (ttl, negative_ttl) = rank_ttls(state);
    let probe_name = name.to_string();
    let ranked = match rank_candidates(
        state,
        RegistryType::Conan,
        name,
        &cands,
        false,
        ttl,
        negative_ttl,
        |index, _url| {
            let state = state.clone();
            let up = candidate_indices
                .get(index)
                .copied()
                .flatten()
                .and_then(|raw| ups.get(raw))
                .cloned();
            let name = probe_name.clone();
            async move {
                let Some(up) = up else {
                    return Ok(ProbeOutcome::Missing);
                };
                probe_package(&state, &up, &name).await
            }
        },
    )
    .await
    {
        Ok(ranked) => ranked,
        Err(UpstreamError::Refused(_)) => {
            return Err(UpstreamMiss::of(&ProxyError::Refused).response("conan", name));
        }
        Err(e) => {
            tracing::debug!(error = ?e, name, "Conan upstream ranking failed");
            return Err(StatusCode::BAD_GATEWAY.into_response());
        }
    };
    if ranked.is_empty() {
        return Ok(present
            .iter()
            .filter_map(|&i| candidate_indices[i])
            .collect());
    }
    Ok(ranked
        .into_iter()
        .filter_map(|candidate| candidate_indices.get(candidate).copied().flatten())
        .collect())
}

/// Indices to ask for an object: the anchored ranking of the candidate sources (or the
/// candidates in written order when none ranked, so failures match the upstreams actually asked).
async fn ordered_candidates(
    state: &AppState,
    ups: &[ProxyEntry],
    name: &str,
    _key: &str,
) -> Result<Vec<usize>, Response> {
    ranked_order(state, ups, name).await
}

/// The candidates for an immutable object: the same anchored ranking as metadata.
async fn immutable_candidates(
    state: &AppState,
    ups: &[ProxyEntry],
    name: &str,
    key: &str,
) -> Result<Vec<usize>, Response> {
    ordered_candidates(state, ups, name, key).await
}

use crate::cache_ttl::is_within_ttl;

fn with_json(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60, must-revalidate"),
            ),
        ],
        data,
    )
        .into_response()
}

fn with_binary(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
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

/// Validate a Conan reference component (name, version, user, channel).
/// Allows alphanumeric, hyphens, underscores, dots, and `_` (for `_/_` pattern).
fn is_valid_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.contains('/')
        && !s.contains('\0')
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '+')
}

/// Validate a revision hash (SHA-256 hex or short hash).
fn is_valid_revision(rev: &str) -> bool {
    !rev.is_empty()
        && rev.len() <= 128
        && rev
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c.is_ascii_alphanumeric())
}

/// Validate a filename in the Conan file listing.
fn is_valid_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.contains('/')
        && !name.contains('\0')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '+')
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_valid_refs() {
        assert!(is_valid_ref("zlib"));
        assert!(is_valid_ref("1.2.13"));
        assert!(is_valid_ref("_")); // user/channel can be _
        assert!(is_valid_ref("my-org"));
        assert!(is_valid_ref("boost"));
        assert!(is_valid_ref("1.0.0+build1"));
    }

    #[test]
    fn test_invalid_refs() {
        assert!(!is_valid_ref(""));
        assert!(!is_valid_ref("../evil"));
        assert!(!is_valid_ref("foo/bar"));
        assert!(!is_valid_ref("foo\0bar"));
        assert!(!is_valid_ref("foo bar"));
    }

    #[test]
    fn test_valid_revisions() {
        assert!(is_valid_revision("abc123"));
        assert!(is_valid_revision(
            "e4f7c8d90ab1234567890abcdef1234567890abc"
        ));
        assert!(is_valid_revision("0"));
    }

    #[test]
    fn test_invalid_revisions() {
        assert!(!is_valid_revision(""));
        assert!(!is_valid_revision("abc/def"));
        assert!(!is_valid_revision("abc def"));
    }

    #[test]
    fn test_valid_filenames() {
        assert!(is_valid_filename("conanfile.py"));
        assert!(is_valid_filename("conanmanifest.txt"));
        assert!(is_valid_filename("conan_package.tgz"));
        assert!(is_valid_filename("conan_sources.tgz"));
        assert!(is_valid_filename("conaninfo.txt"));
        assert!(is_valid_filename("conan_export.tgz"));
    }

    #[test]
    fn test_invalid_filenames() {
        assert!(!is_valid_filename(""));
        assert!(!is_valid_filename("../evil.txt"));
        assert!(!is_valid_filename("path/to/file"));
        assert!(!is_valid_filename("file\0name"));
    }

    #[test]
    fn test_ttl_fresh() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(is_within_ttl(now - 10, 3600));
    }

    #[test]
    fn test_ttl_expired() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(!is_within_ttl(now - 7200, 3600));
    }

    // ── multi-upstream selection ──────────────────────────────────────────

    mod multi_upstream {
        use crate::config::{Proxy, ProxyEntry};
        use crate::test_helpers::{
            body_bytes, create_test_context_with_config, send, upstream_paths,
        };
        use axum::http::{Method, StatusCode};
        use base64::Engine as _;
        use serde_json::json;
        use wiremock::matchers::{header as wm_header, method as wm_method, path as wm_path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        async fn mount_get(
            up: &MockServer,
            path: &str,
            auth: Option<&str>,
            response: ResponseTemplate,
            priority: Option<u8>,
        ) {
            let builder = Mock::given(wm_method("GET")).and(wm_path(path.to_string()));
            let builder = match auth {
                Some(credential) => builder.and(wm_header("authorization", credential)),
                None => builder,
            };
            let mock = builder.respond_with(response);
            let mock = match priority {
                Some(priority) => mock.with_priority(priority),
                None => mock,
            };
            mock.mount(up).await;
        }

        async fn mount_conan_upstream(
            tag: &str,
            versions: &[&str],
            auth: Option<&str>,
        ) -> MockServer {
            let up = MockServer::start().await;
            mount_get(
                &up,
                "/v2/conans/search",
                auth,
                ResponseTemplate::new(200).set_body_json(json!({
                    "results": versions.iter().map(|v| format!("zlib/{v}")).collect::<Vec<_>>()
                })),
                None,
            )
            .await;
            for ver in versions {
                mount_get(
                    &up,
                    &format!("/v2/conans/zlib/{ver}/_/_/latest"),
                    auth,
                    ResponseTemplate::new(200).set_body_json(json!({
                        "revision": "rrev",
                        "x-tag": tag,
                        "source": up.uri(),
                        "time": "2020-01-01T00:00:00.000+0000"
                    })),
                    None,
                )
                .await;
                mount_get(
                    &up,
                    &format!("/v2/conans/zlib/{ver}/_/_/revisions"),
                    auth,
                    ResponseTemplate::new(200).set_body_json(json!({
                        "revisions": ["rrev"],
                        "x-tag": tag,
                        "source": up.uri()
                    })),
                    None,
                )
                .await;
                mount_get(
                    &up,
                    &format!("/v2/conans/zlib/{ver}/_/_/revisions/rrev/files"),
                    auth,
                    ResponseTemplate::new(200).set_body_json(json!({
                        "files": {"conanfile.py": {}},
                        "x-tag": tag
                    })),
                    None,
                )
                .await;
                mount_get(
                    &up,
                    &format!("/v2/conans/zlib/{ver}/_/_/revisions/rrev/files/conanfile.py"),
                    auth,
                    ResponseTemplate::new(200)
                        .set_body_bytes(format!("recipe-{tag}-{ver}").into_bytes()),
                    None,
                )
                .await;
                mount_get(
                    &up,
                    &format!(
                        "/v2/conans/zlib/{ver}/_/_/revisions/rrev/packages/pkg/revisions/prev/files/pkg.tgz"
                    ),
                    auth,
                    ResponseTemplate::new(200)
                        .set_body_bytes(format!("pkg-{tag}-{ver}").into_bytes()),
                    None,
                )
                .await;
            }
            up
        }

        fn ctx(
            a: &MockServer,
            b: &MockServer,
            auth_b: Option<&str>,
        ) -> crate::test_helpers::TestContext {
            let entry_b = match auth_b {
                Some(credential) => ProxyEntry::Full(Proxy {
                    url: b.uri(),
                    auth: Some(crate::secrets::ProtectedString::new(credential.into())),
                    ..Default::default()
                }),
                None => ProxyEntry::Simple(b.uri()),
            };
            let entries = vec![ProxyEntry::Simple(a.uri()), entry_b];
            ctx_with_proxies(entries, Vec::new())
        }

        fn named(up: &MockServer, name: &str, ignore_version: bool, explicit: bool) -> ProxyEntry {
            ProxyEntry::Full(Proxy {
                url: up.uri(),
                name: Some(name.to_string()),
                ignore_version,
                explicit,
                ..Default::default()
            })
        }

        fn ctx_with_proxies(
            entries: Vec<ProxyEntry>,
            rules: Vec<crate::config::PackageSourceRule>,
        ) -> crate::test_helpers::TestContext {
            create_test_context_with_config(move |cfg| {
                cfg.conan.enabled = true;
                cfg.conan.proxies = entries;
                cfg.conan.package_sources = rules;
            })
        }

        #[tokio::test]
        async fn conan_highest_version_upstream_wins() {
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["1.0.0", "2.0.0"], None).await;
            let ctx = ctx(&a, &b, None);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "b");
        }

        #[tokio::test]
        async fn conan_equal_versions_keep_written_order() {
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["1.0.0"], None).await;
            let ctx = ctx(&a, &b, None);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "a");
        }

        #[tokio::test]
        async fn conan_unparseable_versions_keep_written_order() {
            let a = mount_conan_upstream("a", &["dev-main"], None).await;
            let b = mount_conan_upstream("b", &["dev-main"], None).await;
            let ctx = ctx(&a, &b, None);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/dev-main/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "a");
        }

        #[tokio::test]
        async fn conan_missing_version_falls_back_to_next_upstream() {
            let a = mount_conan_upstream("a", &["3.0.0"], None).await;
            let b = mount_conan_upstream("b", &["1.0.0"], None).await;
            let ctx = ctx(&a, &b, None);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/revisions",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "b");
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/revisions/rrev/files/conanfile.py",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(&body_bytes(resp).await[..], b"recipe-b-1.0.0");
        }

        #[tokio::test]
        async fn conan_failed_winner_falls_back() {
            let a = mount_conan_upstream("a", &["1.0.0", "2.0.0"], None).await;
            mount_get(
                &a,
                "/v2/conans/zlib/1.0.0/_/_/latest",
                None,
                ResponseTemplate::new(503),
                Some(1),
            )
            .await;
            let b = mount_conan_upstream("b", &["1.0.0"], None).await;
            let ctx = ctx(&a, &b, None);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "b");
        }

        #[tokio::test]
        async fn conan_metadata_is_single_source_and_hides_other_host() {
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["1.0.0", "2.0.0"], None).await;
            let a_uri = a.uri();
            let ctx = ctx(&a, &b, None);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["x-tag"], "b");
            assert!(!body.contains(&a_uri), "unselected host leaked: {body}");
        }

        #[tokio::test]
        async fn conan_credentials_go_only_to_their_own_upstream() {
            let credential = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("bot:s3cret")
            );
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["1.0.0", "2.0.0"], Some(&credential)).await;
            let ctx = ctx(&a, &b, Some("bot:s3cret"));
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/revisions/rrev/files/conanfile.py",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(&body_bytes(resp).await[..], b"recipe-b-1.0.0");
            let asked_a = a.received_requests().await.unwrap_or_default();
            assert!(!asked_a.is_empty(), "the probe asked upstream a");
            for request in asked_a {
                assert!(
                    request.headers.get("authorization").is_none(),
                    "upstream a received another upstream's credential"
                );
            }
        }

        #[tokio::test]
        async fn conan_rank_is_probed_once_within_ttl() {
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["1.0.0", "2.0.0"], None).await;
            let ctx = ctx(&a, &b, None);
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let before_a = upstream_paths(&a).await;
            let before_b = upstream_paths(&b).await;
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/revisions",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let after_a = upstream_paths(&a).await;
            let after_b = upstream_paths(&b).await;
            assert_eq!(after_a, before_a, "ranking probed upstream a again");
            assert_eq!(
                after_b
                    .iter()
                    .filter(|p| p.as_str() == "/v2/conans/search")
                    .count(),
                before_b
                    .iter()
                    .filter(|p| p.as_str() == "/v2/conans/search")
                    .count()
            );
            assert!(after_b
                .iter()
                .any(|p| p == "/v2/conans/zlib/1.0.0/_/_/revisions"));
        }

        #[tokio::test]
        async fn conan_ignore_version_sources_keep_written_order() {
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["2.0.0"], None).await;
            let ctx = ctx_with_proxies(
                vec![
                    named(&a, "alpha", true, false),
                    named(&b, "beta", true, false),
                ],
                Vec::new(),
            );
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "a");
            // Both anchors are probed for availability, but the written order decides the answer.
            assert!(!b.received_requests().await.unwrap_or_default().is_empty());
        }

        #[tokio::test]
        async fn conan_package_sources_limits_probing_and_serving() {
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["2.0.0"], None).await;
            let rules = vec![crate::config::PackageSourceRule {
                pattern: "zlib".to_string(),
                sources: vec!["alpha".to_string()],
            }];
            let ctx = ctx_with_proxies(
                vec![
                    named(&a, "alpha", false, false),
                    named(&b, "beta", false, false),
                ],
                rules,
            );
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "a");
            assert!(b.received_requests().await.unwrap_or_default().is_empty());

            let a2 = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b2 = mount_conan_upstream("b", &["2.0.0"], None).await;
            let local_only = vec![crate::config::PackageSourceRule {
                pattern: "zlib".to_string(),
                sources: vec!["local".to_string()],
            }];
            let ctx = ctx_with_proxies(
                vec![
                    named(&a2, "alpha", false, false),
                    named(&b2, "beta", false, false),
                ],
                local_only,
            );
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            assert!(a2.received_requests().await.unwrap_or_default().is_empty());
            assert!(b2.received_requests().await.unwrap_or_default().is_empty());
        }

        #[tokio::test]
        async fn conan_explicit_source_only_asked_when_named() {
            let a = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b = mount_conan_upstream("b", &["1.0.0", "2.0.0"], None).await;
            let ctx = ctx_with_proxies(
                vec![
                    named(&a, "alpha", false, false),
                    named(&b, "private", false, true),
                ],
                Vec::new(),
            );
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(b.received_requests().await.unwrap_or_default().is_empty());

            let a2 = mount_conan_upstream("a", &["1.0.0"], None).await;
            let b2 = mount_conan_upstream("b", &["1.0.0", "2.0.0"], None).await;
            let rules = vec![crate::config::PackageSourceRule {
                pattern: "zlib".to_string(),
                sources: vec!["private".to_string()],
            }];
            let ctx = ctx_with_proxies(
                vec![
                    named(&a2, "alpha", false, false),
                    named(&b2, "private", false, true),
                ],
                rules,
            );
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/2.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(a2.received_requests().await.unwrap_or_default().is_empty());
            assert!(!b2.received_requests().await.unwrap_or_default().is_empty());
        }

        #[tokio::test]
        async fn conan_ignore_version_anchor_splits_version_comparison_segments() {
            let alpha = mount_conan_upstream("alpha", &["1.0.0", "9.0.0"], None).await;
            let beta = mount_conan_upstream("beta", &["1.0.0"], None).await;
            let gamma = mount_conan_upstream("gamma", &["1.0.0", "2.0.0"], None).await;
            let delta = mount_conan_upstream("delta", &["1.0.0", "5.0.0"], None).await;
            let proxies = vec![
                named(&alpha, "alpha", false, false),
                named(&beta, "beta", true, false),
                named(&gamma, "gamma", false, false),
                named(&delta, "delta", false, false),
            ];
            let ctx = ctx_with_proxies(proxies, Vec::new());
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "alpha");

            let alpha_missing = MockServer::start().await;
            mount_get(
                &alpha_missing,
                "/v2/conans/search",
                None,
                ResponseTemplate::new(404),
                None,
            )
            .await;
            let beta2 = mount_conan_upstream("beta", &["1.0.0"], None).await;
            let gamma2 = mount_conan_upstream("gamma", &["1.0.0", "2.0.0"], None).await;
            let delta2 = mount_conan_upstream("delta", &["1.0.0", "5.0.0"], None).await;
            let proxies = vec![
                named(&alpha_missing, "alpha", false, false),
                named(&beta2, "beta", true, false),
                named(&gamma2, "gamma", false, false),
                named(&delta2, "delta", false, false),
            ];
            let ctx = ctx_with_proxies(proxies, Vec::new());
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "beta");

            let beta_missing = MockServer::start().await;
            mount_get(
                &beta_missing,
                "/v2/conans/search",
                None,
                ResponseTemplate::new(404),
                None,
            )
            .await;
            let gamma3 = mount_conan_upstream("gamma", &["1.0.0", "2.0.0"], None).await;
            let delta3 = mount_conan_upstream("delta", &["1.0.0", "5.0.0"], None).await;
            let proxies = vec![
                named(&alpha_missing, "alpha", false, false),
                named(&beta_missing, "beta", true, false),
                named(&gamma3, "gamma", false, false),
                named(&delta3, "delta", false, false),
            ];
            let ctx = ctx_with_proxies(proxies, Vec::new());
            let resp = send(
                &ctx.app,
                Method::GET,
                "/conan/v2/conans/zlib/1.0.0/_/_/latest",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["x-tag"], "delta");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use crate::test_helpers::{
        body_bytes, create_test_context_with_config, send, send_with_headers,
    };
    use axum::http::{Method, StatusCode};

    #[tokio::test]
    async fn test_conan_disabled_returns_404() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = false;
        });
        let resp = send(&ctx.app, Method::GET, "/conan/v2/ping", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_conan_ping() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = true;
        });
        let resp = send(&ctx.app, Method::GET, "/conan/v2/ping", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("X-Conan-Server-Capabilities")
                .unwrap()
                .to_str()
                .unwrap(),
            "revisions"
        );
    }

    #[tokio::test]
    async fn test_conan_cached_recipe_file() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = true;
        });

        // Pre-populate cache with immutable recipe file
        ctx.state
            .storage
            .put(
                "conan/zlib/1.2.13/_/_/revisions/abc123/files/conanfile.py",
                b"class ZlibConan(ConanFile):\n    pass",
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/zlib/1.2.13/_/_/revisions/abc123/files/conanfile.py",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert!(body.starts_with(b"class Zlib"));
    }

    #[tokio::test]
    async fn test_conan_cached_package_file() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = true;
        });

        ctx.state
            .storage
            .put(
                "conan/zlib/1.2.13/_/_/revisions/abc123/packages/deadbeef/revisions/cafe42/files/conan_package.tgz",
                b"fake-tgz-data",
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/zlib/1.2.13/_/_/revisions/abc123/packages/deadbeef/revisions/cafe42/files/conan_package.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"fake-tgz-data");
    }

    /// Resume support on a cached package binary: 206 for a byte range, 416 past
    /// the end, `Accept-Ranges` on the full 200.
    #[tokio::test]
    async fn test_conan_package_file_range_request() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = true;
        });
        let url = "/conan/v2/conans/zlib/1.2.13/_/_/revisions/abc123/packages/deadbeef/revisions/cafe42/files/conan_package.tgz";
        ctx.state
            .storage
            .put(
                "conan/zlib/1.2.13/_/_/revisions/abc123/packages/deadbeef/revisions/cafe42/files/conan_package.tgz",
                b"0123456789",
            )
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
    async fn test_conan_unreachable_proxy() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = true;
            cfg.conan.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.conan.proxy_timeout = 1;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/zlib/1.2.13/_/_/latest",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn test_conan_invalid_ref_rejected() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = true;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/../evil/_/_/latest",
            "",
        )
        .await;
        assert!(resp.status() == StatusCode::NOT_FOUND || resp.status() == StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_conan_curation_enforce_blocks() {
        use crate::test_helpers::send_with_headers;

        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        let blocklist = serde_json::json!({
            "version": 1,
            "rules": [{"registry": "conan", "name": "evil-lib", "version": "*", "reason": "supply chain attack"}]
        });
        std::fs::write(&blocklist_path, serde_json::to_string(&blocklist).unwrap()).unwrap();

        let bl_path = blocklist_path.to_str().unwrap().to_string();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.conan.enabled = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bl_path);
        });

        ctx.state
            .storage
            .put(
                "conan/evil-lib/1.0/_/_/revisions/abc123/files/conanfile.py",
                b"evil recipe",
            )
            .await
            .unwrap();

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/evil-lib/1.0/_/_/revisions/abc123/files/conanfile.py",
            vec![],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get("x-nora-decision")
                .and_then(|v| v.to_str().ok()),
            Some("blocked")
        );
    }

    #[tokio::test]
    async fn test_conan_curation_audit_passes() {
        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        let blocklist = serde_json::json!({
            "version": 1,
            "rules": [{"registry": "conan", "name": "evil-lib", "version": "*", "reason": "supply chain attack"}]
        });
        std::fs::write(&blocklist_path, serde_json::to_string(&blocklist).unwrap()).unwrap();

        let bl_path = blocklist_path.to_str().unwrap().to_string();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.conan.enabled = true;
            cfg.curation.mode = crate::config::CurationMode::Audit;
            cfg.curation.blocklist_path = Some(bl_path);
        });

        ctx.state
            .storage
            .put(
                "conan/evil-lib/1.0/_/_/revisions/abc123/files/conanfile.py",
                b"evil recipe",
            )
            .await
            .unwrap();

        // Audit mode: logs but passes through
        let resp = send(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/evil-lib/1.0/_/_/revisions/abc123/files/conanfile.py",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"evil recipe");
    }

    #[tokio::test]
    async fn test_conan_curation_enforce_allows_safe() {
        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        let blocklist = serde_json::json!({
            "version": 1,
            "rules": [{"registry": "conan", "name": "evil-lib", "version": "*", "reason": "supply chain attack"}]
        });
        std::fs::write(&blocklist_path, serde_json::to_string(&blocklist).unwrap()).unwrap();

        let bl_path = blocklist_path.to_str().unwrap().to_string();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.conan.enabled = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bl_path);
        });

        ctx.state
            .storage
            .put(
                "conan/zlib/1.2.13/_/_/revisions/abc123/files/conanfile.py",
                b"safe recipe",
            )
            .await
            .unwrap();

        // zlib is NOT blocked — should pass
        let resp = send(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/zlib/1.2.13/_/_/revisions/abc123/files/conanfile.py",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"safe recipe");
    }

    #[tokio::test]
    async fn test_extract_conan_publish_date_found() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());
        let meta = serde_json::json!({
            "revision": "abc123",
            "time": "2024-03-15T14:30:00.000+0000"
        });
        storage
            .put(
                "conan/zlib/1.3/_/_/latest.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let result =
            super::extract_conan_publish_date(&storage, "zlib", "1.3", "_", "_", true).await;
        assert!(result.is_some());
    }

    #[tokio::test]
    async fn test_conan_untrusted_dates_use_cache_mtime_not_upstream() {
        // #513: with trust=false, a spoofed-OLD upstream `time` must be ignored
        // and NORA's own cache mtime used instead, so an attacker cannot backdate
        // a freshly-published package past the min-release-age quarantine.
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());
        let meta = serde_json::json!({ "revision": "r1", "time": "2000-01-01T00:00:00.000+0000" });
        storage
            .put(
                "conan/zlib/1.3/_/_/latest.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let trusted =
            super::extract_conan_publish_date(&storage, "zlib", "1.3", "_", "_", true).await;
        let untrusted =
            super::extract_conan_publish_date(&storage, "zlib", "1.3", "_", "_", false).await;

        // trust=true honors the (spoofed, old) upstream date
        assert_eq!(trusted, Some(946_684_800)); // 2000-01-01T00:00:00Z
                                                // trust=false ignores it and uses the recent cache mtime instead
        let untrusted = untrusted.expect("cached file has an mtime");
        assert!(
            untrusted > 946_684_800,
            "trust=false must use recent cache mtime, not the old upstream date (got {untrusted})"
        );
    }

    #[tokio::test]
    async fn test_conan_untrusted_dates_fail_closed_when_uncached() {
        // #513 fail-closed: trust=false with no cached metadata yields None, which
        // curation's min-release-age treats as Block — never a bypass.
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());
        let result =
            super::extract_conan_publish_date(&storage, "uncached", "1.0", "_", "_", false).await;
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn test_extract_conan_publish_date_no_time_field() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());
        let meta = serde_json::json!({"revision": "abc123"});
        storage
            .put(
                "conan/zlib/1.3/_/_/latest.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let result =
            super::extract_conan_publish_date(&storage, "zlib", "1.3", "_", "_", true).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_extract_conan_publish_date_no_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().join("data").to_str().unwrap());

        let result =
            super::extract_conan_publish_date(&storage, "nonexistent", "1.0", "_", "_", true).await;
        assert!(result.is_none());
    }

    /// #52 acceptance: a stale recipe-revision read revalidates with
    /// `If-None-Match`; on upstream 304 the cached body is served with no
    /// 200-body download. (ConanCenter sends no validators in production, but this
    /// proves NORA uses them when a fronting CDN / Artifactory does.)
    #[tokio::test]
    async fn test_conan_revalidation_304_serves_cache_no_body_download() {
        use crate::registry::{write_validators, Validators};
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
            cfg.conan.enabled = true;
            cfg.conan.proxy = Some(upstream.uri());
            cfg.conan.metadata_ttl = 0; // always stale → always revalidate
            cfg.conan.revalidate = true;
            cfg.conan.serve_stale = false;
        });

        let key = "conan/zlib/1.3/_/_/latest.json";
        ctx.state
            .storage
            .put(key, br#"{"revision":"abc123"}"#)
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
            .with_label_values(&["conan"])
            .get();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/conan/v2/conans/zlib/1.3/_/_/latest",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert!(
            String::from_utf8_lossy(&body).contains("abc123"),
            "must serve the cached recipe revision"
        );

        let after = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["conan"])
            .get();
        assert!(after > before, "a 304 revalidation must be recorded");
    }

    /// Regression test for #901: Conan 2.x client calls `GET /v1/ping` before
    /// any v2 API interaction (`ClientV2Router.ping()`). Missing route caused
    /// 404 → client refused to proceed.
    #[tokio::test]
    async fn test_conan_v1_ping() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = true;
        });
        let resp = send(&ctx.app, Method::GET, "/conan/v1/ping", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("X-Conan-Server-Capabilities")
                .unwrap()
                .to_str()
                .unwrap(),
            "revisions"
        );
    }

    /// Verify v1/ping is also gated behind `conan.enabled`.
    #[tokio::test]
    async fn test_conan_v1_ping_disabled() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.conan.enabled = false;
        });
        let resp = send(&ctx.app, Method::GET, "/conan/v1/ping", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

/// Conan references and REST paths as the Conan 2 client writes them (testdata/conan,
/// regenerated by the script there).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod per_conan_client {
    use crate::storage::{ObjectStorage, Storage};
    use crate::test_helpers::{create_test_context_with_storage_and_config, send, upstream_paths};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Reference, path of every GET the client sent while reading (not uploading).
    fn reads() -> Vec<(String, String)> {
        let path = format!(
            "{}/testdata/conan/client-requests.tsv",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|row| !row.starts_with('#'))
            .map(|row| row.split('\t').map(String::from).collect::<Vec<_>>())
            .filter(|row| row[0] != "upload" && row[2] == "GET")
            .map(|row| (row[1].clone(), row[3].clone()))
            .collect()
    }

    /// The REST shapes NORA serves under `/conan/v2/conans/{name}/{version}/{user}/{channel}`.
    fn is_reference_route(path: &str) -> bool {
        let Some(rest) = path.strip_prefix("/conan/v2/conans/") else {
            return false;
        };
        let segments: Vec<&str> = rest.split('/').collect();
        let tail = &segments[segments.len().min(4)..];
        matches!(
            tail,
            ["latest"]
                | ["revisions"]
                | ["revisions", _, "files"]
                | ["revisions", _, "files", _]
                | ["revisions", _, "packages", _, "latest"]
                | ["revisions", _, "packages", _, "revisions"]
                | ["revisions", _, "packages", _, "revisions", _, "files"]
                | ["revisions", _, "packages", _, "revisions", _, "files", _]
        )
    }

    fn is_file(path: &str) -> bool {
        path.rsplit('/').nth(1) == Some("files")
    }

    /// Name and version of a reference, split as `RecipeReference.loads` splits it.
    fn name_version(reference: &str) -> (&str, &str) {
        let name_version = reference.split('@').next().unwrap();
        name_version.split_once('/').unwrap()
    }

    // Every reference `validate_ref` accepts (lowercase, or uppercase under
    // `core:allow_uppercase_pkg_names`) is one whose path segments NORA reads: name, version, and
    // user and channel as the client writes them (`_` for none, `client_routes.py:7-10`).
    #[test]
    fn every_reference_conan_accepts_has_path_segments_nora_reads() {
        let path = format!(
            "{}/testdata/conan/references.tsv",
            env!("CARGO_MANIFEST_DIR")
        );
        let rows: Vec<Vec<String>> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|row| !row.starts_with('#'))
            .map(|row| row.split('\t').map(String::from).collect())
            .filter(|row: &Vec<String>| row[5] == "OK" || row[5] == "UPPERCASE")
            .collect();
        assert_eq!(rows.len(), 62);
        // `..` in a segment is left to the storage-key rules: one row (`zlib/1..0`).
        let rows: Vec<Vec<String>> = rows
            .into_iter()
            .filter(|row| !row[0].contains(".."))
            .collect();
        assert_eq!(rows.len(), 61);
        for row in rows {
            let or_placeholder = |s: &str| {
                if s.is_empty() {
                    "_".to_string()
                } else {
                    s.to_string()
                }
            };
            for segment in [
                row[1].clone(),
                row[2].clone(),
                or_placeholder(&row[3]),
                or_placeholder(&row[4]),
            ] {
                assert!(super::is_valid_ref(&segment), "{}: {segment:?}", row[0]);
            }
        }
    }

    async fn upstream() -> MockServer {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "revision": "66290236faab0c6a82918fe0fe028c85",
                "time": "2026-10-12T00:00:00.000+0000",
                "files": {}
            })))
            .mount(&up)
            .await;
        up
    }

    // Every request the client sends for a reference reaches upstream at the same path, user and
    // channel (`_` for none) included.
    #[tokio::test]
    async fn every_reference_request_conan_sends_is_asked_upstream_as_sent() {
        let rows: Vec<(String, String)> = reads()
            .into_iter()
            .filter(|(_, path)| is_reference_route(path))
            .collect();
        assert_eq!(rows.len(), 390);
        let up = upstream().await;
        let proxy = up.uri();
        let storage = Storage::from_backend(std::sync::Arc::new(ObjectStorage::in_memory()));
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.conan.enabled = true;
            cfg.conan.proxy = Some(proxy);
        });
        for (reference, path) in rows {
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{reference}: {path}");
            let asked = path.strip_prefix("/conan").unwrap().to_string();
            assert!(
                upstream_paths(&up).await.contains(&asked),
                "{reference}: {path}"
            );
        }
    }

    // Every file the client downloads, recipe or package, is curated as the name and version of
    // the reference it asked for: a rule naming them refuses it before upstream is asked.
    #[tokio::test]
    async fn every_file_conan_downloads_is_curated_as_its_reference() {
        let rows: Vec<(String, String)> = reads()
            .into_iter()
            .filter(|(_, path)| is_reference_route(path) && is_file(path))
            .collect();
        assert_eq!(rows.len(), 195);
        let rules: Vec<serde_json::Value> = rows
            .iter()
            .map(|(reference, _)| {
                let (name, version) = name_version(reference);
                serde_json::json!({"registry": "conan", "name": name, "version": version, "reason": "test"})
            })
            .collect();
        let dir = tempfile::TempDir::new().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            serde_json::json!({"version": 1, "rules": rules}).to_string(),
        )
        .unwrap();
        let up = upstream().await;
        let proxy = up.uri();
        let storage = Storage::from_backend(std::sync::Arc::new(ObjectStorage::in_memory()));
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.conan.enabled = true;
            cfg.conan.proxy = Some(proxy);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        for (reference, path) in rows {
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{reference}: {path}");
        }
        let sent = upstream_paths(&up).await;
        assert!(sent.iter().all(|path| !is_file(path)), "{sent:?}");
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

    const REV: &str = "0123456789abcdef0123456789abcdef";
    const LATEST: &[u8] =
        br#"{"revision":"0123456789abcdef0123456789abcdef","time":"2019-01-01T00:00:00.000+0000"}"#;

    fn recipe_file() -> String {
        format!("/conan/v2/conans/oldlib/1.0/_/_/revisions/{REV}/files/conan_export.tgz")
    }

    fn package_file() -> String {
        format!(
            "/conan/v2/conans/oldlib/1.0/_/_/revisions/{REV}/packages/{REV}/revisions/{REV}/files/conan_package.tgz"
        )
    }

    async fn context(trust: bool) -> (MockServer, TestContext) {
        let up = MockServer::start().await;
        serve(
            &up,
            &format!("/v2/conans/oldlib/1.0/_/_/revisions/{REV}/files/conan_export.tgz"),
            b"RECIPE".to_vec(),
        )
        .await;
        serve(
            &up,
            &format!("/v2/conans/oldlib/1.0/_/_/revisions/{REV}/packages/{REV}/revisions/{REV}/files/conan_package.tgz"),
            b"PACKAGE".to_vec(),
        )
        .await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.conan.enabled = true;
            cfg.conan.proxy = Some(uri);
            cfg.server.trust_upstream_dates = trust;
            quarantine_7d(cfg);
        });
        put_written_days_ago(&ctx, "conan/oldlib/1.0/_/_/latest.json", LATEST, 30).await;
        (up, ctx)
    }

    #[tokio::test]
    async fn without_trusted_dates_a_cached_latest_does_not_date_the_quarantine() {
        let (_up, ctx) = context(false).await;
        assert_eq!(
            status(&ctx, &recipe_file()).await,
            StatusCode::FORBIDDEN,
            "recipe"
        );
        assert_eq!(
            status(&ctx, &package_file()).await,
            StatusCode::FORBIDDEN,
            "package"
        );
    }

    /// Files cached before the quarantine recorded them are counted from now on the cache path.
    #[tokio::test]
    async fn a_file_cached_before_the_quarantine_saw_it_counts_from_now() {
        let (up, ctx) = context(false).await;
        let base = format!("conan/oldlib/1.0/_/_/revisions/{REV}");
        put_written_days_ago(
            &ctx,
            &format!("{base}/files/conan_export.tgz"),
            b"RECIPE",
            30,
        )
        .await;
        let package = format!("{base}/packages/{REV}/revisions/{REV}/files/conan_package.tgz");
        put_written_days_ago(&ctx, &package, b"PACKAGE", 30).await;
        assert_eq!(
            status(&ctx, &recipe_file()).await,
            StatusCode::FORBIDDEN,
            "recipe"
        );
        assert_eq!(
            status(&ctx, &package_file()).await,
            StatusCode::FORBIDDEN,
            "package"
        );
        assert!(crate::test_helpers::upstream_paths(&up).await.is_empty());
    }

    #[tokio::test]
    async fn with_trusted_dates_an_old_release_matures_in_the_quarantine() {
        let (_up, ctx) = context(true).await;
        assert_eq!(status(&ctx, &recipe_file()).await, StatusCode::OK, "recipe");
        assert_eq!(
            status(&ctx, &package_file()).await,
            StatusCode::OK,
            "package"
        );
    }
}
