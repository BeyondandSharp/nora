// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Go module proxy (GOPROXY protocol).
//!
//! Implements the 5 required endpoints:
//!   GET /go/{module}/@v/list        — list known versions
//!   GET /go/{module}/@v/{ver}.info  — version metadata (JSON)
//!   GET /go/{module}/@v/{ver}.mod   — go.mod file
//!   GET /go/{module}/@v/{ver}.zip   — module zip archive
//!   GET /go/{module}/@latest        — latest version info

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::circuit_breaker::BreakerScope;
use crate::config::UpstreamAuth;
use crate::registry::{proxy_fetch, proxy_fetch_text, ProxyError, UpstreamMiss};
use crate::registry_type::RegistryType;
use crate::sources::candidates_for_config;
use crate::upstream_select::{
    probe_from_proxy_error, rank_candidates, ProbeOutcome, RankCandidate,
};
use crate::validation::ends_with_ci;
use crate::AppState;
use axum::body::Bytes;
use axum::{
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use percent_encoding::percent_decode;
use std::sync::Arc;
use std::time::Duration;

pub fn routes() -> Router<AppState> {
    Router::new().route("/go/{*path}", get(handle))
}

/// Main handler — parses the wildcard path and dispatches to the right logic.
async fn handle(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(path): Path<String>,
) -> Response {
    // URL-decode the path: Go client sends %21 for !, Axum wildcard may not decode it
    let path = percent_decode(path.as_bytes())
        .decode_utf8()
        .map(|s| s.into_owned())
        .unwrap_or(path);

    tracing::debug!(path = %path, "Go proxy request");

    // Validate path: no traversal, no null bytes
    if !is_safe_path(&path) {
        tracing::debug!(path = %path, "Go proxy: unsafe path");
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Split: "github.com/!azure/sdk/@v/v1.0.0.info" → module + file
    let (module_encoded, file) = match split_go_path(&path) {
        Some(parts) => parts,
        None => {
            tracing::debug!(path = %path, "Go proxy: cannot split path");
            return StatusCode::NOT_FOUND.into_response();
        }
    };

    // The module path as written in go.mod (`!a` decoded to `A`): curation and the internal
    // namespaces match this one spelling, on every branch below.
    let module_path =
        decode_module_path(&module_encoded).unwrap_or_else(|_| module_encoded.clone());

    // Parse curation coords for .zip downloads (used in both pre-download and integrity checks)
    let go_curation = if ends_with_ci(&file, ".zip") {
        let module_name = module_path.clone();
        let version = file
            .strip_prefix("@v/")
            .and_then(|f| f.strip_suffix(".zip"))
            .map(|v| v.to_string());
        Some((module_name, version))
    } else {
        None
    };

    // Hoisted to function scope so the digest-quarantine serve gate can seed
    // first_seen from a trusted upstream release date (#750).
    let mut publish_date: Option<i64> = None;
    // Curation check — .zip downloads only (metadata passes through)
    if let Some((ref module_name, ref version)) = go_curation {
        // Extract publish date from cached .info file
        publish_date = if let Some(ref ver) = version {
            let info_key = format!("go/{}/@v/{}.info", module_encoded, ver);
            extract_go_publish_date(
                &state.storage,
                &info_key,
                state.config.server.trust_upstream_dates,
            )
            .await
        } else {
            None
        };

        // #733: an internal-namespace module is operator-owned — skip curation; the namespace
        // guard below (after the cache serve) serves any local copy and blocks the upstream branch.
        if !crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Go,
            module_name,
        ) {
            if let Some(response) = crate::curation::check_download(
                &state.curation().curation_engine,
                state.bypass_token().as_deref(),
                &headers,
                crate::curation::RegistryType::Go,
                module_name,
                crate::curation::RequestVersion::of_artifact(version.as_deref()),
                publish_date,
            ) {
                return response;
            }
        }
    }

    let storage_key = format!("go/{}", path);
    let content_type = content_type_for(&file);
    let has_upstream = !state.config.go.upstreams().is_empty();

    // Mutable endpoints: @v/list, @latest, and a non-canonical `@v/<query>.info` (a branch,
    // revision, or partial version like `v1`/`v1.2`) all resolve to a moving target and may be
    // refreshed from upstream. A canonical-version .info/.mod/.zip names an immutable snapshot.
    let is_mutable = file == "@v/list" || file == "@latest" || is_noncanonical_info_query(&file);
    // Immutable: once cached, never overwrite.
    let is_immutable = !is_mutable;

    // 1. Try local cache.
    //    Immutable files (.info/.mod/.zip) are content-addressed by an exact version and are
    //    authoritative once cached. The mutable listing endpoints (@v/list, @latest) must be
    //    revalidated against upstream before serving — otherwise a newly published version never
    //    appears — unless there is no upstream (locally authoritative) or the cached copy is still
    //    within the positive `metadata_ttl` window. `cached` is kept for the stale-on-error path.
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    let modified = if cached.is_some() && is_mutable {
        state.storage.stat(&storage_key).await.map(|m| m.modified)
    } else {
        None
    };
    let cache_fresh = cached.is_some()
        && go_cache_fresh(
            is_immutable,
            has_upstream,
            state.config.go.metadata_ttl,
            modified,
        );
    if let Some(ref data) = cached {
        if cache_fresh {
            // Curation integrity verification (issue #189)
            if let Some((ref module_name, ref version)) = go_curation {
                if let Some(response) = crate::curation::verify_integrity(
                    &state.curation().curation_engine,
                    crate::curation::RegistryType::Go,
                    module_name,
                    version.as_deref(),
                    data,
                ) {
                    return response;
                }
            }

            state.metrics.record_download("go");
            state.metrics.record_cache_hit("go");
            let source = crate::sources::source_name_for_cache(
                &state.storage,
                &state.config,
                RegistryType::Go,
                &storage_key,
            )
            .await
            .unwrap_or_else(|| "local".to_string());
            state.activity.push(ActivityEntry::new(
                ActionType::CacheHit,
                format_artifact(&module_encoded, &file),
                crate::registry_type::RegistryType::Go,
                "CACHE",
                &source,
            ));
            // Quarantine only the .zip module archive (the artifact). The
            // .info/.mod/@v/list/@latest endpoints serve metadata — never gate them.
            if ends_with_ci(&file, ".zip") {
                let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                    state.config.curation.go.quarantine.as_ref().or(state
                        .config
                        .curation
                        .quarantine
                        .as_ref()),
                    state.config.curation.go.quarantine_ttl.as_deref().or(state
                        .config
                        .curation
                        .quarantine_ttl
                        .as_deref()),
                );
                if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                    &state.digest_store,
                    "go",
                    data,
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

                // Resume support: 206 for a `Range` request, 416 when the client asks
                // past the end. Only the .zip archive — the metadata endpoints are not
                // resumable payloads. It sits after the gates above because the
                // quarantine digest check needs the whole object. A partial body cannot
                // be rehashed, so the serve relies on the go.sum hash the client checks
                // itself (docker did the same in #657). An absent/malformed range falls
                // through to the full 200.
                if let Some(response) = crate::registry::range::range_response(
                    &state.storage,
                    &[&storage_key],
                    &headers,
                    data.len() as u64,
                    content_type,
                    &[(
                        header::CACHE_CONTROL,
                        "public, max-age=31536000, immutable".to_string(),
                    )],
                )
                .await
                {
                    return response;
                }

                let mut response = with_content_type(data.to_vec(), content_type, is_mutable);
                response
                    .headers_mut()
                    .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                return response;
            }
            return with_content_type(data.to_vec(), content_type, is_mutable);
        }
    }

    // 2. Try upstream proxy
    // An internal-namespace module whose copy the store could not read is unavailable, not
    // absent — with or without an upstream.
    if let Some(e) = &read_failure {
        if crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Go,
            &module_path,
        ) {
            return crate::registry::local_copy_unreadable("go", &storage_key, e);
        }
    }

    let ups = state.config.go.upstreams();
    if ups.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Validate module path encoding (but keep encoded for upstream — proxy.golang.org expects ! encoding)
    if decode_module_path(&module_encoded).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // #68 namespace isolation: an internal-namespace module must never be fetched
    // upstream (dependency confusion). The fresh-cache fast path above already served
    // a fresh copy; here, serve any stale cached copy rather than re-proxying, and
    // block only when nothing is cached — never proxy. (The .zip artifact path also
    // runs check_download.)
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Go,
        &module_path,
    ) {
        if let Some(ref data) = cached {
            state.metrics.record_cache_hit("go");
            return with_content_type(data.to_vec(), content_type, is_mutable);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Go,
            &module_path,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // Candidate sources for this module in effective source order; package_sources rules and
    // explicit flags have already been applied. Go has no locally hosted packages, so the
    // built-in local source is never present.
    let candidate_sources = candidates_for_config(&state.config, RegistryType::Go, &module_path);
    let cand_urls: Vec<Option<String>> = candidate_sources
        .iter()
        .map(|source| {
            source
                .upstream_index
                .and_then(|i| ups.get(i))
                .map(|up| up.url().to_string())
        })
        .collect();
    let cand_indices: Vec<Option<usize>> = candidate_sources
        .iter()
        .map(|source| source.upstream_index.filter(|&i| i < ups.len()))
        .collect();
    let cands: Vec<RankCandidate<'_>> = candidate_sources
        .iter()
        .enumerate()
        .map(|(i, source)| RankCandidate {
            name: &source.name,
            url: cand_urls[i].as_deref(),
            anchor: source.ignore_version || source.local,
        })
        .collect();
    let present: Vec<usize> = cand_indices
        .iter()
        .enumerate()
        .filter_map(|(i, index)| index.map(|_| i))
        .collect();
    if present.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let ttl = Duration::from_secs(state.config.go.metadata_ttl.max(0) as u64);
    let negative_ttl = ttl.min(Duration::from_secs(30));
    let list_path = format_upstream_path(&module_encoded, "@v/list");
    let probe_auths: Vec<Option<String>> = cand_indices
        .iter()
        .map(|index| {
            index
                .and_then(|i| ups.get(i))
                .and_then(|up| up.auth())
                .map(str::to_string)
        })
        .collect();
    let indices = if present.len() == 1 {
        // One candidate: skip the probe; the fetch itself reports its outcome.
        present
    } else {
        match rank_candidates(
            &state,
            RegistryType::Go,
            &module_path,
            &cands,
            false,
            ttl,
            negative_ttl,
            |index, url| {
                let state = state.clone();
                let auth = probe_auths.get(index).cloned().flatten();
                let list_path = list_path.clone();
                async move {
                    let fetch_url = format!("{}/{}", url.trim_end_matches('/'), list_path);
                    match proxy_fetch_text(
                        &state.http_client,
                        &fetch_url,
                        Duration::from_secs(state.config.go.proxy_timeout),
                        auth.as_deref().map(UpstreamAuth::Basic),
                        None,
                        &state.circuit_breaker,
                        BreakerScope::upstream(RegistryType::Go, &url),
                    )
                    .await
                    {
                        Ok(text) => Ok(ProbeOutcome::Versions(
                            text.lines()
                                .map(str::trim)
                                .filter(|line| !line.is_empty())
                                .map(str::to_string)
                                .collect(),
                        )),
                        Err(e) => probe_from_proxy_error(&e, &url),
                    }
                }
            },
        )
        .await
        {
            Ok(ranked) if !ranked.is_empty() => ranked,
            Ok(_) => present,
            Err(_) => return crate::upstream_client::refused_response(),
        }
    };

    // Use longer timeout for .zip files
    let timeout = Duration::from_secs(if ends_with_ci(&file, ".zip") {
        state.config.go.proxy_timeout_zip
    } else {
        state.config.go.proxy_timeout
    });

    let mut miss = UpstreamMiss::default();
    // Fetch: binary for .zip, text for everything else
    for index in indices {
        let Some(up_index) = cand_indices.get(index).copied().flatten() else {
            continue;
        };
        let upstream = &ups[up_index];
        let proxy_url = upstream.url();
        let upstream_url = format!(
            "{}/{}",
            proxy_url.trim_end_matches('/'),
            format_upstream_path(&module_encoded, &file)
        );
        let scope = BreakerScope::upstream(RegistryType::Go, proxy_url);
        let auth = upstream.auth().map(UpstreamAuth::Basic);
        let data = if ends_with_ci(&file, ".zip") {
            proxy_fetch(
                &state.http_client,
                &upstream_url,
                timeout,
                auth,
                &state.circuit_breaker,
                scope,
            )
            .await
        } else {
            proxy_fetch_text(
                &state.http_client,
                &upstream_url,
                timeout,
                auth,
                None,
                &state.circuit_breaker,
                scope,
            )
            .await
            .map(|s| s.into_bytes())
        };

        match data {
            Ok(bytes) => {
                // Enforce size limit for .zip
                if ends_with_ci(&file, ".zip") && bytes.len() as u64 > state.config.go.max_zip_size
                {
                    tracing::warn!(
                        module = module_encoded,
                        size = bytes.len(),
                        limit = state.config.go.max_zip_size,
                        "Go module zip exceeds size limit"
                    );
                    return StatusCode::PAYLOAD_TOO_LARGE.into_response();
                }

                // The allowlist's pinned integrity holds on the first download too, before anything
                // is cached: the cache-hit branch checks the same rule.
                if let Some((ref module_name, ref version)) = go_curation {
                    if let Some(response) = crate::curation::verify_integrity(
                        &state.curation().curation_engine,
                        crate::curation::RegistryType::Go,
                        module_name,
                        version.as_deref(),
                        &bytes,
                    ) {
                        return response;
                    }
                }

                state.metrics.record_download("go");
                state.metrics.record_cache_miss("go");
                let source = crate::sources::source_name_for_upstream(
                    &state.config,
                    RegistryType::Go,
                    proxy_url,
                );
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    format_artifact(&module_encoded, &file),
                    crate::registry_type::RegistryType::Go,
                    "PROXY",
                    &source,
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "go", ""));

                // Background cache: immutable = put_if_absent, mutable = always overwrite
                spawn_go_cache(
                    &state,
                    storage_key.clone(),
                    Bytes::from(bytes.clone()),
                    is_immutable,
                    Some(proxy_url),
                );

                // Quarantine only the .zip module archive; metadata endpoints pass through.
                if ends_with_ci(&file, ".zip") {
                    let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                        state.config.curation.go.quarantine.as_ref().or(state
                            .config
                            .curation
                            .quarantine
                            .as_ref()),
                        state.config.curation.go.quarantine_ttl.as_deref().or(state
                            .config
                            .curation
                            .quarantine_ttl
                            .as_deref()),
                    );
                    if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                        &state.digest_store,
                        "go",
                        &bytes,
                        &q_mode,
                        q_secs,
                        &upstream_url,
                        crate::digest_quarantine::first_seen_seed(
                            state.config.server.trust_upstream_dates,
                            publish_date,
                        ),
                    ) {
                        return resp;
                    }
                }
                return with_content_type(bytes, content_type, is_mutable);
            }
            Err(ProxyError::Refused) => return crate::upstream_client::refused_response(),
            Err(e) => {
                tracing::debug!(
                    module = module_encoded,
                    file = file,
                    upstream = proxy_url,
                    error = ?e,
                    "Go upstream proxy error, trying next ranked upstream"
                );
                miss.record(&e);
            }
        }
    }

    // Upstream unreachable — serve the stale cached copy if we have one (graceful).
    // Only the mutable listing endpoints reach here with a cached copy; immutable hits
    // returned above, so this never serves a wrong content-addressed file.
    if let Some(ref data) = cached {
        tracing::warn!(
            module = module_encoded,
            file = file,
            "Go upstream failed, serving stale cached copy"
        );
        let mut response = with_content_type(data.to_vec(), content_type, is_mutable);
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-nora-stale"),
            axum::http::header::HeaderValue::from_static("true"),
        );
        return response;
    }
    miss.response("go", &format_artifact(&module_encoded, &file))
}

// ============================================================================
// Module path encoding/decoding
// ============================================================================

/// Extract publish date from a cached Go .info file.
///
/// Go .info JSON has a `Time` field in RFC 3339 format:
/// ```json
/// { "Version": "v1.0.0", "Time": "2024-01-15T10:30:00Z" }
/// ```
async fn extract_go_publish_date(
    storage: &crate::storage::Storage,
    info_key: &str,
    trust_upstream: bool,
) -> Option<i64> {
    // #513: untrusted upstream dates → NORA cache mtime, never upstream .info Time.
    if !trust_upstream {
        return crate::curation::extract_mtime_as_publish_date(storage, info_key).await;
    }
    let data = storage.get(info_key).await.ok()?;
    let json: serde_json::Value = serde_json::from_slice(&data).ok()?;
    let date_str = json.get("Time")?.as_str()?;
    crate::curation::parse_iso8601_to_unix(date_str)
}

/// Decode Go module path: `!x` → `X`
///
/// Go module proxy spec requires uppercase letters to be encoded as `!`
/// followed by the lowercase letter. Raw uppercase in encoded path is invalid.
fn decode_module_path(encoded: &str) -> Result<String, ()> {
    let mut result = String::with_capacity(encoded.len());
    let mut chars = encoded.chars();
    while let Some(c) = chars.next() {
        if c == '!' {
            match chars.next() {
                Some(next) if next.is_ascii_lowercase() => {
                    result.push(next.to_ascii_uppercase());
                }
                _ => return Err(()),
            }
        } else if c.is_ascii_uppercase() {
            // Raw uppercase in encoded path is invalid per spec
            return Err(());
        } else {
            result.push(c);
        }
    }
    Ok(result)
}

/// Encode Go module path: `X` → `!x`
#[cfg(test)]
fn encode_module_path(path: &str) -> String {
    let mut result = String::with_capacity(path.len() + 8);
    for c in path.chars() {
        if c.is_ascii_uppercase() {
            result.push('!');
            result.push(c.to_ascii_lowercase());
        } else {
            result.push(c);
        }
    }
    result
}

// ============================================================================
// Path parsing helpers
// ============================================================================

/// Split Go path into (encoded_module, file).
///
/// Examples:
///   "github.com/user/repo/@v/v1.0.0.info" → ("github.com/user/repo", "@v/v1.0.0.info")
///   "github.com/user/repo/v2/@v/list"     → ("github.com/user/repo/v2", "@v/list")
///   "github.com/user/repo/@latest"        → ("github.com/user/repo", "@latest")
fn split_go_path(path: &str) -> Option<(String, String)> {
    // Try @latest first (it's simpler)
    if let Some(pos) = path.rfind("/@latest") {
        let module = &path[..pos];
        if !module.is_empty() {
            return Some((module.to_string(), "@latest".to_string()));
        }
    }

    // Try @v/ — find the last occurrence (handles /v2/@v/ correctly). What follows `@v/` is
    // one file (`list`, `<version>.info|.mod|.zip`): a `/` in it (a `%2F` in the version)
    // would hand curation another version than the one the upstream path names.
    if let Some(pos) = path.rfind("/@v/") {
        let module = &path[..pos];
        let file = &path[pos + 1..]; // "@v/..."
        let one_file = crate::validation::is_one_segment(&file["@v/".len()..]);
        if !module.is_empty() && one_file {
            return Some((module.to_string(), file.to_string()));
        }
    }

    None
}

/// Path validation: a Go proxy path is a valid storage key — no traversal, no null byte, and
/// no empty segment anywhere: `a//b` and a trailing `/` (no Go proxy path ends in one) would
/// name another module's file, and `x.zip/` is no longer a `.zip` to curation.
///
/// Its characters are those of each part. A module path's elements hold ASCII letters, digits
/// and `-`, `.`, `_`, `~` (`go.dev/ref/mod#module-path`), plus `/` and `!` (the case escape).
/// The part from the first `/@` on — `@v/<version>.<ext>` or `@latest` — also holds `@`, `+` for
/// `+incompatible` and build metadata, and `=`: `module.EscapeVersion` admits it in a non-semantic
/// revision (golang.org/x/mod `module/module.go`, `fileNameOK`). A control byte, `?` or `#` in
/// either part would be dropped or cut by the upstream URL: the upstream would fetch another
/// module.
fn is_safe_path(path: &str) -> bool {
    let module = path.find("/@").map_or(path, |at| &path[..at]);
    let rest = &path[module.len()..];
    crate::validation::validate_storage_key(path).is_ok()
        && module.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b'!')
        })
        && rest.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.' | b'_' | b'~' | b'/' | b'!' | b'@' | b'+' | b'='
                )
        })
}

/// Content-Type for Go proxy responses
fn content_type_for(file: &str) -> &'static str {
    if ends_with_ci(file, ".info") || file == "@latest" {
        "application/json"
    } else if ends_with_ci(file, ".zip") {
        "application/zip"
    } else {
        // .mod, @v/list
        "text/plain; charset=utf-8"
    }
}

/// Build upstream URL path (uses decoded module path)
fn format_upstream_path(module_decoded: &str, file: &str) -> String {
    format!("{}/{}", module_decoded, file)
}

/// Cache a Go response in the background and record its origin when it was written.
fn spawn_go_cache(
    state: &AppState,
    key: String,
    data: Bytes,
    immutable: bool,
    origin: Option<&str>,
) {
    let storage = state.storage.clone();
    let repo_index = Arc::clone(&state.repo_index);
    let origin = origin.map(str::to_string);
    state.cache_writes.spawn("go", async move {
        let wrote = if immutable {
            storage.stat(&key).await.is_none() && storage.put(&key, &data).await.is_ok()
        } else {
            storage.put(&key, &data).await.is_ok()
        };
        if wrote {
            if let Some(url) = origin.as_deref() {
                if let Err(e) = crate::registry::record_origin(&storage, &key, url).await {
                    tracing::warn!(key = %key, error = ?e, "go: failed to record cache provenance");
                }
            }
            repo_index.invalidate("go");
        }
    });
}

/// Human-readable artifact name for activity log
fn format_artifact(module: &str, file: &str) -> String {
    if file == "@v/list" || file == "@latest" {
        format!("{} {}", module, file)
    } else if let Some(version_file) = file.strip_prefix("@v/") {
        // "v1.0.0.info" → "module@v1.0.0"
        let version = version_file
            .rsplit_once('.')
            .map(|(v, _ext)| v)
            .unwrap_or(version_file);
        format!("{}@{}", module, version)
    } else {
        format!("{}/{}", module, file)
    }
}

/// Whether a Go version string is a canonical semantic version — one that names an immutable
/// snapshot.
///
/// Canonical = `vMAJOR.MINOR.PATCH` (all three present, each a digit run with no leading zeros)
/// with an optional `-prerelease` and/or `+build` suffix. This admits pseudo-versions
/// (`v0.0.0-20210101000000-abcdef123456`) and `+incompatible`. It rejects branch names
/// (`master`), revisions (`abcdef`), partial queries (`v1`, `v1.2`), and operators (`latest`),
/// all of which resolve to a moving target. When in doubt this returns `false` (treat as mutable
/// → revalidate), which is the fail-safe for freshness.
pub(crate) fn is_canonical_go_version(v: &str) -> bool {
    let Some(rest) = v.strip_prefix('v') else {
        return false;
    };
    // Peel off the optional `+build` then the optional `-prerelease`; the remainder is the core.
    let core_pre = rest.split('+').next().unwrap_or(rest);
    let core = core_pre.split('-').next().unwrap_or(core_pre);
    // The suffix (everything after the core) must be non-empty if a separator was present.
    if core.len() != core_pre.len() && core_pre[core.len()..].len() < 2 {
        return false; // a bare trailing `-` or empty prerelease
    }
    if core_pre.len() != rest.len() && rest[core_pre.len()..].len() < 2 {
        return false; // a bare trailing `+` or empty build
    }
    // Core must be exactly MAJOR.MINOR.PATCH, each a digit run with no leading zeros.
    let mut segments = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };
    [major, minor, patch].iter().all(|s| is_numeric_id(s))
}

/// A numeric identifier: a non-empty run of ASCII digits with no leading zero (except `"0"`).
fn is_numeric_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || s.as_bytes()[0] != b'0')
}

/// Whether `file` is a `@v/<version>.info` request whose version is NON-canonical — a branch,
/// revision, or partial query that resolves to a moving target and so must be revalidated, unlike
/// a canonical-version `.info` (or any `.mod`/`.zip`) which names an immutable snapshot.
fn is_noncanonical_info_query(file: &str) -> bool {
    file.strip_prefix("@v/")
        .and_then(|rest| rest.strip_suffix(".info"))
        .is_some_and(|ver| !is_canonical_go_version(ver))
}

/// Whether a cached Go proxy response may be served without revalidating against upstream.
///
/// Immutable per-version files (`.info`/`.mod`/`.zip`) are content-addressed by an exact version
/// and are authoritative once cached. The mutable listing endpoints (`@v/list`, `@latest`) defer
/// to [`crate::cache_ttl::mutable_ref_fresh`]: a hosted registry (no upstream) is locally
/// authoritative, a positive `metadata_ttl` allows a bounded staleness window, and otherwise the
/// listing is revalidated against upstream so a newly published version appears.
fn go_cache_fresh(
    is_immutable: bool,
    has_upstream: bool,
    metadata_ttl: i64,
    modified: Option<u64>,
) -> bool {
    is_immutable || crate::cache_ttl::mutable_ref_fresh(has_upstream, metadata_ttl, modified)
}

/// Build response with Content-Type and Cache-Control headers.
/// `is_mutable` controls caching: mutable endpoints (@v/list, @latest) get short TTL,
/// immutable content (.zip, .mod, .info) gets long TTL.
fn with_content_type(data: Vec<u8>, content_type: &'static str, is_mutable: bool) -> Response {
    let cache_control = if is_mutable {
        "public, max-age=60, must-revalidate"
    } else {
        "public, max-age=31536000, immutable"
    };

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(cache_control),
            ),
        ],
        data,
    )
        .into_response()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // ── Encoding/decoding ───────────────────────────────────────────────

    #[test]
    fn test_decode_azure() {
        assert_eq!(
            decode_module_path("github.com/!azure/sdk").unwrap(),
            "github.com/Azure/sdk"
        );
    }

    #[test]
    fn test_decode_multiple_uppercase() {
        assert_eq!(
            decode_module_path("!google!cloud!platform/foo").unwrap(),
            "GoogleCloudPlatform/foo"
        );
    }

    #[test]
    fn test_decode_no_uppercase() {
        assert_eq!(
            decode_module_path("github.com/user/repo").unwrap(),
            "github.com/user/repo"
        );
    }

    #[test]
    fn test_decode_invalid_bang_at_end() {
        assert!(decode_module_path("foo!").is_err());
    }

    #[test]
    fn test_decode_invalid_bang_followed_by_uppercase() {
        assert!(decode_module_path("foo!A").is_err());
    }

    #[test]
    fn test_decode_raw_uppercase_is_invalid() {
        assert!(decode_module_path("github.com/Azure/sdk").is_err());
    }

    #[test]
    fn test_encode_roundtrip() {
        let original = "github.com/Azure/azure-sdk-for-go";
        let encoded = encode_module_path(original);
        assert_eq!(encoded, "github.com/!azure/azure-sdk-for-go");
        assert_eq!(decode_module_path(&encoded).unwrap(), original);
    }

    #[test]
    fn test_encode_no_change() {
        assert_eq!(
            encode_module_path("github.com/user/repo"),
            "github.com/user/repo"
        );
    }

    // ── Path splitting ──────────────────────────────────────────────────

    #[test]
    fn test_split_version_info() {
        let (module, file) = split_go_path("github.com/user/repo/@v/v1.0.0.info").unwrap();
        assert_eq!(module, "github.com/user/repo");
        assert_eq!(file, "@v/v1.0.0.info");
    }

    #[test]
    fn test_split_version_list() {
        let (module, file) = split_go_path("github.com/user/repo/@v/list").unwrap();
        assert_eq!(module, "github.com/user/repo");
        assert_eq!(file, "@v/list");
    }

    #[test]
    fn test_split_latest() {
        let (module, file) = split_go_path("github.com/user/repo/@latest").unwrap();
        assert_eq!(module, "github.com/user/repo");
        assert_eq!(file, "@latest");
    }

    #[test]
    fn test_split_major_version_suffix() {
        let (module, file) = split_go_path("github.com/user/repo/v2/@v/list").unwrap();
        assert_eq!(module, "github.com/user/repo/v2");
        assert_eq!(file, "@v/list");
    }

    #[test]
    fn test_split_incompatible_version() {
        let (module, file) =
            split_go_path("github.com/user/repo/@v/v4.1.2+incompatible.info").unwrap();
        assert_eq!(module, "github.com/user/repo");
        assert_eq!(file, "@v/v4.1.2+incompatible.info");
    }

    #[test]
    fn test_split_pseudo_version() {
        let (module, file) =
            split_go_path("github.com/user/repo/@v/v0.0.0-20210101000000-abcdef123456.info")
                .unwrap();
        assert_eq!(module, "github.com/user/repo");
        assert_eq!(file, "@v/v0.0.0-20210101000000-abcdef123456.info");
    }

    #[test]
    fn test_split_no_at() {
        assert!(split_go_path("github.com/user/repo/v1.0.0").is_none());
    }

    #[test]
    fn test_split_empty_module() {
        assert!(split_go_path("/@v/list").is_none());
    }

    // ── Path safety ─────────────────────────────────────────────────────

    #[test]
    fn test_safe_path_normal() {
        assert!(is_safe_path("github.com/user/repo/@v/list"));
        // `+` is a version's (`+incompatible`), never a module path's character.
        assert!(is_safe_path(
            "github.com/user/repo/@v/v2.0.0+incompatible.info"
        ));
        assert!(!is_safe_path("github.com/user+x/repo/@v/list"));
        assert!(!is_safe_path("github.com/user@x/repo/@v/list"));
    }

    #[test]
    fn test_reject_traversal() {
        assert!(!is_safe_path("../../etc/passwd"));
    }

    #[test]
    fn test_reject_absolute() {
        assert!(!is_safe_path("/etc/passwd"));
    }

    #[test]
    fn test_reject_double_slash() {
        assert!(!is_safe_path("github.com//evil/@v/list"));
        for path in [
            "example.com/evil/@v/v1.0.0.zip/",
            "example.com/evil/@v/v1.0.0.mod/",
            "example.com/evil/@v/v1.0.0.info/",
            "example.com/evil/@v/list/",
            "example.com/./evil/@v/list",
        ] {
            assert!(!is_safe_path(path), "{path}");
        }
    }

    #[test]
    fn test_reject_null() {
        assert!(!is_safe_path("github.com/\0evil/@v/list"));
    }

    #[test]
    fn test_reject_empty() {
        assert!(!is_safe_path(""));
    }

    // ── Content-Type ────────────────────────────────────────────────────

    #[test]
    fn test_content_type_info() {
        assert_eq!(content_type_for("@v/v1.0.0.info"), "application/json");
    }

    #[test]
    fn test_content_type_latest() {
        assert_eq!(content_type_for("@latest"), "application/json");
    }

    #[test]
    fn test_content_type_zip() {
        assert_eq!(content_type_for("@v/v1.0.0.zip"), "application/zip");
    }

    #[test]
    fn test_content_type_mod() {
        assert_eq!(
            content_type_for("@v/v1.0.0.mod"),
            "text/plain; charset=utf-8"
        );
    }

    #[test]
    fn test_content_type_list() {
        assert_eq!(content_type_for("@v/list"), "text/plain; charset=utf-8");
    }

    // ── Cache freshness (revalidation) ────────────────────────────────────

    #[test]
    fn test_go_cache_fresh_immutable_always() {
        // Per-version files are content-addressed → always servable from cache, even proxied.
        assert!(go_cache_fresh(true, true, -1, Some(0)));
        assert!(go_cache_fresh(true, true, 0, None));
    }

    #[test]
    fn test_go_cache_fresh_mutable_hosted() {
        // Hosted (no upstream) listing is locally authoritative → fresh regardless of ttl.
        assert!(go_cache_fresh(false, false, 0, None));
    }

    #[test]
    fn test_go_cache_fresh_mutable_proxied_revalidates() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // Proxied listing with non-positive ttl → revalidate every pull (the fix).
        assert!(!go_cache_fresh(false, true, 0, Some(now)));
        // Proxied listing within a positive ttl window → bounded staleness, served from cache.
        assert!(go_cache_fresh(false, true, 300, Some(now - 10)));
        // Proxied listing beyond the window → revalidate.
        assert!(!go_cache_fresh(false, true, 300, Some(now - 600)));
    }

    // ── Canonical version / non-canonical .info mutability ─────────────────

    #[test]
    fn test_is_canonical_go_version() {
        // Canonical: full vMAJOR.MINOR.PATCH, pseudo-versions, +incompatible, prerelease.
        for v in [
            "v1.0.0",
            "v0.0.0",
            "v10.20.30",
            "v1.2.3-rc.1",
            "v2.0.0+incompatible",
            "v0.0.0-20210101000000-abcdef123456",
            "v1.2.4-0.20210101000000-abcdef123456",
            "v1.0.0-rc.1+build.5",
        ] {
            assert!(is_canonical_go_version(v), "expected canonical: {v}");
        }
        // Non-canonical: partial queries, branches, revisions, operators, malformed.
        for v in [
            "v1",
            "v1.2",
            "master",
            "main",
            "latest",
            "abcdef123456",
            "v2",
            "1.0.0",
            "v01.2.3",
            "v1.0.0-",
            "v1.0.0+",
            "v1.2.3.4",
            "",
        ] {
            assert!(!is_canonical_go_version(v), "expected non-canonical: {v}");
        }
    }

    #[test]
    fn test_is_noncanonical_info_query() {
        // Non-canonical .info → mutable (the fix).
        assert!(is_noncanonical_info_query("@v/v1.info"));
        assert!(is_noncanonical_info_query("@v/v1.2.info"));
        assert!(is_noncanonical_info_query("@v/master.info"));
        assert!(is_noncanonical_info_query("@v/abcdef123456.info"));
        // Canonical .info → not mutable (immutable snapshot).
        assert!(!is_noncanonical_info_query("@v/v1.2.3.info"));
        assert!(!is_noncanonical_info_query(
            "@v/v0.0.0-20210101000000-abcdef123456.info"
        ));
        // Non-.info files are never matched here (handled by the immutable path).
        assert!(!is_noncanonical_info_query("@v/v1.2.3.mod"));
        assert!(!is_noncanonical_info_query("@v/master.zip"));
        assert!(!is_noncanonical_info_query("@v/list"));
        assert!(!is_noncanonical_info_query("@latest"));
    }

    proptest! {
        // Any fully-formed vMAJOR.MINOR.PATCH (no leading zeros) is canonical → immutable.
        #[test]
        fn canonical_triples_are_immutable(
            maj in 0u32..100000, min in 0u32..100000, pat in 0u32..100000
        ) {
            let v = format!("v{maj}.{min}.{pat}");
            let info = format!("@v/{}.info", v);
            prop_assert!(is_canonical_go_version(&v));
            prop_assert!(!is_noncanonical_info_query(&info));
        }

        // A two-segment query (vMAJOR.MINOR) is never canonical → always revalidated.
        #[test]
        fn partial_queries_are_mutable(maj in 0u32..100000, min in 0u32..100000) {
            let v = format!("v{maj}.{min}");
            let info = format!("@v/{}.info", v);
            prop_assert!(!is_canonical_go_version(&v));
            prop_assert!(is_noncanonical_info_query(&info));
        }

        // Branch/revision-like names (the charset has no `.`, so no MAJOR.MINOR.PATCH core can
        // form) are never canonical → always revalidated.
        #[test]
        fn branch_names_are_mutable(name in "[a-zA-Z][a-zA-Z0-9_/-]{0,30}") {
            prop_assert!(!is_canonical_go_version(&name));
        }
    }

    // ── Cache-Control headers ─────────────────────────────────────────────

    #[test]
    fn test_cache_control_immutable() {
        let resp = with_content_type(b"data".to_vec(), "application/zip", false);
        let cc = resp.headers().get(header::CACHE_CONTROL).unwrap();
        assert_eq!(cc, "public, max-age=31536000, immutable");
    }

    #[test]
    fn test_cache_control_mutable_list() {
        let resp = with_content_type(b"v1.0.0\n".to_vec(), "text/plain; charset=utf-8", true);
        let cc = resp.headers().get(header::CACHE_CONTROL).unwrap();
        assert_eq!(cc, "public, max-age=60, must-revalidate");
    }

    #[test]
    fn test_cache_control_mutable_latest() {
        let resp = with_content_type(b"{}".to_vec(), "application/json", true);
        let cc = resp.headers().get(header::CACHE_CONTROL).unwrap();
        assert_eq!(cc, "public, max-age=60, must-revalidate");
    }

    #[test]
    fn test_cache_control_immutable_mod() {
        // .mod is text/plain but immutable — must get long TTL
        let resp = with_content_type(
            b"module example".to_vec(),
            "text/plain; charset=utf-8",
            false,
        );
        let cc = resp.headers().get(header::CACHE_CONTROL).unwrap();
        assert_eq!(cc, "public, max-age=31536000, immutable");
    }

    // ── Artifact formatting ─────────────────────────────────────────────

    #[test]
    fn test_format_artifact_version() {
        assert_eq!(
            format_artifact("github.com/user/repo", "@v/v1.0.0.info"),
            "github.com/user/repo@v1.0.0"
        );
    }

    #[test]
    fn test_format_artifact_list() {
        assert_eq!(
            format_artifact("github.com/user/repo", "@v/list"),
            "github.com/user/repo @v/list"
        );
    }

    #[test]
    fn test_format_artifact_latest() {
        assert_eq!(
            format_artifact("github.com/user/repo", "@latest"),
            "github.com/user/repo @latest"
        );
    }

    #[test]
    fn test_format_artifact_zip() {
        assert_eq!(
            format_artifact("github.com/user/repo", "@v/v1.0.0.zip"),
            "github.com/user/repo@v1.0.0"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use crate::test_helpers::{body_bytes, create_test_context, send, send_with_headers};
    use axum::http::{Method, StatusCode};

    /// A cached module .zip resumes: 206 for a satisfiable range, 416 once the
    /// client already holds the whole archive, `Accept-Ranges` on the full 200.
    #[tokio::test]
    async fn test_go_zip_range_request() {
        let ctx = create_test_context();
        let zip = b"0123456789";
        ctx.state
            .storage
            .put("go/example.com/mod/@v/v1.0.0.zip", zip)
            .await
            .unwrap();
        let url = "/go/example.com/mod/@v/v1.0.0.zip";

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
        assert_eq!(&body_bytes(resp).await[..], zip);
    }

    /// Metadata endpoints are not resumable payloads: a .mod ignores `Range`.
    #[tokio::test]
    async fn test_go_mod_ignores_range() {
        let ctx = create_test_context();
        ctx.state
            .storage
            .put(
                "go/example.com/mod/@v/v1.0.0.mod",
                b"module example.com/mod",
            )
            .await
            .unwrap();

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/go/example.com/mod/@v/v1.0.0.mod",
            vec![("range", "bytes=2-5")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("accept-ranges").is_none());
    }

    /// `.../v1.0.0.zip/` is refused: it is no `.zip` to the handler, so curation, the integrity
    /// check and the quarantine gate would not run, and on an object store the key reads the
    /// cached archive (the local backend answers ENOTDIR — the control).
    #[tokio::test]
    async fn a_trailing_slash_archive_is_refused_before_curation() {
        use crate::storage::{ObjectStorage, Storage};
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "go", "name": "example.com/evil", "version": "*", "reason": "malware"}]}"#,
        )
        .unwrap();
        let bp = blocklist.to_string_lossy().into_owned();
        let configure = |cfg: &mut crate::config::Config| {
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bp.clone());
        };
        let key = "go/example.com/evil/@v/v1.0.0.zip";
        let canonical = "/go/example.com/evil/@v/v1.0.0.zip";
        let alias = "/go/example.com/evil/@v/v1.0.0.zip/";

        let local = crate::test_helpers::create_test_context_with_config(configure);
        local.state.storage.put(key, b"MALWARE").await.unwrap();
        let resp = send(&local.app, Method::GET, alias, "").await;
        assert_ne!(resp.status(), StatusCode::OK, "control: local backend");

        let object = crate::test_helpers::create_test_context_with_storage_and_config(
            Storage::from_backend(std::sync::Arc::new(ObjectStorage::in_memory())),
            configure,
        );
        object.state.storage.put(key, b"MALWARE").await.unwrap();
        let resp = send(&object.app, Method::GET, canonical, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "control: canonical");
        let resp = send(&object.app, Method::GET, alias, "").await;
        assert_ne!(
            resp.status(),
            StatusCode::OK,
            "blocklisted module archive served: {:?}",
            body_bytes(resp).await
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod index_cost_tests {
    //! Serving a cached @v/list must cost the same storage round-trips for 1 and 100 versions.
    use crate::test_helpers::{create_test_context_with_storage, op_counting_storage, send};
    use axum::http::{Method, StatusCode};

    async fn version_list_ops(n: usize) -> (usize, String) {
        let (storage, ops) = op_counting_storage();
        let ctx = create_test_context_with_storage(storage);
        let mut list = String::new();
        for i in 0..n {
            let version = format!("v1.0.{i}");
            let base = format!("go/example.com/costmod/@v/{version}");
            let info = format!("{{\"Version\":\"{version}\",\"Time\":\"2026-01-01T00:00:00Z\"}}");
            ctx.state
                .storage
                .put(&format!("{base}.info"), info.as_bytes())
                .await
                .unwrap();
            ctx.state
                .storage
                .put(&format!("{base}.mod"), b"module example.com/costmod\n")
                .await
                .unwrap();
            ctx.state
                .storage
                .put(&format!("{base}.zip"), b"ZIP")
                .await
                .unwrap();
            list.push_str(&format!("{version}\n"));
        }
        ctx.state
            .storage
            .put("go/example.com/costmod/@v/list", list.as_bytes())
            .await
            .unwrap();
        ops.reset();
        let resp = send(&ctx.app, Method::GET, "/go/example.com/costmod/@v/list", "").await;
        assert_eq!(resp.status(), StatusCode::OK, "@v/list with {n} versions");
        (ops.total(), format!("{:?}", ops.snapshot()))
    }

    #[tokio::test]
    async fn go_version_list_cost_is_independent_of_version_count() {
        let (small, small_ops) = version_list_ops(1).await;
        let (large, large_ops) = version_list_ops(100).await;
        assert_eq!(
            small, large,
            "a cached @v/list must cost the same storage round-trips for 1 and 100 versions: {small_ops} vs {large_ops}"
        );
    }
}

/// A name or path with an empty segment (or, where the name is one segment, any `/`) never
/// reaches curation, storage or an upstream: it would name another artifact's files, and an
/// upstream that normalises paths would answer for that other artifact.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod empty_segment_requests {
    use crate::test_helpers::{
        blocklist_file, create_test_context_with_config, send, upstream_paths,
    };
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // The file after `@v/` is one segment: a `%2F` in the version decodes to `/`, and
    // `v1.0.0%2F.zip` would reach curation as version `v1.0.0/` — past a rule for `v1.0.0` —
    // and the upstream as `.../@v/v1.0.0/.zip`.
    #[tokio::test]
    async fn a_version_with_an_inner_slash_never_reaches_upstream() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"EVIL-ZIP".to_vec()))
            .mount(&up)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "go", "name": "example.com/evil", "version": "v1.0.0", "reason": "malware"}]}"#,
        )
        .unwrap();
        let ctx = create_test_context_with_config(|cfg| {
            cfg.go.proxy = Some(up.uri());
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        let control = "/go/example.com/evil/@v/v1.0.0.zip";
        let resp = send(&ctx.app, Method::GET, control, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "control");
        // Such a path is no Go proxy path: 404, as any path that does not split.
        for uri in [
            "/go/example.com/evil/@v/v1.0.0%2F.zip",
            "/go/example.com/evil/@v/v1.0.0%2F.mod",
            "/go/example.com/evil/@v/v1.0.0%2Fx.info",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        let sent = upstream_paths(&up).await;
        assert!(sent.is_empty(), "sent upstream: {sent:?}");
    }

    // No Go proxy path ends in `/` or has an empty segment: `.../v1.0.0.zip/` is no longer a
    // `.zip` to curation, and none of these forms reaches the upstream.
    #[tokio::test]
    async fn no_module_path_with_an_empty_segment_reaches_upstream() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"EVIL-ZIP".to_vec()))
            .mount(&up)
            .await;
        let (_dir, blocklist) = blocklist_file("go", "example.com/evil");
        let ctx = create_test_context_with_config(|cfg| {
            cfg.go.proxy = Some(up.uri());
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
        });
        let control = "/go/example.com/evil/@v/v1.0.0.zip";
        let resp = send(&ctx.app, Method::GET, control, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "control");
        for uri in [
            "/go/example.com/evil/@v/v1.0.0.zip/",
            "/go/example.com/evil/@v/v1.0.0.mod/",
            "/go/example.com/evil/@v/v1.0.0.info/",
            "/go/example.com/evil/@v/list/",
            "/go/example.com//evil/@v/list",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        }
        let sent = upstream_paths(&up).await;
        assert!(sent.is_empty(), "sent upstream: {sent:?}");
    }
}

/// A Go module version is the version the go command reads: `module.CanonicalVersion` gives
/// `v1` and `v1.2` as `v1.0.0` and `v1.2.0` and drops build metadata other than `+incompatible`,
/// so a rule or an allowlist entry holds however it spells its version.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod go_version_curation {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn upstream() -> MockServer {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ZIP".to_vec()))
            .mount(&upstream)
            .await;
        upstream
    }

    fn write(dir: &tempfile::TempDir, file: &str, body: &str) -> String {
        let path = dir.path().join(file);
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn a_rule_holds_however_it_spells_its_version() {
        let upstream = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = write(
            &dir,
            "blocklist.json",
            r#"{"version": 1, "rules": [
                {"registry": "go", "name": "example.com/evil", "version": "v1.2", "reason": "r"},
                {"registry": "go", "name": "example.com/evil", "version": "v1.3.0+meta", "reason": "r"},
                {"registry": "go", "name": "example.com/evil", "version": "v2", "reason": "r"}
            ]}"#,
        );
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.go.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
        });
        for version in ["v1.2.0", "v1.3.0", "v2.0.0"] {
            let path = format!("/go/example.com/evil/@v/{version}.zip");
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{version}");
        }
        for version in ["v1.2.1", "v2.0.0+incompatible"] {
            let path = format!("/go/example.com/evil/@v/{version}.zip");
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_ne!(resp.status(), StatusCode::FORBIDDEN, "{version}");
        }
    }

    /// An allowlist entry that pins the archive's SHA-256 refuses other bytes on the first
    /// download from the upstream, not only once they are cached.
    #[tokio::test]
    async fn a_pinned_integrity_refuses_other_bytes_on_the_first_download() {
        use sha2::Digest;
        let upstream = upstream().await; // serves b"ZIP"
        let dir = tempfile::tempdir().unwrap();
        let pinned = format!("sha256:{}", hex::encode(sha2::Sha256::digest(b"GOOD")));
        let allowlist = write(
            &dir,
            "allowlist.json",
            &format!(
                r#"{{"version": 1, "entries": [{{"registry": "go", "name": "example.com/good", "version": "v1.0.0", "integrity": "{pinned}"}}]}}"#
            ),
        );
        // The module archive in any case of its extension: NORA reads `.ZIP` as the archive
        // everywhere else (selection, size limit, quarantine, content type).
        for path in [
            "/go/example.com/good/@v/v1.0.0.zip",
            "/go/example.com/good/@v/v1.0.0.ZIP",
        ] {
            let uri = upstream.uri();
            let allowlist = allowlist.clone();
            let ctx = create_test_context_with_config(move |cfg| {
                cfg.go.proxy = Some(uri);
                cfg.curation.mode = crate::config::CurationMode::Enforce;
                cfg.curation.allowlist_path = Some(allowlist);
            });
            let first = send(&ctx.app, Method::GET, path, "").await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let second = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(
                second.status(),
                StatusCode::FORBIDDEN,
                "{path}: cached copy"
            );
            assert_eq!(
                first.status(),
                StatusCode::FORBIDDEN,
                "{path}: first download"
            );
        }
    }

    #[tokio::test]
    async fn an_allowlist_entry_admits_its_version_however_spelled() {
        let upstream = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let allowlist = write(
            &dir,
            "allowlist.json",
            r#"{"version": 1, "entries": [{"registry": "go", "name": "example.com/good", "version": "v1"}]}"#,
        );
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.go.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.allowlist_path = Some(allowlist);
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/go/example.com/good/@v/v1.0.0.zip",
            "",
        )
        .await;
        assert_ne!(resp.status(), StatusCode::FORBIDDEN);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/go/example.com/good/@v/v1.0.1.zip",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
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

    const DOWNLOAD: &str = "/go/example.com/oldmod/@v/v1.0.0.zip";
    const INFO: &[u8] = br#"{"Version":"v1.0.0","Time":"2019-01-01T00:00:00Z"}"#;

    async fn context(trust: bool) -> (MockServer, TestContext) {
        let up = MockServer::start().await;
        serve(&up, "/example.com/oldmod/@v/v1.0.0.zip", b"ZIP".to_vec()).await;
        serve(&up, "/example.com/oldmod/@v/v1.0.0.info", INFO.to_vec()).await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.go.proxy = Some(uri);
            cfg.server.trust_upstream_dates = trust;
            quarantine_7d(cfg);
        });
        put_written_days_ago(&ctx, "go/example.com/oldmod/@v/v1.0.0.info", INFO, 30).await;
        (up, ctx)
    }

    #[tokio::test]
    async fn without_trusted_dates_a_cached_info_does_not_date_the_quarantine() {
        let (_up, ctx) = context(false).await;
        assert_eq!(status(&ctx, DOWNLOAD).await, StatusCode::FORBIDDEN);
    }

    /// A zip cached before the quarantine recorded it is counted from now on the cache path.
    #[tokio::test]
    async fn a_file_cached_before_the_quarantine_saw_it_counts_from_now() {
        let (up, ctx) = context(false).await;
        put_written_days_ago(&ctx, "go/example.com/oldmod/@v/v1.0.0.zip", b"ZIP", 30).await;
        assert_eq!(status(&ctx, DOWNLOAD).await, StatusCode::FORBIDDEN);
        assert!(crate::test_helpers::upstream_paths(&up).await.is_empty());
    }

    #[tokio::test]
    async fn with_trusted_dates_an_old_release_matures_in_the_quarantine() {
        let (_up, ctx) = context(true).await;
        assert_eq!(status(&ctx, DOWNLOAD).await, StatusCode::OK);
    }
}

#[cfg(test)]
mod url_fold {
    //! A name or version holding a byte the upstream URL drops or cuts at (`%09`, `%0A`, `%0D`,
    //! `%3F`, `%23`) is refused by this handler with a 400 before curation, storage or the upstream
    //! sees it, and the upstream is never asked. Legitimate names of the format still reach it.
    use crate::test_helpers::{assert_refused, assert_served_upstream, SMUGGLED};

    fn go_proxy(cfg: &mut crate::config::Config, up: &str) {
        cfg.go.proxy = Some(up.to_string());
    }

    #[tokio::test]
    async fn module_path_with_a_smuggled_byte_is_refused() {
        let mut uris = Vec::new();
        for s in SMUGGLED {
            uris.push(format!("/go/example.com/ev{s}il/@v/v1.0.0.zip"));
        }
        uris.push("/go/example.com/evil/@v/v1.0.0%091.zip".to_string());
        assert_refused("go", &uris, go_proxy).await;
    }

    /// A non-semantic revision (`module.EscapeVersion`) may hold `=`: `fileNameOK` allows it
    /// (golang.org/x/mod `module/module.go`), and the URL parser keeps it.
    #[tokio::test]
    async fn legitimate_equals_revision_still_reaches_upstream() {
        assert_served_upstream("go", "/go/example.com/m/@v/feature=api.info", go_proxy).await;
    }

    #[tokio::test]
    async fn legitimate_module_path_still_reaches_upstream() {
        assert_served_upstream(
            "go",
            "/go/github.com/!azure/sdk/@v/v2.0.0+incompatible.info",
            go_proxy,
        )
        .await;
    }

    /// Every canonical version the measured Go corpus (`golang.org/x/mod`,
    /// `testdata/go/versions/canonical.tsv`) yields for a valid input is a version a client asks
    /// for in `@v/<version>.zip`: none may be refused.
    #[test]
    fn every_corpus_canonical_version_is_accepted() {
        let corpus = include_str!("../../testdata/go/versions/canonical.tsv");
        let refused: Vec<String> = corpus
            .lines()
            .filter(|line| !line.starts_with('#') && !line.contains("INVALID"))
            .filter_map(|line| line.split('\t').nth(1))
            .map(|version| format!("example.com/m/@v/{version}.zip"))
            .filter(|path| !super::is_safe_path(path))
            .collect();
        assert!(
            refused.is_empty(),
            "legitimate versions refused: {refused:?}"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod multi_upstream_tests {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const MOD: &str = "example.com/mod";

    fn go_context_entries(proxies: Vec<crate::config::ProxyEntry>, breaker: bool) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.go.proxies = proxies;
            cfg.go.proxy = None;
            cfg.go.metadata_ttl = 300;
            if breaker {
                cfg.circuit_breaker.enabled = true;
                cfg.circuit_breaker.failure_threshold = 1;
                cfg.circuit_breaker.reset_timeout = 300;
            }
        })
    }

    fn go_context(a: &str, b: &str, breaker: bool) -> TestContext {
        let entries = serde_json::json!([a, b]);
        let proxies: Vec<crate::config::ProxyEntry> = serde_json::from_value(entries).unwrap();
        go_context_entries(proxies, breaker)
    }

    fn go_context_with_rules(
        entries: serde_json::Value,
        rules: Vec<crate::config::PackageSourceRule>,
        breaker: bool,
    ) -> TestContext {
        let proxies: Vec<crate::config::ProxyEntry> = serde_json::from_value(entries).unwrap();
        create_test_context_with_config(move |cfg| {
            cfg.go.proxies = proxies;
            cfg.go.proxy = None;
            cfg.go.package_sources = rules;
            cfg.go.metadata_ttl = 300;
            if breaker {
                cfg.circuit_breaker.enabled = true;
                cfg.circuit_breaker.failure_threshold = 1;
                cfg.circuit_breaker.reset_timeout = 300;
            }
        })
    }

    async fn mount_bytes(up: &MockServer, at: &str, status: u16, body: Vec<u8>) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(status).set_body_bytes(body))
            .mount(up)
            .await;
    }

    async fn mount_list(up: &MockServer, version: &str) {
        mount_bytes(
            up,
            &format!("/{MOD}/@v/list"),
            200,
            version.as_bytes().to_vec(),
        )
        .await;
    }

    async fn count_path(up: &MockServer, at: &str) -> usize {
        up.received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == at)
            .count()
    }

    #[tokio::test]
    async fn higher_version_upstream_wins_for_list_and_artifacts() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "v1.0.0\n").await;
        mount_list(&b, "v2.0.0\n").await;
        mount_bytes(&a, &format!("/{MOD}/@v/v2.0.0.info"), 200, b"A".to_vec()).await;
        mount_bytes(
            &b,
            &format!("/{MOD}/@v/v2.0.0.info"),
            200,
            b"{\"Version\":\"v2.0.0\"}".to_vec(),
        )
        .await;
        let ctx = go_context(&a.uri(), &b.uri(), false);

        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v2.0.0"), "{body}");
        assert!(!body.contains("v1.0.0"), "looser list merged: {body}");
        assert!(
            !body.contains(&a.uri()) && !body.contains(&b.uri()),
            "{body}"
        );

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/go/{MOD}/@v/v2.0.0.info"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"{\"Version\":\"v2.0.0\"}");
        assert_eq!(count_path(&a, &format!("/{MOD}/@v/v2.0.0.info")).await, 0);
        ctx.state.cache_writes.settled().await;
        let origin = crate::registry::recorded_origin_url(
            &ctx.state.storage,
            &format!("go/{MOD}/@v/v2.0.0.info"),
        )
        .await;
        assert_eq!(origin.as_deref(), Some(b.uri().as_str()));
    }

    #[tokio::test]
    async fn equal_versions_keep_the_configured_order() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "v2.0.0\nv1.0.0\n").await;
        mount_list(&b, "v2.0.0\nv1.2.0\n").await;
        let ctx = go_context(&a.uri(), &b.uri(), false);
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v1.0.0"), "{body}");
        assert!(
            !body.contains("v1.2.0"),
            "second upstream list merged: {body}"
        );
        assert_eq!(count_path(&a, &format!("/{MOD}/@v/list")).await, 2);
        assert_eq!(count_path(&b, &format!("/{MOD}/@v/list")).await, 1);
    }

    #[tokio::test]
    async fn unparseable_versions_keep_the_configured_order() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "not-a-version-a\n").await;
        mount_list(&b, "not-a-version-b\n").await;
        let ctx = go_context(&a.uri(), &b.uri(), false);
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("not-a-version-a"), "{body}");
        assert!(!body.contains("not-a-version-b"), "{body}");
    }

    #[tokio::test]
    async fn winner_lacking_the_requested_version_falls_back() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "v2.0.0\n").await;
        mount_list(&b, "v1.0.0\n").await;
        let zip = format!("/{MOD}/@v/v1.0.0.zip");
        mount_bytes(&a, &zip, 404, Vec::new()).await;
        mount_bytes(&b, &zip, 200, b"ZIP-B".to_vec()).await;
        let ctx = go_context(&a.uri(), &b.uri(), false);
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/go/{MOD}/@v/v1.0.0.zip"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"ZIP-B");
        assert_eq!(count_path(&a, &zip).await, 1);
        assert_eq!(count_path(&b, &zip).await, 1);
    }

    #[tokio::test]
    async fn winner_failure_and_open_breaker_fall_back() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "v2.0.0\nv1.0.1\nv1.0.0\n").await;
        mount_list(&b, "v1.0.1\nv1.0.0\n").await;
        let zip1 = format!("/{MOD}/@v/v1.0.0.zip");
        let zip2 = format!("/{MOD}/@v/v1.0.1.zip");
        mount_bytes(&a, &zip1, 503, Vec::new()).await;
        mount_bytes(&b, &zip1, 200, b"ZIP-B1".to_vec()).await;
        mount_bytes(&a, &zip2, 200, b"ZIP-A2".to_vec()).await;
        mount_bytes(&b, &zip2, 200, b"ZIP-B2".to_vec()).await;
        let ctx = go_context(&a.uri(), &b.uri(), true);
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/go/{MOD}/@v/v1.0.0.zip"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"ZIP-B1");

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/go/{MOD}/@v/v1.0.1.zip"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"ZIP-B2");
        assert_eq!(count_path(&a, &zip2).await, 0);
        assert_eq!(count_path(&b, &zip2).await, 1);
    }

    #[tokio::test]
    async fn all_missing_is_404_and_all_failed_is_502() {
        for status in [404u16, 503u16] {
            let a = MockServer::start().await;
            let b = MockServer::start().await;
            let list = format!("/{MOD}/@v/list");
            mount_bytes(&a, &list, status, Vec::new()).await;
            mount_bytes(&b, &list, status, Vec::new()).await;
            let ctx = go_context(&a.uri(), &b.uri(), false);
            let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
            let want = if status == 404 {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_GATEWAY
            };
            assert_eq!(resp.status(), want, "upstream status {status}");
        }
    }

    #[tokio::test]
    async fn credentials_go_only_to_their_own_upstream() {
        use base64::Engine;
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "v1.0.0\n").await;
        mount_list(&b, "v2.0.0\n").await;
        let entries = serde_json::json!([
            {"url": a.uri(), "auth": "alice:secret"},
            {"url": b.uri(), "auth": "bob:other"}
        ]);
        let proxies: Vec<crate::config::ProxyEntry> = serde_json::from_value(entries).unwrap();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.go.proxies = proxies;
            cfg.go.proxy = None;
        });
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert!(!String::from_utf8_lossy(&body).contains(&a.uri()));
        let expected = |raw: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(raw)
            )
        };
        let alice = expected("alice:secret");
        let bob = expected("bob:other");
        let a_reqs = a.received_requests().await.unwrap();
        assert!(!a_reqs.is_empty());
        for req in &a_reqs {
            assert_eq!(
                req.headers.get("authorization").unwrap().to_str().unwrap(),
                alice
            );
        }
        let b_reqs = b.received_requests().await.unwrap();
        assert!(!b_reqs.is_empty());
        for req in &b_reqs {
            assert_eq!(
                req.headers.get("authorization").unwrap().to_str().unwrap(),
                bob
            );
        }
    }

    #[tokio::test]
    async fn ranking_probes_once_within_ttl() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "v1.0.0\n").await;
        mount_list(&b, "v2.0.0\nv1.0.0\n").await;
        mount_bytes(&a, &format!("/{MOD}/@v/v1.0.0.info"), 404, Vec::new()).await;
        mount_bytes(
            &b,
            &format!("/{MOD}/@v/v1.0.0.info"),
            200,
            b"{\"Version\":\"v1.0.0\"}".to_vec(),
        )
        .await;
        mount_bytes(
            &b,
            &format!("/{MOD}/@v/v1.0.0.mod"),
            200,
            b"module example.com/mod".to_vec(),
        )
        .await;
        let ctx = go_context(&a.uri(), &b.uri(), false);
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/go/{MOD}/@v/v1.0.0.info"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let a_lists = count_path(&a, &format!("/{MOD}/@v/list")).await;
        let b_lists = count_path(&b, &format!("/{MOD}/@v/list")).await;
        assert_eq!((a_lists, b_lists), (1, 1));

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/go/{MOD}/@v/v1.0.0.mod"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(count_path(&a, &format!("/{MOD}/@v/list")).await, a_lists);
        assert_eq!(count_path(&b, &format!("/{MOD}/@v/list")).await, b_lists);
    }

    #[tokio::test]
    async fn ignore_version_anchors_keep_written_order() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        mount_list(&a, "v1.0.0\n").await;
        mount_list(&b, "v2.0.0\n").await;
        let entries = serde_json::json!([
            {"url": a.uri(), "name": "alpha", "ignore_version": true},
            {"url": b.uri(), "name": "beta", "ignore_version": true}
        ]);
        let ctx = go_context_with_rules(entries, Vec::new(), false);
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v1.0.0"), "{body}");
        assert!(!body.contains("v2.0.0"), "{body}");
        // Both anchors are probed for availability, but the written order decides the answer.
        assert_eq!(count_path(&a, &format!("/{MOD}/@v/list")).await, 2);
        assert_eq!(count_path(&b, &format!("/{MOD}/@v/list")).await, 1);
    }

    #[tokio::test]
    async fn package_sources_limits_probing_and_serving_to_named_sources() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        let list = "/example.com/private/app/@v/list";
        mount_bytes(&a, list, 200, b"v1.0.0\n".to_vec()).await;
        mount_bytes(&b, list, 200, b"v2.0.0\n".to_vec()).await;
        let entries = serde_json::json!([
            {"url": a.uri(), "name": "alpha"},
            {"url": b.uri(), "name": "beta"}
        ]);
        let rules = vec![crate::config::PackageSourceRule {
            pattern: "example.com/private/*".to_string(),
            sources: vec!["beta".to_string()],
        }];
        let ctx = go_context_with_rules(entries.clone(), rules, false);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/go/example.com/private/app/@v/list",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v2.0.0"), "{body}");
        assert!(!b.received_requests().await.unwrap().is_empty());
        assert!(
            a.received_requests().await.unwrap().is_empty(),
            "unnamed upstream was asked"
        );

        let a2 = MockServer::start().await;
        let b2 = MockServer::start().await;
        let local_only = vec![crate::config::PackageSourceRule {
            pattern: "example.com/local/*".to_string(),
            sources: vec!["local".to_string()],
        }];
        let entries2 = serde_json::json!([
            {"url": a2.uri(), "name": "alpha"},
            {"url": b2.uri(), "name": "beta"}
        ]);
        let ctx = go_context_with_rules(entries2, local_only, false);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/go/example.com/local/pkg/@v/list",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(a2.received_requests().await.unwrap().is_empty());
        assert!(b2.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn explicit_source_is_only_asked_when_a_rule_names_it() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        let list = "/example.com/mod/@v/list";
        mount_bytes(&a, list, 200, b"v1.0.0\n".to_vec()).await;
        mount_bytes(&b, list, 200, b"v2.0.0\n".to_vec()).await;
        let entries = serde_json::json!([
            {"url": a.uri(), "name": "alpha"},
            {"url": b.uri(), "name": "private", "explicit": true}
        ]);
        let ctx = go_context_with_rules(entries.clone(), Vec::new(), false);
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(b.received_requests().await.unwrap().is_empty());
        assert!(!a.received_requests().await.unwrap().is_empty());

        let rules = vec![crate::config::PackageSourceRule {
            pattern: "example.com/private/*".to_string(),
            sources: vec!["private".to_string()],
        }];
        let a2 = MockServer::start().await;
        let b2 = MockServer::start().await;
        let private_list = "/example.com/private/app/@v/list";
        mount_bytes(&a2, private_list, 200, b"v1.0.0\n".to_vec()).await;
        mount_bytes(&b2, private_list, 200, b"v2.0.0\n".to_vec()).await;
        let entries2 = serde_json::json!([
            {"url": a2.uri(), "name": "alpha"},
            {"url": b2.uri(), "name": "private", "explicit": true}
        ]);
        let ctx = go_context_with_rules(entries2, rules, false);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/go/example.com/private/app/@v/list",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v2.0.0"), "{body}");
        assert!(a2.received_requests().await.unwrap().is_empty());
        assert!(!b2.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ignore_version_anchor_splits_version_comparison_segments() {
        let a = MockServer::start().await;
        let b = MockServer::start().await;
        let c = MockServer::start().await;
        let d = MockServer::start().await;
        mount_list(&a, "v9.0.0\n").await;
        mount_list(&b, "v1.0.0\n").await;
        mount_list(&c, "v2.0.0\n").await;
        mount_list(&d, "v5.0.0\n").await;
        let entries = serde_json::json!([
            {"url": a.uri(), "name": "alpha"},
            {"url": b.uri(), "name": "anchor", "ignore_version": true},
            {"url": c.uri(), "name": "gamma"},
            {"url": d.uri(), "name": "delta"}
        ]);
        let ctx = go_context_with_rules(entries.clone(), Vec::new(), false);
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        // The first segment (before the anchor) holds alpha only; the anchor stays second
        // although its version is lower.
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v9.0.0"), "{body}");

        // Without alpha, the anchor (v1) stays before gamma/delta even though they rank higher,
        // and the segment after the anchor orders delta (v5) before gamma (v2): the anchor wins.
        let a_missing = MockServer::start().await;
        mount_bytes(&a_missing, &format!("/{MOD}/@v/list"), 404, Vec::new()).await;
        let b2 = MockServer::start().await;
        mount_list(&b2, "v1.0.0\n").await;
        let entries = serde_json::json!([
            {"url": a_missing.uri(), "name": "alpha"},
            {"url": b2.uri(), "name": "anchor", "ignore_version": true},
            {"url": c.uri(), "name": "gamma"},
            {"url": d.uri(), "name": "delta"}
        ]);
        let ctx = go_context_with_rules(entries, Vec::new(), false);
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v1.0.0"), "{body}");
        assert_eq!(count_path(&b2, &format!("/{MOD}/@v/list")).await, 2);

        // With the anchor missing too, the non-anchor segment orders delta (v5) before gamma (v2).
        let b_missing = MockServer::start().await;
        mount_bytes(&b_missing, &format!("/{MOD}/@v/list"), 404, Vec::new()).await;
        let c2 = MockServer::start().await;
        let d2 = MockServer::start().await;
        mount_list(&c2, "v2.0.0\n").await;
        mount_list(&d2, "v5.0.0\n").await;
        let entries = serde_json::json!([
            {"url": a_missing.uri(), "name": "alpha"},
            {"url": b_missing.uri(), "name": "anchor", "ignore_version": true},
            {"url": c2.uri(), "name": "gamma"},
            {"url": d2.uri(), "name": "delta"}
        ]);
        let ctx = go_context_with_rules(entries, Vec::new(), false);
        let resp = send(&ctx.app, Method::GET, &format!("/go/{MOD}/@v/list"), "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(body.contains("v5.0.0"), "{body}");
    }
}
