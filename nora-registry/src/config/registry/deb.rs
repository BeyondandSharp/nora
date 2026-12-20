// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::{apply_upstream_selection_env, RepoProxyEntry, RepoProxyRef, UpstreamSelection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Largest package in bytes, published or proxied: a proxied package above it is answered
    /// 413 and not stored.
    #[serde(default = "default_deb_max_file_size")]
    pub max_file_size: u64,
    /// Pull-through repos: local repo name → upstream apt repo URL. A repo
    /// listed here is read-only (no publish/delete/reindex); upstream metadata
    /// is served verbatim under `metadata_ttl`, packages are cached forever.
    #[serde(default)]
    pub proxies: BTreeMap<String, RepoProxyEntry>,
    #[serde(default)]
    pub(crate) upstream_selection: UpstreamSelection,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    /// Staleness window (seconds) for upstream metadata (everything that is
    /// not a `.deb`/`.udeb`); a non-positive value revalidates every pull.
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    /// An upstream `429` on a miss NORA holds no copy for is answered `429` with `Retry-After`,
    /// and that upstream is not asked again until then (#1325): the client reads a rate limit,
    /// not a missing file, and the window is each configured upstream's, not the format's (the
    /// breaker stays the format's). `false` answers `404`, as 1.4.14 did.
    #[serde(default = "super::super::default_true")]
    pub upstream_429_retryable: bool,
}

fn default_deb_max_file_size() -> u64 {
    1_073_741_824 // 1GiB — matches rpm; large firmware/driver debs exist
}

impl Default for DebConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_file_size: default_deb_max_file_size(),
            proxies: BTreeMap::new(),
            upstream_selection: UpstreamSelection::Order,
            proxy_timeout: 30,
            metadata_ttl: 300,
            upstream_429_retryable: true,
        }
    }
}

impl DebConfig {
    /// Every configured upstream of every proxied repo, in priority order.
    pub fn upstreams(&self) -> Vec<RepoProxyRef<'_>> {
        self.proxies
            .values()
            .flat_map(RepoProxyEntry::entries)
            .collect()
    }

    pub(in crate::config) fn proxies_problems(&self) -> (Vec<String>, Vec<String>) {
        let mut warnings = Vec::new();
        let mut errors = Vec::new();
        for (repo, entry) in &self.proxies {
            let is_new = matches!(entry, RepoProxyEntry::Multiple(_));
            if repo.trim().is_empty() {
                warnings.push("deb.proxies: repository name must not be empty".to_string());
            }
            let refs = entry.entries();
            if refs.is_empty() {
                let message = format!("deb.proxies.{repo}: must name at least one upstream url");
                if is_new {
                    errors.push(message);
                } else {
                    warnings.push(message);
                }
            }
            let entries: Vec<(&str, Option<&str>)> =
                refs.iter().map(|entry| (entry.url, entry.auth)).collect();
            let (w, e) =
                super::upstream_list_problems(&format!("deb.proxies.{repo}"), &entries, is_new);
            warnings.extend(w);
            errors.extend(e);
        }
        (warnings, errors)
    }

    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_DEB_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_DEB_MAX_FILE_SIZE") {
            super::super::parse_env_warn("NORA_DEB_MAX_FILE_SIZE", &val, &mut self.max_file_size);
        }
        if let Ok(val) = env::var("NORA_DEB_PROXIES") {
            self.proxies = super::parse_repo_proxies_env(&val);
        }
        apply_upstream_selection_env(&mut self.upstream_selection, "NORA_DEB_UPSTREAM_SELECTION");
        if let Ok(val) = env::var("NORA_DEB_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_DEB_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_DEB_METADATA_TTL") {
            super::super::parse_env_warn("NORA_DEB_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_DEB_UPSTREAM_429_RETRYABLE") {
            self.upstream_429_retryable = !matches!(val.as_str(), "false" | "0");
        }
    }
}
