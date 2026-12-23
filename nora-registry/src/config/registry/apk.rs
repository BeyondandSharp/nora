// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::{RepoProxyEntry, RepoProxyRef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Largest package in bytes, proxied: a proxied package above it is answered 413 and
    /// not stored.
    #[serde(default = "default_apk_max_file_size")]
    pub max_file_size: u64,
    /// Pull-through repos: local repo name → upstream Alpine repository root URL (e.g.
    /// `https://dl-cdn.alpinelinux.org/alpine`). A repo listed here is read-only (no
    /// publish/delete/reindex); upstream metadata is served verbatim under `metadata_ttl`,
    /// packages are cached forever.
    ///
    /// The Alpine official repository is preset (`alpine => ...`); writing `[apk.proxies]`
    /// (or setting `NORA_APK_PROXIES`) replaces the preset wholesale, it does not merge.
    #[serde(default = "default_apk_proxies")]
    pub proxies: BTreeMap<String, RepoProxyEntry>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    /// Staleness window (seconds) for upstream metadata (everything that is not an `.apk`
    /// package); a non-positive value revalidates every pull.
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    /// An upstream `429` on a miss NORA holds no copy for is answered `429` with `Retry-After`,
    /// and that upstream is not asked again until then (#1325): the client reads a rate limit,
    /// not a missing file, and the window is each configured upstream's, not the format's (the
    /// breaker stays the format's). `false` answers `404`, as 1.4.14 did.
    #[serde(default = "super::super::default_true")]
    pub upstream_429_retryable: bool,
}

fn default_apk_max_file_size() -> u64 {
    1_073_741_824 // 1GiB — matches deb/rpm
}

/// The default pull-through repository: Alpine's official repository root. Preset upstreams
/// are only a default — `[apk.proxies]` (or `NORA_APK_PROXIES`) replaces this map wholesale.
pub fn default_apk_proxies() -> BTreeMap<String, RepoProxyEntry> {
    let mut proxies = BTreeMap::new();
    proxies.insert(
        "alpine".to_string(),
        RepoProxyEntry::Simple("https://dl-cdn.alpinelinux.org/alpine".to_string()),
    );
    proxies
}

impl Default for ApkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_file_size: default_apk_max_file_size(),
            proxies: default_apk_proxies(),
            proxy_timeout: 30,
            metadata_ttl: 300,
            upstream_429_retryable: true,
        }
    }
}

impl ApkConfig {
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
                warnings.push("apk.proxies: repository name must not be empty".to_string());
            }
            let refs = entry.entries();
            if refs.is_empty() {
                let message = format!("apk.proxies.{repo}: must name at least one upstream url");
                if is_new {
                    errors.push(message);
                } else {
                    warnings.push(message);
                }
            }
            let entries: Vec<(&str, Option<&str>)> =
                refs.iter().map(|entry| (entry.url, entry.auth)).collect();
            let (w, e) =
                super::upstream_list_problems(&format!("apk.proxies.{repo}"), &entries, is_new);
            warnings.extend(w);
            errors.extend(e);
        }
        (warnings, errors)
    }

    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_APK_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_APK_MAX_FILE_SIZE") {
            super::super::parse_env_warn("NORA_APK_MAX_FILE_SIZE", &val, &mut self.max_file_size);
        }
        if let Ok(val) = env::var("NORA_APK_PROXIES") {
            self.proxies = super::parse_repo_proxies_env(&val);
        }
        if let Ok(val) = env::var("NORA_APK_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_APK_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_APK_METADATA_TTL") {
            super::super::parse_env_warn("NORA_APK_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_APK_UPSTREAM_429_RETRYABLE") {
            self.upstream_429_retryable = !matches!(val.as_str(), "false" | "0");
        }
    }
}
