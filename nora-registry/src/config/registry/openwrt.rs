// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::{RepoProxyEntry, RepoProxyRef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenwrtConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Largest package in bytes, proxied: a proxied package above it is answered 413 and
    /// not stored.
    #[serde(default = "default_openwrt_max_file_size")]
    pub max_file_size: u64,
    /// Pull-through repos: local repo name → upstream OpenWrt package repository root URL (e.g.
    /// `https://downloads.openwrt.org/releases/24.10.6/targets/x86/64/packages`). A repo listed
    /// here is read-only (no publish/delete/reindex); upstream metadata is served verbatim under
    /// `metadata_ttl`, packages are cached forever. Nothing is preset by default.
    #[serde(default)]
    pub proxies: BTreeMap<String, RepoProxyEntry>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    /// Staleness window (seconds) for upstream metadata (everything that is not an `.ipk`
    /// package); a non-positive value revalidates every pull.
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    /// An upstream `429` on a miss NORA holds no copy for is answered `429` with `Retry-After`,
    /// and that upstream is not asked again until then (#1325). `false` answers `404`.
    #[serde(default = "super::super::default_true")]
    pub upstream_429_retryable: bool,
}

fn default_openwrt_max_file_size() -> u64 {
    1_073_741_824 // 1GiB — matches apk/deb/rpm
}

impl Default for OpenwrtConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_file_size: default_openwrt_max_file_size(),
            proxies: BTreeMap::new(),
            proxy_timeout: 30,
            metadata_ttl: 300,
            upstream_429_retryable: true,
        }
    }
}

impl OpenwrtConfig {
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
                warnings.push("openwrt.proxies: repository name must not be empty".to_string());
            }
            let refs = entry.entries();
            if refs.is_empty() {
                let message =
                    format!("openwrt.proxies.{repo}: must name at least one upstream url");
                if is_new {
                    errors.push(message);
                } else {
                    warnings.push(message);
                }
            }
            let entries: Vec<(&str, Option<&str>)> =
                refs.iter().map(|entry| (entry.url, entry.auth)).collect();
            let (w, e) =
                super::upstream_list_problems(&format!("openwrt.proxies.{repo}"), &entries, is_new);
            warnings.extend(w);
            errors.extend(e);
        }
        (warnings, errors)
    }

    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_OPENWRT_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_OPENWRT_MAX_FILE_SIZE") {
            super::super::parse_env_warn(
                "NORA_OPENWRT_MAX_FILE_SIZE",
                &val,
                &mut self.max_file_size,
            );
        }
        if let Ok(val) = env::var("NORA_OPENWRT_PROXIES") {
            self.proxies = super::parse_repo_proxies_env(&val);
        }
        if let Ok(val) = env::var("NORA_OPENWRT_PROXY_TIMEOUT") {
            super::super::parse_env_warn(
                "NORA_OPENWRT_PROXY_TIMEOUT",
                &val,
                &mut self.proxy_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_OPENWRT_METADATA_TTL") {
            super::super::parse_env_warn("NORA_OPENWRT_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_OPENWRT_UPSTREAM_429_RETRYABLE") {
            self.upstream_429_retryable = !matches!(val.as_str(), "false" | "0");
        }
    }
}
