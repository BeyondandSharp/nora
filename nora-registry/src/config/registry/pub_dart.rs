// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::{
    fold_legacy_proxy, parse_proxy_entries_env, proxy_entries_problems, PackageSourceRule,
    ProxyEntry,
};
use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PubDartConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_pub_proxy")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing)]
    pub proxy_auth: Option<ProtectedString>,
    /// Multi-upstream list; when non-empty replaces `proxy`/`proxy_auth`.
    #[serde(default)]
    pub proxies: Vec<ProxyEntry>,
    /// Per-package source rules (first matching rule wins; package names are normalized by the
    /// handler).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_sources: Vec<PackageSourceRule>,
    /// Effective source order, including the built-in "local" source; unset means "local" first,
    /// then the written upstream order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_order: Option<Vec<String>>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    #[serde(default = "super::super::default_true")]
    pub serve_stale: bool,
    /// Revalidate stale package metadata with a conditional request
    /// (`If-None-Match` / `If-Modified-Since`) instead of always re-downloading
    /// the full body. Fail-open: any error falls back to a full fetch. pub.dev
    /// returns validators (ETag + Last-Modified) on the package-listing endpoint,
    /// so a 304 avoids the download.
    #[serde(default = "super::super::default_true")]
    pub revalidate: bool,
}

fn default_pub_proxy() -> Option<String> {
    Some("https://pub.dev".to_string())
}

impl Default for PubDartConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            proxy: default_pub_proxy(),
            proxy_auth: None,
            proxies: Vec::new(),
            package_sources: Vec::new(),
            source_order: None,
            proxy_timeout: 30,
            metadata_ttl: 300,
            serve_stale: true,
            revalidate: true,
        }
    }
}

impl PubDartConfig {
    /// Effective, precedence-ordered upstream list.
    pub fn upstreams(&self) -> Vec<ProxyEntry> {
        if !self.proxies.is_empty() {
            self.proxies.clone()
        } else {
            fold_legacy_proxy(&self.proxy, &self.proxy_auth)
        }
    }

    pub(in crate::config) fn proxies_problems(&self) -> (Vec<String>, Vec<String>) {
        proxy_entries_problems("pub", &self.proxies, &self.proxy, &self.proxy_auth)
    }

    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_PUB_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_PUB_PROXY") {
            self.proxy = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_PUB_PROXY_AUTH") {
            self.proxy_auth = if val.is_empty() {
                None
            } else {
                Some(ProtectedString::new(val))
            };
        }
        if let Ok(val) = env::var("NORA_PUB_PROXIES") {
            self.proxies = parse_proxy_entries_env(&val);
        }
        if let Ok(val) = env::var("NORA_PUB_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_PUB_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_PUB_METADATA_TTL") {
            super::super::parse_env_warn("NORA_PUB_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_PUB_SERVE_STALE") {
            self.serve_stale = !matches!(val.as_str(), "false" | "0");
        }
        if let Ok(val) = env::var("NORA_PUB_REVALIDATE") {
            self.revalidate = !matches!(val.as_str(), "false" | "0");
        }
    }
}
